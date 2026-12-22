#!/usr/bin/env python3
"""duress-check: static scan of a wallet app for leaks around a duress-vault integration.

The library hides which profiles exist inside the vault file, but most leaks found in existing wallets were outside
it: flags in app settings, file and key names, logs, OS backups, keyboards that learn PINs. This tool looks for
those traces in the app's source tree (Flutter/Dart, Android Kotlin/Java + manifest + layouts, iOS Swift/Objective-C,
React Native JS/TS) and prints a pass/fail report. Rules follow docs/INTEGRATION.md.

It is a heuristic scan: a finding can be a false positive (silence it with a `duress-check: ignore[rule]` comment
on the line or the line above, or `--ignore rule`), and a pass does not prove the integration is safe.

Usage: python3 duress_check.py [path] [--json | --summary | --format markdown] [--strict] [--ignore RULE] [--exclude GLOB] [--include-tests]
                               [--all] [--device-report FILE]
With --device-report (the saved output of the app's integration tests) it also reads the reports of the two device
parts of the checker, the PIN scenario and the app-level timing check, and gives one verdict over all three; --all
fails unless all three ran and passed.
Exit code: 0 pass, 1 the check failed (errors; also warnings with --strict; with --all, a part not run), 2 usage
error or an unreadable device report.

Python 3.10+, standard library only.
"""
from __future__ import annotations

import argparse
import bisect
import codecs
from collections import Counter
import fnmatch
import json
import math
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass

VERSION = "0.1.0"
DOC = "docs/INTEGRATION.md"

# rule id -> (default severity, title, fix, INTEGRATION.md section)
RULES = {
    "storage-key": (
        "error",
        "Profile-revealing data in app settings",
        "Keep everything per profile inside the vault (Profile.settings); no duress/decoy flags, profile counts or "
        "'last opened profile' in SharedPreferences, UserDefaults, DataStore, secure storage or Hive.",
        "§2",
    ),
    "file-name": (
        "error",
        "File or database name reveals profiles",
        "Use one neutral vault file name, and name SDK files with session.blobName(...).",
        "§2",
    ),
    "per-profile-name": (
        "error",
        "Name derived from a profile id",
        "Names built from profile ids reveal how many profiles exist. Use session.blobName(...) for files and one "
        "neutral Keystore/Keychain entry for the device secret.",
        "§2",
    ),
    "keystore-alias": (
        "error",
        "Keystore/Keychain entry name reveals profiles",
        "Use one neutral key (e.g. 'c7') for the device secret, the same for every profile.",
        "§2",
    ),
    "log-leak": (
        "error",
        "Profile information in logs, crash reports or analytics",
        "Never log the profile kind, the unlock outcome or the number of profiles, nor a variable that holds the PIN "
        "or the device secret.",
        "§2",
    ),
    "clipboard-seed": (
        "error",
        "Seed phrase or private key copied to the clipboard",
        "Never copy the seed phrase; copy addresses only, with auto-clear.",
        "§3",
    ),
    "device-secret": (
        "error",
        "Vault opened without a device secret",
        "Pass a 32-byte device secret from Android Keystore / iOS Secure Enclave in VaultConfig, otherwise a copied "
        "vault file can be brute-forced offline. Do not set allowWithoutDeviceSecret in a release build: without a "
        "device secret decoys and panic PINs are not deniable.",
        "§1",
    ),
    "unlock-padding": (
        "error",
        "Minimum unlock time turned off or lowered",
        "Keep VaultConfig.minUnlockMs at its default (750 ms) or above the slowest unlock measured on your users' "
        "phones. 0 turns the padding off, and below the slowest unlock the time again tells real, duress, panic and "
        "wrong PINs apart.",
        "§3",
    ),
    "weak-kdf": (
        "warning",
        "KdfConfig weaker than the defaults",
        "Keep KdfConfig at its defaults (64 MiB, 3 passes, 1 lane) unless you measured on your slowest supported "
        "phone; lower values make every PIN cheaper to guess. Low values are for tests only.",
        "§3",
    ),
    "app-storage": (
        "warning",
        "Vault in storage the app implements",
        "Vault.withStorage leaves part of the guarantees to your storage: store must replace the bytes atomically, the "
        "storage must never go back to an older copy (a restored copy brings back the attempt counter and, after a "
        "panic, the real profile), and only one process may open it (the library serialises within the process "
        "only) unless every process names the same lock file (Vault.withStorageAndLockFile). Prefer Vault.withFile, "
        "which does all of this.",
        "§2",
    ),
    "pin-keyboard": (
        "error",
        "Check keyboard protection for a PIN or seed field",
        "Flutter: enableIMEPersonalizedLearning: false, enableSuggestions: false, autocorrect: false. Android: "
        "imeOptions flagNoPersonalizedLearning (IME_FLAG_NO_PERSONALIZED_LEARNING); Jetpack Compose has no "
        "KeyboardOptions switch for it: add it to EditorInfo.imeOptions in an InterceptPlatformTextInput "
        "interceptor. SwiftUI: SecureField for PINs, .autocorrectionDisabled() on seed fields, and reject custom "
        "keyboards in application(_:shouldAllowExtensionPointIdentifier:). UIKit: isSecureTextEntry for PINs, "
        "autocorrectionType = .no for visible seeds. React Native: secureTextEntry for PINs, autoCorrect={false} "
        "and spellCheck={false} for visible seeds.",
        "§3",
    ),
    "pin-auto-submit": (
        "warning",
        "PIN may be checked automatically on the N-th digit",
        "Confirm PINs with an explicit OK button; automatic submission at a fixed length reveals which PIN is which.",
        "§3",
    ),
    "android-backup": (
        "error",
        "Android backup can copy the vault",
        "Set android:allowBackup=\"false\" and add dataExtractionRules that exclude the vault file and SDK databases "
        "from <cloud-backup> and <device-transfer> (plus fullBackupContent for Android 11 and older if backup stays "
        "on). A backup restored after a panic brings the real profile back.",
        "§4",
    ),
    "ios-backup": (
        "error",
        "iOS backup can copy the vault",
        "Keep the vault and SDK files in a directory of their own and set URLResourceValues.isExcludedFromBackup = "
        "true on the directory (a flag on the vault file is lost: the library replaces it by rename on every "
        "write). A backup restored after a panic brings the real profile back.",
        "§4",
    ),
    "android-recents": (
        "warning",
        "Recent-apps screenshot on Android",
        "Set WindowManager.LayoutParams.FLAG_SECURE (or setRecentsScreenshotEnabled(false)) so a screenshot of the "
        "real profile does not stay in the task switcher.",
        "§3",
    ),
    "ios-snapshot": (
        "warning",
        "App-switcher snapshot on iOS",
        "Cover the window (e.g. a blur view) when the app resigns active, so the app switcher does not keep a "
        "snapshot of the real profile.",
        "§3",
    ),
    "not-scanned": (
        "warning",
        "Part of the app was not checked",
        "Make the file or directory readable UTF-8 text or well-formed XML (split a source file over 2 MiB), or leave "
        "it out on purpose with --exclude.",
        "§7",
    ),
}

# Library defaults (docs/API.md): below them a setting weakens R11 (timing) or makes PINs cheaper to guess.
MIN_UNLOCK_MS = 750
KDF_DEFAULT_M = 64 * 1024
KDF_DEFAULT_T = 3


CODE_EXT = {
    ".dart": "dart",
    ".kt": "kt",
    ".kts": "kt",
    ".java": "java",
    ".swift": "swift",
    ".m": "objc",
    ".mm": "objc",
    ".h": "objc",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "build", ".build", ".dart_tool", ".gradle", ".idea", ".vscode", ".cxx",
    ".externalNativeBuild", "Pods", "Carthage", "DerivedData", "node_modules", ".symlinks", "ephemeral",
    ".pub-cache", ".fvm", "target", "uniffi",
}
TEST_DIRS = {"test", "tests", "integration_test", "androidTest", "testDebug", "testRelease", "__tests__", "e2e"}
SKIP_FILES = ["duress_ffi.*", "*.g.dart", "*.freezed.dart", "*.min.js", "GeneratedPluginRegistrant.*"]
MAX_FILE = 2 * 1024 * 1024


def decode_text(data: bytes) -> str | None:
    """A file's text with universal newlines: UTF-8, or UTF-16/32 marked by a BOM. None when it is not text (NUL bytes
    in bulk, as in UTF-16 without a BOM), which no rule would match."""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif data.count(0) > len(data) // 10:
        return None
    else:
        encoding = "utf-8"
    return data.decode(encoding, errors="replace").replace("\r\n", "\n").replace("\r", "\n")


# What ET.fromstring raises on a broken document: ValueError and LookupError are for unsupported or unknown encodings.
XML_ERRORS = (ET.ParseError, ValueError, LookupError)


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int | None
    message: str
    snippet: str = ""


# --------------------------------------------------------------------------------------------------------------
# Words that reveal profiles

# The library's own identifiers mention "duress" without saying anything about the profiles.
LIB_NOISE = re.compile(
    r"\w*Duress(?:Exception|Error)\w*|package:duress\S*|duress/v\d+/[\w-]+|duress_ffi\w*|uniffi\.duress\w*"
    r"|io\.duress\w*|import\s+Duress\b|DuressFFI\w*"
)
SINGLE_WORDS = {"duress", "decoy", "decoys", "panic", "fake", "coerced", "coercion"}
PAIRS = [
    ({"real"}, {"pin", "pins", "wallet", "wallets", "profile", "vault", "account", "seed"}),
    ({"profile", "profiles"}, {"kind", "type", "count", "active", "current", "last", "selected", "number", "num",
                               "total", "opened"}),
    ({"pin", "pins"}, {"count", "number", "num", "total"}),
    ({"wipe", "wiped", "wiping"}, {"real", "wallet", "profile", "vault"}),
    ({"second", "secondary", "alternate"}, {"pin"}),
    # "hidden" alone is common UI state (a hidden balance, hidden tokens); only a hidden wallet or profile reveals.
    ({"hidden"}, {"wallet", "wallets", "profile", "profiles", "vault", "account", "accounts", "seed", "pin"}),
    ({"num", "number", "count"}, {"profiles", "pins"}),
]
SEED_WORDS = {"seed", "mnemonic", "xprv", "tprv", "zprv", "yprv", "wif", "privkey"}
SEED_PAIRS = [({"private", "secret", "spend"}, {"key"}), ({"recovery", "backup", "seed", "secret"}, {"phrase", "words"})]
PIN_WORDS = {"pin", "passcode", "password", "passphrase", "seed", "mnemonic"}
# Clipboard writes: wider than SEED_WORDS, since a value that is not a plain literal is usually a variable whose
# name is all there is to go on. Public values (addresses, xpubs) are fine to copy.
CLIP_SECRET_WORDS = SEED_WORDS | {"secret", "secrets", "entropy", "words", "phrase", "priv", "private", "key", "keys",
                                  "spend", "spending", "xpriv", "pin"}
CLIP_PUBLIC_WORDS = {"address", "addr", "xpub", "ypub", "zpub", "pub", "public", "invoice", "txid", "uri", "url",
                     "label", "memo", "amount"}
ASSIGN_RE = re.compile(r"\b(?:final|var|val|let|const|late)\s+(?:[\w<>?,\[\] ]+\s+)?(\w+)\s*(?::\s*[\w<>?\[\]]+\s*)?=\s*"
                       r"([^;\n]+)")

WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def words(text: str) -> list[str]:
    return [w.lower() for w in WORD_RE.findall(LIB_NOISE.sub(" ", text))]


def _match(ws: list[str], singles: set[str], pairs) -> str | None:
    for i, w in enumerate(ws):
        if w in singles:
            return w
        for a, b in pairs:
            for j in range(i + 1, min(i + 3, len(ws))):
                if (w in a and ws[j] in b) or (w in b and ws[j] in a):
                    return f"{w} {ws[j]}" if j == i + 1 else f"{w} … {ws[j]}"
    return None


def revealing(text: str) -> str | None:
    """The first word (or word pair) that reveals profiles, or None."""
    return _match(words(text), SINGLE_WORDS, PAIRS)


def seed_like(text: str) -> str | None:
    return _match(words(text), SEED_WORDS, SEED_PAIRS)


PROFILE_INTERP = re.compile(
    r"\$\{?\s*_?\w*[pP]rofile\w*|\\\(\s*\w*[pP]rofile\w*|\+\s*_?\w*[pP]rofile\w*|_?\w*[pP]rofile\w*\s*\+\s*['\"`]"
)


# --------------------------------------------------------------------------------------------------------------
# A small lexer: blank comments (keeping line breaks) and find string literals, enough to match parentheses.


def _blank(buf: list[str], a: int, b: int) -> None:
    for k in range(a, b):
        if buf[k] != "\n":
            buf[k] = " "


def _skip_group(text: str, i: int, open_c: str, close_c: str, end: int | None = None) -> int:
    """Index just past the group that opens at `i`; `end` (default: the end of `text`) when it does not close
    before `end`."""
    depth = 0
    n = len(text) if end is None else min(end, len(text))
    while i < n:
        if text[i] == open_c:
            depth += 1
        elif text[i] == close_c:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


# How far past its `(` a call's arguments are followed. A widget tree can be one long call; this bounds the work on
# unbalanced input.
CALL_SCAN_LIMIT = 20000
# Data-flow work allowed per file (names followed for file names and log messages): one unit per name, and one more
# per 1000 characters scanned to find where a name comes from. Keeps a file with thousands of calls linear.
FLOW_FILE_WORK = 40000
# How far from a lifecycle hook (in characters, each way) a cover or blur counts as built for it.
COVER_NEAR = 1500


class Source:
    def __init__(self, path: str, rel: str, text: str, lang: str):
        self.path, self.rel, self.text, self.lang = path, rel, text, lang
        self.lines = text.split("\n")
        self.line_starts = [0]
        self._flow_left = FLOW_FILE_WORK
        for m in re.finditer("\n", text):
            self.line_starts.append(m.end())
        self.code, self.skel = self._lex()

    def _lex(self) -> tuple[str, str]:
        text, lang = self.text, self.lang
        n = len(text)
        code, skel = list(text), list(text)
        i = 0
        while i < n:
            c = text[i]
            if c == "/" and text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j < 0 else j
                _blank(code, i, j)
                _blank(skel, i, j)
                i = j
                continue
            if c == "/" and text.startswith("/*", i):
                depth, j = 1, i + 2
                while j < n and depth:
                    if text.startswith("/*", j):
                        depth, j = depth + 1, j + 2
                    elif text.startswith("*/", j):
                        depth, j = depth - 1, j + 2
                    else:
                        j += 1
                _blank(code, i, j)
                _blank(skel, i, j)
                i = j
                continue
            if c == "#" and lang == "swift":
                # Raw string: #"…"#, ##"…"##, #"""…"""# (no escapes, so the quote-and-backslash rules do not apply).
                j = i
                while j < n and text[j] == "#":
                    j += 1
                if j < n and text[j] == '"':
                    q = '"""' if text.startswith('"""', j) else '"'
                    closing = q + "#" * (j - i)
                    end = text.find(closing, j + len(q))
                    end = n if end < 0 else end
                    _blank(skel, j + len(q), end)
                    i = min(n, end + len(closing))
                    continue
                i = j
                continue
            if c in "\"'`":
                triple = c != "`" and text.startswith(c * 3, i)
                q = c * 3 if triple else c
                raw = lang == "dart" and i > 0 and text[i - 1] == "r" and (i < 2 or not (text[i - 2].isalnum()))
                j = i + len(q)
                while j < n:
                    if text[j] == "\\" and not raw:
                        if lang == "swift" and j + 1 < n and text[j + 1] == "(":
                            j = _skip_group(text, j + 1, "(", ")")
                        else:
                            j += 2
                        continue
                    if text.startswith("${", j) and lang in ("dart", "kt", "js") and not raw:
                        j = _skip_group(text, j + 1, "{", "}")
                        continue
                    if text.startswith(q, j):
                        break
                    if text[j] == "\n" and not triple and c != "`":
                        break
                    j += 1
                _blank(skel, i + len(q), min(j, n))
                i = min(n, j + len(q))
                continue
            i += 1
        return "".join(code), "".join(skel)

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.line_starts, pos)

    def snippet(self, line: int) -> str:
        s = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        return s if len(s) <= 110 else s[:107] + "…"

    def calls(self):
        """Yield (name, qualifier, start, args_start, args_end) for every `name(` in code."""
        for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", self.skel):
            name = m.group(1)
            open_i = m.end() - 1
            close_i = _skip_group(self.skel, open_i, "(", ")", open_i + CALL_SCAN_LIMIT)
            before = self.skel[max(0, m.start() - 120): m.start()]
            # One way to match each space (no `\s*[?!]?\s*`): an ambiguous pattern backtracks exponentially.
            q = re.search(r"((?:[A-Za-z_]\w*\s*(?:[?!]\s*)?\.\s*)*)$", before)
            yield name, (q.group(1) if q else "").replace(" ", ""), m.start(), open_i + 1, close_i - 1


# --------------------------------------------------------------------------------------------------------------
# Scanner


class Scanner:
    def __init__(self, root: str, include_tests: bool = False, excludes: list[str] | None = None):
        self.root = os.path.abspath(root)
        self.include_tests = include_tests
        self.excludes = excludes or []
        self.findings: list[Finding] = []
        self.sources: list[Source] = []
        self.manifests: list[str] = []
        self.layouts: list[str] = []
        self.pubspecs: list[str] = []
        self.xcodeprojs: list[str] = []
        self.files_scanned = 0
        self._flow_cache: dict = {}
        self._contents: dict[str, bytes | None] = {}
        self._unchecked: set[str] = set()

    # ---- reading: every file is read once, and whatever cannot be checked is reported once
    def _not_scanned(self, path: str, message: str, line: int | None = None) -> None:
        if path not in self._unchecked:
            self._unchecked.add(path)
            self.add("not-scanned", path, line, message)

    def _read_bytes(self, path: str, limit: int | None = None) -> bytes | None:
        if path in self._contents:
            return self._contents[path]
        data = None
        try:
            # Opening a FIFO blocks and reading a device may never end.
            if not stat.S_ISREG(os.stat(path).st_mode):
                self._not_scanned(path, "Not a regular file; it was not checked")
            else:
                with open(path, "rb") as fh:
                    data = fh.read() if limit is None else fh.read(limit + 1)
        except OSError as e:
            why = "symlink without a target" if os.path.islink(path) and not os.path.exists(path) else e.strerror
            self._not_scanned(path, f"Could not read the file ({why}); it was not checked")
        if data is not None and limit is not None and len(data) > limit:
            self._not_scanned(path, f"Larger than {limit // (1024 * 1024)} MiB; the file was not scanned")
            data = None
        self._contents[path] = data
        return data

    def _read_text(self, path: str, limit: int | None = None) -> str | None:
        data = self._read_bytes(path, limit)
        if data is None:
            return None
        text = decode_text(data)
        if text is None:
            self._not_scanned(path, "Not UTF-8 text (binary, or UTF-16 without a BOM); it was not checked")
        return text

    def _xml_root(self, path: str) -> ET.Element | None:
        data = self._read_bytes(path)
        if data is None:
            return None
        try:
            return ET.fromstring(data)
        except XML_ERRORS as e:
            position = getattr(e, "position", None)
            self._not_scanned(path, f"Could not parse the XML ({e}); it was not checked",
                              position[0] if position else None)
            return None

    def _walk_error(self, e: OSError) -> None:
        self._not_scanned(e.filename or self.root,
                          f"Could not read the directory ({e.strerror}); its files were not checked")

    def _count_files(self) -> None:
        listed = self.manifests + self.layouts + self.pubspecs
        self.files_scanned = len(self.sources) + sum(p not in self._unchecked for p in listed)

    # ---- discovery
    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root)

    def _excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.rstrip("/") + "/*") for g in self.excludes)

    def discover(self) -> None:
        if os.path.isfile(self.root):
            raise SystemExit(f"duress-check: {self.root} is a file; pass the app's root directory")
        real_root = os.path.normcase(os.path.join(os.path.realpath(self.root), ""))
        for dirpath, dirnames, filenames in os.walk(self.root, onerror=self._walk_error):
            keep = []
            for d in sorted(dirnames):
                rel = self.rel(os.path.join(dirpath, d))
                if d.endswith(".xcodeproj"):
                    self.xcodeprojs.append(os.path.join(dirpath, d))
                    continue
                if d in SKIP_DIRS or d.endswith((".xcworkspace", ".xcassets", ".framework", ".xcframework")):
                    continue
                if not self.include_tests and (d in TEST_DIRS or d.endswith(("Tests", "UITests"))):
                    continue
                if d.startswith(".") and d not in (".github",):
                    continue
                if self._excluded(rel):
                    continue
                # os.walk does not follow links. A target inside the root is scanned (or skipped) where it is.
                full = os.path.join(dirpath, d)
                if os.path.islink(full) and not os.path.normcase(os.path.join(os.path.realpath(full), "")).startswith(
                        real_root):
                    self._not_scanned(full, "Symlinked directory that leads outside the scanned root; its files were "
                                            "not checked (scan the target too)")
                    continue
                keep.append(d)
            dirnames[:] = keep
            for f in sorted(filenames):
                path = os.path.join(dirpath, f)
                rel = self.rel(path)
                if self._excluded(rel) or any(fnmatch.fnmatch(f, g) for g in SKIP_FILES):
                    continue
                if f.startswith(("._", ".#")):  # macOS metadata and Emacs locks: never source code
                    continue
                ext = os.path.splitext(f)[1]
                if f == "AndroidManifest.xml":
                    self.manifests.append(path)
                elif f == "pubspec.yaml":
                    self.pubspecs.append(path)
                    self._read_text(path)
                elif ext == ".xml" and os.path.basename(dirpath).startswith("layout"):
                    self.layouts.append(path)
                elif ext in CODE_EXT:
                    if not self.include_tests and re.search(r"(Test|Tests|_test|\.test|\.spec)$", os.path.splitext(f)[0]):
                        continue
                    text = self._read_text(path, MAX_FILE)
                    if text is not None:
                        self.sources.append(Source(path, rel, text, CODE_EXT[ext]))
                elif (not ext and not f.startswith(".") and f not in SKIP_DIRS
                      and (self.include_tests or (f not in TEST_DIRS and not f.endswith("Tests")))
                      and os.path.islink(path) and not os.path.exists(path)):
                    # `os.walk` lists a link to a missing directory as a file.
                    self._not_scanned(path, "Symlink without a target; if it names a directory, its files were not "
                                            "checked")
        self._count_files()

    # ---- reporting
    def add(self, rule: str, path: str, line: int | None, message: str, snippet: str = "", severity: str | None = None):
        self.findings.append(Finding(rule, severity or RULES[rule][0], self.rel(path), line, message, snippet))

    def add_at(self, rule: str, src: Source, pos: int, message: str, severity: str | None = None) -> None:
        line = src.line_of(pos)
        self.add(rule, src.path, line, message, src.snippet(line), severity)

    # ---- source rules
    STORAGE_CALLS = re.compile(
        r"^(?:set|get)(?:Bool|String|Int|Double|StringList)$|^(?:put|get)(?:Boolean|String|Int|Long|Float|StringSet)$"
        r"|^getSharedPreferences$|^(?:boolean|string|int|long|float|double|stringSet|byteArray)PreferencesKey$"
        r"|^open(?:Lazy)?Box$|^(?:set|get|remove|merge|multiGet|multiSet)Item$|^AppStorage$|^SceneStorage$"
    )
    SECURE_STORAGE_CALLS = {"write", "read", "delete", "containsKey"}
    FILE_CALLS = {
        "File", "Directory", "openFileOutput", "openFileInput", "getFileStreamPath", "getDatabasePath",
        "deleteDatabase", "openDatabase", "databaseBuilder", "getDir", "FileOutputStream", "FileInputStream",
        "appendingPathComponent", "appendPathComponent", "join", "withFile", "createFile", "createDirectory",
        "openRealm", "Realm", "Isar", "openIsar", "writeAsBytes", "writeAsString", "Path", "resolve",
    }
    KEYSTORE_CALLS = {"getKey", "containsAlias", "deleteEntry", "getEntry", "setEntry", "getCertificate"}
    LOG_NAMES = {
        "print", "debugPrint", "println", "NSLog", "os_log", "logEvent", "setCustomKey", "setUserProperty",
        "recordError", "captureMessage", "captureException", "addBreadcrumb", "logError", "logInfo", "logDebug",
        "debugPrintSynchronously", "debugPrintThrottled", "printToConsole", "logWarning", "logMessage",
    }
    LOG_LEVELS = {"v", "d", "i", "w", "e", "wtf", "log", "debug", "info", "warning", "warn", "error", "notice",
                  "fault", "trace", "verbose", "critical", "fine", "finer", "severe", "shout", "track", "call"}
    LOG_RECEIVERS = re.compile(r"(?:^|\.)(?:Log|Timber|logger|_logger|log|_log|Logger|console|developer|"
                               r"Analytics|analytics|Crashlytics|crashlytics|Sentry|Firebase\w*|os|logging)[?!]?\.$")
    # `Timber.tag("x").w(…)`, `Log.withTag(…).i(…)`: the receiver chain goes through a call the qualifier stops at.
    LOG_TAGGED = re.compile(r"\b(?:Timber|Log|Logger|logger|_logger|log)\s*\.\s*(?:tag|withTag|named)\s*\([^()]*\)\s*\.\s*$")
    TEXT_FIELDS = {"TextField", "TextFormField", "CupertinoTextField", "EditableText"}

    def scan_sources(self) -> None:
        self._compose_scopes()
        for src in self.sources:
            if src.lang == "js":
                self._scan_text_inputs(src)
            self._scan_calls(src)
            self._scan_secret_assignments(src)
            self._scan_keychain(src)
            self._scan_misc(src)

    def _named(self, args: str, name: str) -> str | None:
        m = re.search(r"(?<![\w.])" + name + r"\s*[:=]\s*([^,\n)]+)", args)
        return m.group(1).strip() if m else None

    INT_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F_]+|\d[\d_]*)[uUlL]*|([A-Za-z_]\w*)|(<<|[-+*().]))")
    # Integer types written as a cast (`UInt32(750)`) and conversions written as a call (`750.toUInt()`).
    INT_TYPES = {"Int", "UInt", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64", "Long",
                 "ULong", "Short", "UShort", "Byte", "UByte"}
    INT_CONVERT = {"toInt", "toUInt", "toLong", "toULong", "toShort", "toUShort", "toByte", "toUByte"}

    def _int_arg(self, src: Source, a: int, b: int, *names: str) -> int | None:
        """The integer value of the first of the named arguments that is present, or None if it is absent or the scan
        cannot evaluate it (a value measured at run time is the app's call, so it is not reported)."""
        for name in names:
            if value := self._arg_value(src, a, b, name):
                return self._eval_int(src, value, 0, frozenset())
        return None

    def _eval_int(self, src: Source, expr: str, depth: int, seen: frozenset) -> int | None:
        """The value of an integer expression: literals (`64_000`, `750L`, `0x2EE`), `+ - *`, a lone `<<`,
        parentheses, casts and named constants defined in this file or once in another file of the language family.
        Scanned token by token (no backtracking), so a long input stays linear; anything else gives None."""
        tokens, pos = [], 0
        while pos < len(expr):
            m = self.INT_TOKEN.match(expr, pos)
            if not m:
                if expr[pos:].strip():
                    return None
                break
            pos = m.end()
            if m.group(1):
                tokens.append((m.group(1).replace("_", ""), "n"))
            else:
                tokens.append((m.group(2) or m.group(3), "i" if m.group(2) else "o"))
            if len(tokens) > 200:
                return None
        def level(i: int, nest: int) -> tuple[int, int] | None:
            """One parenthesis level: operands and operators, evaluated with `*` before `+` and `-`."""
            vals: list[int] = []
            ops: list[str] = []
            while True:
                got = operand(i, nest)
                if got is None:
                    return None
                vals.append(got[0])
                i = got[1]
                if i < len(tokens) and tokens[i][1] == "o" and tokens[i][0] in ("+", "-", "*", "<<"):
                    ops.append(tokens[i][0])
                    i += 1
                else:
                    break
            # Languages disagree on how tightly `<<` binds, so it is only judged on its own.
            if "<<" in ops and (len(ops) > 1 or vals[0] < 0 or not 0 <= vals[1] < 64):
                return None
            if ops == ["<<"]:
                return vals[0] << vals[1], i
            k = 0
            while k < len(ops):  # `*` first, left to right
                if ops[k] == "*":
                    vals[k:k + 2] = [vals[k] * vals[k + 1]]
                    del ops[k]
                else:
                    k += 1
            total = vals[0]
            for op, v in zip(ops, vals[1:]):
                total = total + v if op == "+" else total - v
            return total, i

        def postfix(value: int, i: int) -> tuple[int, int] | None:
            while i < len(tokens) and tokens[i] == (".", "o"):
                if not (i + 1 < len(tokens) and tokens[i + 1][1] == "i" and tokens[i + 1][0] in self.INT_CONVERT
                        and tokens[i + 2:i + 4] == [("(", "o"), (")", "o")]):
                    return None
                i += 4
            return value, i

        def operand(i: int, nest: int) -> tuple[int, int] | None:
            if i >= len(tokens) or nest > 12:
                return None
            tok, kind = tokens[i]
            if kind == "n":
                if len(tok) > 18:
                    return None
                return postfix(int(tok, 16 if tok[:2] in ("0x", "0X") else 10), i + 1)
            if tok == "(" and kind == "o":
                inner = level(i + 1, nest + 1)
                if inner is None or inner[1] >= len(tokens) or tokens[inner[1]] != (")", "o"):
                    return None
                return postfix(inner[0], inner[1] + 1)
            if kind != "i":
                return None
            if tok in self.INT_TYPES and i + 1 < len(tokens) and tokens[i + 1] == ("(", "o"):
                inner = level(i + 2, nest + 1)
                if inner is None or inner[1] >= len(tokens) or tokens[inner[1]] != (")", "o"):
                    return None
                return postfix(inner[0], inner[1] + 1)
            # A name or a qualified name (`Defaults.minMs`): the last word is the constant.
            while i + 2 < len(tokens) and tokens[i + 1] == (".", "o") and tokens[i + 2][1] == "i" and not (
                    i + 3 < len(tokens) and tokens[i + 3] == ("(", "o")):
                i += 2
            if i + 1 < len(tokens) and tokens[i + 1] == ("(", "o"):
                return None
            value = self._const_int(src, tokens[i][0], depth, seen)
            return None if value is None else postfix(value, i + 1)

        got = level(0, 0)
        return got[0] if got is not None and got[1] == len(tokens) else None

    def _const_int(self, src: Source, name: str, depth: int, seen: frozenset) -> int | None:
        """The value of the constant `name`: defined in this file, else defined once in another file of the same
        language family. Several definitions of it, or one that is not an integer expression, give None."""
        if depth >= 4 or name in seen:
            return None
        value = self._definition(src, name)
        if value is not None:
            return self._eval_int(src, value, depth + 1, seen | {name})
        found = self._elsewhere(src, name)
        if found is None or found == "many":
            return None
        return self._eval_int(found[0], found[1], depth + 1, seen | {name})

    def _arg_value(self, src: Source, a: int, b: int, name: str) -> str:
        """The whole expression of the named argument `name` inside the call arguments src.code[a:b]."""
        m = re.search(r"(?<![\w.])`?" + name + r"`?\s*[:=]\s*", src.skel[a:b])
        if not m:
            return ""
        i, depth = a + m.end(), 0
        while i < b:
            c = src.skel[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                break
            i += 1
        return src.code[a + m.end():i].strip()

    # An expression that proves the value is not null (or stops on null).
    NONNULL = re.compile(r"[\w)\]]!(?!=)|\?\?|\?:|\brequireNotNull\b|\bcheckNotNull\b|\bguard\s+let\b|\bif\s+let\b")
    # An expression that is optional by construction.
    OPTIONAL = re.compile(r"\?\.(?!\.)|\bas\?|\btry\?|\binvokeMethod\s*<")
    FN_DECL = {
        "dart": r"(?m)^[ \t]*(?:static\s+|external\s+)*([\w<>?,.\[\] ]+?)\s+{n}\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?:async\s*)?(?:=>|\{{)",
        "kt": r"\bfun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?{n}\s*\([^)]*\)\s*(?::\s*([\w<>?.,\[\] ]+?))?\s*(?:=|\{{)",
        "swift": r"\bfunc\s+{n}\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?:async\s+)?(?:throws\s+)?(?:->\s*([\w<>?.\[\]: ]+?))?\s*\{{",
    }

    def _nullable_secret(self, src: Source, expr: str, depth: int = 0) -> str | None:
        """Why the expression given as a device secret can be null (a short description), or None when it cannot
        be told or a null check is visible. Looks one function or variable deep inside the same file."""
        e = re.sub(r"^(?:await|try)\s+", "", expr.strip())
        if not e or self.NONNULL.search(e):
            return None
        if self.OPTIONAL.search(e):
            return "an optional expression (`?.`, `as?`, `try?` or a platform-channel call that returns null)"
        m = re.fullmatch(r"[A-Za-z_]\w*", e)
        if m and depth < 2:
            n = re.escape(e)
            # Any null check on the name anywhere in the file: judging scopes is beyond this scan.
            if re.search(rf"\b{n}\s*(?:[!=]=\s*(?:null|nil)\b|!)|\b(?:null|nil)\s*[!=]=\s*{n}\b|"
                         rf"\b(?:guard|if)\s+(?:let|var)\s+{n}\b|\b(?:requireNotNull|checkNotNull)\s*\(\s*{n}\b|"
                         rf"\b{n}\s*(?:\?\?|\?:)|\b{n}\s+(?:is|as)\b|\bcase\b[^)\n]*\b{n}\b", src.skel):
                return None
            if len(re.findall(self.VAR_DEF + n + r"\b", src.skel)) != 1:
                return None
            value = self._definition(src, e)
            return self._nullable_secret(src, value, depth + 1) if value else None
        # One way to match each space before a `.`: adjacent optional spaces backtrack exponentially (CodeQL).
        call = re.fullmatch(r"(?:[A-Za-z_]\w*(?:\s*[?!])?\s*\.\s*)*([A-Za-z_]\w*)\s*\((?:[^()]|\([^()]*\))*\)", e)
        decl = self.FN_DECL.get(src.lang)
        if not call or not decl:
            return None
        fn = call.group(1)
        found = list(re.finditer(decl.format(n=re.escape(fn)), src.skel))
        if len(found) != 1 or not found[0].group(1):
            return None
        rtype = found[0].group(1).strip()
        if rtype.split()[-1] in ("return", "await", "else", "new", "throw") or not (
                rtype.endswith("?") or re.fullmatch(r"Future<.*\?>", rtype)):
            return None
        return f"`{fn}()`, which returns `{rtype}` and is not checked for null"

    def _scan_secret_assignments(self, src: Source) -> None:
        """`config.deviceSecret = null` (Kotlin and Swift records are mutable; the Dart fields are final)."""
        if src.lang not in ("kt", "swift", "java"):
            return
        for m in re.finditer(r"[\w)\]]\s*[?!]?\.\s*`?(?:deviceSecret|device_secret)`?\s*=(?!=)\s*(null|nil)\b", src.skel):
            self.add_at("device-secret", src, m.start(), f"the device secret is cleared after construction ({m.group(1)})")

    def _scan_calls(self, src: Source) -> None:
        for name, qual, start, a, b in src.calls():
            args = src.code[a:b]
            full = qual + name
            # settings / key-value storage
            storage = bool(self.STORAGE_CALLS.match(name)) or (
                name in self.SECURE_STORAGE_CALLS and re.search(r"(?<!\w)key\s*:", args) is not None
            ) or (src.lang in ("swift", "objc") and re.search(r"forKey\s*:", args) is not None) or (
                src.lang == "objc" and name.startswith("setObject")
            )
            if src.lang == "swift" and name in ("AppStorage", "SceneStorage") and not src.text[max(0, start - 1)] == "@":
                storage = False
            # Android string resources (`context.getString(R.string.x)`) are UI text, not stored settings.
            if name == "getString" and re.match(r"\s*(?:android\.)?R\.string\.", args):
                storage = False
            if storage:
                w, sev = self._revealing_name(src, a, b)
                if w:
                    self.add_at("storage-key", src, start, f"{full}(…) stores something that names a profile ('{w}')"
                                + self._ident_note(sev), severity=sev)
                elif PROFILE_INTERP.search(args):
                    self.add_at("per-profile-name", src, start, f"{full}(…) uses a settings key built from a profile")
                elif not (name in self.SECURE_STORAGE_CALLS and not self.STORAGE_CALLS.match(name)
                          and "forKey" not in args) and (hit := self._secret_hit(src, a, b)):
                    # Secure storage is where a device secret belongs; preferences and defaults are not.
                    self.add_at("storage-key", src, start, f"{full}(…) stores '{hit[0]}', which holds {hit[1]}",
                                severity=hit[2])
                continue
            if name in self.FLOW_WRITES or (name == "write" and src.lang == "swift"
                                            and re.match(r"\s*(?:to|toFile)\s*:", args)):
                names = [n for n in re.findall(r"[A-Za-z_]\w*", qual) if n not in ("self", "this")][:1] \
                    if name == "write" else None
                if hit := self._secret_hit(src, a, b, names=names):
                    self.add_at("storage-key", src, start, f"{full}(…) writes '{hit[0]}', which holds {hit[1]}, to a "
                                "plain file", severity=hit[2])
            if name in self.FILE_CALLS or (name == "URL" and "fileURLWithPath" in args):
                if name in ("join", "resolve", "Path") and not re.search(r"['\"`]", args):
                    continue
                w, sev = self._revealing_name(src, a, b)
                flow = None if (w and not sev) or PROFILE_INTERP.search(args) else self._flow_hit(src, a, b, "file")
                if flow:
                    self._add_flow(src, start, full, flow)
                elif w:
                    self.add_at("file-name", src, start, f"{full}(…) uses a file name that names a profile ('{w}')"
                                + self._ident_note(sev), severity=sev)
                elif PROFILE_INTERP.search(args):
                    self.add_at("per-profile-name", src, start, f"{full}(…) builds a file name from a profile")
                continue
            if name in self.KEYSTORE_CALLS or (name == "Builder" and qual.endswith("KeyGenParameterSpec.")):
                w, sev = self._revealing_name(src, a, b)
                if w:
                    self.add_at("keystore-alias", src, start, f"{full}(…) uses a key alias that names a profile ('{w}')"
                                + self._ident_note(sev), severity=sev)
                elif PROFILE_INTERP.search(args):
                    self.add_at("per-profile-name", src, start, f"{full}(…) uses a key alias built from a profile")
                continue
            is_log = name in self.LOG_NAMES or (name in self.LOG_LEVELS and (
                self.LOG_RECEIVERS.search(qual or "^") or self.LOG_TAGGED.search(src.skel[max(0, start - 200):start])))
            if name == "call" and not (qual and self.LOG_RECEIVERS.search(qual)):
                is_log = False
            if name == "log" and not qual:
                is_log = src.lang in ("dart", "js")
            if is_log:
                w = revealing(args)
                if w:
                    self.add_at("log-leak", src, start, f"{full}(…) logs something that names a profile ('{w}')")
                elif hit := self._secret_hit(src, a, b):
                    self.add_at("log-leak", src, start, f"{full}(…) logs '{hit[0]}', which holds {hit[1]}",
                                severity=hit[2])
                elif flow := self._flow_hit(src, a, b, "log"):
                    self._add_flow(src, start, full, flow)
                continue
            if name in ("setData", "setPrimaryClip", "newPlainText", "setString", "setText", "setClipboard") and (
                "Clipboard" in qual or "clipboard" in qual.lower() or name in ("setPrimaryClip", "newPlainText")
            ):
                w = self._clipboard_secret(src, args)
                if w:
                    self.add_at("clipboard-seed", src, start, f"{full}(…) copies a {w} to the clipboard")
                elif hit := self._secret_hit(src, a, b, clipboard=True):
                    self.add_at("clipboard-seed", src, start, f"{full}(…) copies '{hit[0]}', which holds {hit[1]}")
                continue
            if name == "VaultConfig":
                ds = self._named(args, "deviceSecret") or self._named(args, "device_secret")
                if ds is None and not args.strip():
                    self.add_at("device-secret", src, start, "VaultConfig() without a device secret")
                elif ds is None and re.search(r"\w+\s*[:=]", args):
                    self.add_at("device-secret", src, start, "VaultConfig(…) without deviceSecret")
                elif ds is not None and ds in ("null", "nil", "None"):
                    self.add_at("device-secret", src, start, f"VaultConfig(…) with deviceSecret {ds}")
                elif ds is not None and (why := self._nullable_secret(src, self._arg_value(src, a, b, "deviceSecret"))):
                    self.add_at("device-secret", src, start, f"VaultConfig(…) takes its deviceSecret from {why}",
                                severity="warning")
                allow = self._named(args, "allowWithoutDeviceSecret") or self._named(args, "allow_without_device_secret")
                if allow in ("true", "True"):
                    self.add_at("device-secret", src, start,
                                "VaultConfig(…) allows decoys and panic PINs without a device secret")
                ms = self._int_arg(src, a, b, "minUnlockMs", "min_unlock_ms")
                if ms is not None and ms < MIN_UNLOCK_MS:
                    self.add_at("unlock-padding", src, start,
                                "VaultConfig(…) turns the minimum unlock time off (minUnlockMs 0)" if ms == 0 else
                                f"VaultConfig(…) lowers minUnlockMs to {ms} ms (default {MIN_UNLOCK_MS})",
                                severity=None if ms == 0 else "warning")
                continue
            if name in ("copy", "copyWith", "replace") and (
                    ds := self._named(args, "deviceSecret") or self._named(args, "device_secret")) is not None:
                if ds in ("null", "nil", "None"):
                    self.add_at("device-secret", src, start, f"{full}(…) clears the device secret (deviceSecret {ds})")
                elif why := self._nullable_secret(src, self._arg_value(src, a, b, "deviceSecret")):
                    self.add_at("device-secret", src, start, f"{full}(…) sets the deviceSecret from {why}",
                                severity="warning")
                continue
            if name == "KdfConfig":
                m = self._int_arg(src, a, b, "mCostKib", "m_cost_kib")
                t = self._int_arg(src, a, b, "tCost", "t_cost")
                weak = []
                if m is not None and m < KDF_DEFAULT_M:
                    weak.append(f"mCostKib {m} < {KDF_DEFAULT_M}")
                if t is not None and t < KDF_DEFAULT_T:
                    weak.append(f"tCost {t} < {KDF_DEFAULT_T}")
                if weak:
                    self.add_at("weak-kdf", src, start, f"KdfConfig(…) below the defaults: {', '.join(weak)}")
                continue
            if name in ("withStorage", "with_storage", "withStorageAndLockFile", "with_storage_and_lock_file") and (not qual or qual.endswith("Vault.")):
                self.add_at("app-storage", src, start, f"{full}(…) keeps the vault in storage the app implements")
                continue
            if name in self.TEXT_FIELDS and src.lang == "dart":
                self._check_dart_field(src, name, start, args)
            elif name in self.COMPOSE_FIELDS and src.lang == "kt":
                self._check_compose_field(src, name, start, args)
            elif name == "UITextField" and src.lang == "swift":
                self._check_uikit_field(src, start, b)
            elif name == "TextField" and src.lang == "swift":
                self._check_swiftui_field(src, start, args, b)

    CONST_RE = re.compile(r"\b(?:const\s+val|val|const|final|let|static\s+(?:const|final)\s+\w*|var)\s+"
                          r"([A-Za-z_]\w*)\s*(?::\s*[\w?]+\s*)?=\s*(['\"])((?:(?!\2)[^\\\n$]|\\.)*)\2")

    def _constants(self) -> dict[str, list[str]]:
        """String constants defined anywhere in the sources (`const val REAL_DIR = "r"`), by name."""
        if not hasattr(self, "_const_cache"):
            consts: dict[str, list[str]] = {}
            for src in self.sources:
                for m in self.CONST_RE.finditer(src.code):
                    consts.setdefault(m.group(1), []).append(m.group(3))
            self._const_cache = consts
        return self._const_cache

    def _revealing_name(self, src: Source, a: int, b: int) -> tuple[str | None, str | None]:
        """A revealing word in a name argument: an error when it is in a string or in the value of a string constant
        the argument uses (what lands on disk), a warning when it is only in identifiers whose value the scan cannot
        see (`profilePaths.realDir()`)."""
        literal = "".join(c if c != k else " " for c, k in zip(src.code[a:b], src.skel[a:b]))
        idents = re.findall(r"[A-Za-z_]\w*", src.skel[a:b])
        consts = self._constants()
        values = " ".join(v for i in idents for v in consts.get(i, []))
        w = revealing(literal + " " + values)
        if w:
            return w, None
        unresolved = " ".join(i for i in idents if i not in consts)
        w = revealing(unresolved)
        return (w, "warning") if w else (None, None)

    @staticmethod
    def _ident_note(severity: str | None) -> str:
        return "; only an identifier says so: check the value it holds" if severity == "warning" else ""

    # ---- data flow for file names and log messages: helpers, parameters and fields
    FLOW_HOPS = 3         # steps followed from the call: a helper's value, a field's assignment, a call site
    FLOW_PARAM_HOPS = 2   # of those, how many may go from a parameter to the argument at a call site
    FLOW_VISITS = 60      # names looked at for one call
    FLOW_SITES = 30       # call sites kept per function name
    FLOW_DECLS = 4000     # calls per file inspected for declarations
    STRING_LIT = re.compile(r"""(['"`])((?:(?!\1)[^\\\n]|\\.)*)\1""")
    INTERP = re.compile(r"\$\{?\s*([A-Za-z_]\w*)|\\\(\s*([A-Za-z_]\w*)")
    # Names that are never a helper or field: keywords, the file and log calls themselves, common members.
    FLOW_SKIP = {
        "if", "else", "for", "while", "when", "switch", "return", "await", "async", "new", "this", "self", "super",
        "null", "nil", "true", "false", "try", "let", "val", "var", "final", "const", "String", "int", "in", "is",
        "as", "it", "dir", "path", "join", "File", "Directory", "Path", "Uri", "URL", "toString", "toLowerCase",
        "toUpperCase", "trim", "format", "replace", "plus", "joinToString", "toList",
    }
    DECL_MODS = {"static", "final", "public", "private", "protected", "abstract", "override", "async", "const",
                 "external", "factory", "synchronized", "native", "default", "late", "sealed", "open", "internal"}
    DECL_NOT_TYPE = {"return", "await", "new", "throw", "else", "case", "in", "is", "as", "yield", "do"}
    CONTROL = {"if", "for", "while", "switch", "catch", "when", "synchronized", "guard", "return", "super", "this"}
    # What follows a declaration's `)`: return type, `throws`, `async`, then the body or the initialiser list.
    DECL_BODY = re.compile(r"\)[\w\s<>?.:\[\],\-*]*(\{|=>|=(?![=>])|;)")
    TYPE_HEAD = re.compile(r"\b(?:class|struct|actor|enum|object|extension)\s+(\w+)")
    FIELD_DECL = r"(?m)^[ \t]*(?:[\w@<>?,.\[\]]+[ \t]+){1,4}%s\b[ \t]*(?::[^=\n;]*)?(?:=(?![=>])|;|$)"

    @staticmethod
    def _split_params(text: str) -> list[str]:
        out, depth, cur = [], 0, []
        for c in text:
            if c in "(<":
                depth += 1
            elif c in ")>" and depth:
                depth -= 1
            if c == "," and depth == 0:
                out.append("".join(cur))
                cur = []
            else:
                cur.append(c)
        if "".join(cur).strip():
            out.append("".join(cur))
        return out

    def _param(self, lang: str, text: str) -> tuple[str, str] | None:
        """(label, name) of one declared parameter, or None."""
        head = re.split(r"=(?![=>])", re.sub(r"@\w+", " ", text))[0].replace("this.", " ").replace("super.", " ")
        words = (head.split(":", 1)[0] if lang in ("kt", "swift") and ":" in head else head).split()
        words = [w for w in words if w not in ("required", "final", "val", "var", "vararg", "inout", "const", "late")]
        if not words:
            return None
        return (words[0] if lang == "swift" else words[-1], words[-1])

    def _decls(self, src: Source) -> list[dict]:
        """Functions and constructors of a file: name, kind ("fn" or "ctor"), parameters and body span."""
        if hasattr(src, "_decl_cache"):
            return src._decl_cache
        out: list[dict] = []
        for i, (name, qual, start, a, b) in enumerate(src.calls()):
            if i >= self.FLOW_DECLS:
                break
            if name in self.CONTROL:
                continue
            prefix = src.skel[max(src.skel.rfind("\n", 0, start) + 1, start - 160):start].replace(", ", ",")
            tokens = [t for t in prefix.split() if t not in self.DECL_MODS and not t.startswith("@")]
            kind = None
            if re.search(r"\b(?:fun|func)\s+(?:<[^>]*>\s*)?(?:\w+(?:<[^>]*>)?\??\.)?$", prefix):
                kind = "fn"
            elif src.lang == "kt" and prefix.split()[-1:] == ["class"]:
                kind = "ctor"
            elif src.lang == "swift" and name == "init":
                kind = "ctor"
            elif src.lang in ("dart", "java") and not qual and len(tokens) <= 1 and not (
                    tokens and tokens[0] in self.DECL_NOT_TYPE):
                kind = "fn" if tokens else ("ctor" if name[:1].isupper() else None)
            if kind is None:
                continue
            raw = self._split_params(re.sub(r"[{}\[\]]", " ", src.skel[a:b]))
            m = self.DECL_BODY.match(src.skel, b, b + 300)
            term = m.group(1) if m else ""
            if kind == "fn" and term not in ("{", "=>", "="):
                continue
            if kind == "ctor" and src.lang != "kt" and (
                    term not in ("{", "=", "=>") and not (term == ";" and any("this." in p for p in raw))):
                continue
            body = None
            if m and term == "{":
                body = (m.start(1), _skip_group(src.skel, m.start(1), "{", "}"))
            elif m and term in ("=>", "="):
                body = (m.start(1), self._expr_end(src, m.start(1) + len(term)))
            params = [p for p in (self._param(src.lang, t) for t in raw) if p]
            out.append({"name": name, "kind": kind, "params": params, "body": body, "start": start, "close": b})
        src._decl_cache = out
        return out

    def _type_body(self, src: Source, pos: int) -> tuple[int, int, str] | None:
        """(open, end, name) of the innermost class-like body around pos."""
        if not hasattr(src, "_type_cache"):
            bodies: list[tuple[int, int, str]] = []
            stack: list[tuple[int, str | None]] = []
            begin = 0
            for i, c in enumerate(src.skel):  # one pass; the type words sit in the text since the last boundary
                if c == "{":
                    tm = None
                    for tm in self.TYPE_HEAD.finditer(src.skel, begin, i):
                        pass
                    stack.append((i, tm.group(1) if tm else None))
                    begin = i + 1
                elif c == "}":
                    if stack:
                        open_i, name = stack.pop()
                        if name:
                            bodies.append((open_i, i + 1, name))
                    begin = i + 1
                elif c == ";":
                    begin = i + 1
            src._type_cache = bodies
        inside = [t for t in src._type_cache if t[0] <= pos < t[1]]
        return max(inside, key=lambda t: t[0]) if inside else None

    def _func_at(self, src: Source, pos: int) -> dict | None:
        """The innermost function or constructor whose body holds pos (the 64 bodies before it are looked at)."""
        if not hasattr(src, "_body_cache"):
            src._body_cache = sorted((d["body"][0], d["body"][1], i) for i, d in enumerate(self._decls(src))
                                     if d["body"])
        bodies = src._body_cache
        k = bisect.bisect_right(bodies, (pos, len(src.skel) + 1, 0))
        for start, end, i in reversed(bodies[max(0, k - 64):k]):
            if start <= pos < end:
                return self._decls(src)[i]
        return None

    def _ctor_scope(self, src: Source, d: dict) -> tuple[int, int, str] | None:
        """(start, end, class name) of the class a constructor belongs to."""
        if src.lang == "kt":
            m = re.match(r"\)[^{};]*\{", src.skel[d["close"]:d["close"] + 400])
            end = _skip_group(src.skel, d["close"] + m.end() - 1, "{", "}") if m else d["close"]
            return d["close"], end, d["name"]
        body = self._type_body(src, d["start"])
        return (body[0], body[1], body[2] if d["name"] == "init" else d["name"]) if body else None

    def _sites(self, name: str, lang: str) -> list[tuple[Source, list[tuple[int, int]]]]:
        """Argument spans of the calls of `name` in files of the same language family (declarations excluded)."""
        if not hasattr(self, "_site_index"):
            index: dict[str, list] = {}
            for s in self.sources:
                skip = {d["start"] for d in self._decls(s)}
                for n, _q, start, a, b in s.calls():
                    if start not in skip and len(index.setdefault(n, [])) < self.FLOW_SITES:
                        index[n].append((s, a, b))
            self._site_index = index
        family = self.FAMILIES.get(lang)
        return [(s, self._args(s.skel, a, b)) for s, a, b in self._site_index.get(name, [])
                if self.FAMILIES.get(s.lang) == family]

    def _site_values(self, src: Source, d: dict, param: str, site_name: str) -> list[tuple[Source, str, int]]:
        """The expressions passed for `param` of declaration d at calls of `site_name`."""
        names = [p[1] for p in d["params"]]
        label, index = d["params"][names.index(param)][0], names.index(param)
        out = []
        for s, spans in self._sites(site_name, src.lang):
            for k, (x, y) in enumerate(spans):
                text = s.skel[x:y]
                lab = re.match(r"\s*([A-Za-z_]\w*)\s*[:=](?![=:])\s*", text)
                if lab and lab.group(1) in (label, param):
                    out.append((s, s.code[x + lab.end():y].strip(), x + lab.end()))
                elif not lab and k == index:
                    out.append((s, s.code[x:y].strip(), x))
        return out

    def _flow_local(self, src: Source, name: str, body: tuple[int, int, str] | None) -> list:
        """What the name stands for in this file: its variable or function, or the assignments to a field of the
        class `body`."""
        out: list[tuple[Source, str, int, int]] = []
        n = re.escape(name)
        declared = len(re.findall(self.VAR_DEF + n + r"\b(?!\s*\()", src.skel)) + sum(
            1 for d in self._decls(src) if d["kind"] == "fn" and d["name"] == name)
        if declared <= 1 and (value := self._definition(src, name)) and value.strip():
            out.append((src, value, max(src.code.find(value), 0), 0))
        # A field is declared directly in the class body around the use; its assignments are in that body too.
        lo, hi = (body[0], body[1]) if body else (0, len(src.skel))
        if any(lo <= m.start() < hi and self._type_scope(src, m.start())
               for m in re.finditer(self.FIELD_DECL % n, src.skel)):
            for m in re.finditer(rf"(?:\b(?:this|self)\s*\.\s*|(?<![\w.])){n}\s*(?:\?\?)?=(?![=>])\s*", src.skel):
                text = src.code[m.end():self._expr_end(src, m.end())]
                if lo <= m.start() < hi and text.strip() and all(text != o[1] for o in out) and len(out) < 8:
                    out.append((src, text, m.end(), 0))
        return out

    def _flow_resolve(self, src: Source, name: str, pos: int, phops: int) -> list[tuple[Source, str, int, int]]:
        """Where the value of `name` at pos comes from: (file, expression, position, 1 if through a call site)."""
        fn = self._func_at(src, pos)
        if fn and name in [p[1] for p in fn["params"]]:
            if phops >= self.FLOW_PARAM_HOPS:
                return []
            site = fn["name"] if fn["kind"] == "fn" else (self._ctor_scope(src, fn) or (0, 0, fn["name"]))[2]
            return [(s, t, p, 1) for s, t, p in self._site_values(src, fn, name, site)]
        body = self._type_body(src, pos)
        key = (id(src), name, body[0] if body else -1)
        if key not in self._flow_cache:
            src._flow_left -= len(src.skel) // 1000
            self._flow_cache[key] = self._flow_local(src, name, body) if src._flow_left > 0 else []
        out = list(self._flow_cache[key])
        for d in self._decls(src):
            if d["kind"] == "ctor" and name in [p[1] for p in d["params"]]:
                scope = self._ctor_scope(src, d)
                if scope and scope[0] <= pos < scope[1]:
                    out += [(s, t, p, 1) for s, t, p in self._site_values(src, d, name, scope[2])]
        return out

    @classmethod
    def _flow_names(cls, text: str) -> list[str]:
        """Names a value uses, including those interpolated into its strings."""
        text = cls.STRING_LIT.sub(lambda m: " " + " ".join(a or b for a, b in cls.INTERP.findall(m.group(2))) + " ",
                                  text)
        names = []
        for m in re.finditer(r"[A-Za-z_]\w*", text):
            end = m.end()
            if m.group(0) in cls.FLOW_SKIP:
                continue
            call = re.compile(r"\s*\(").match(text, end)
            if call:
                end = _skip_group(text, call.end() - 1, "(", ")")
            # A name used as a receiver (`helper().name(x)`) is not the value: the member's result is.
            if re.compile(r"\s*[?!]?\.\s*[A-Za-z_]").match(text, end):
                continue
            names.append(m.group(0))
        return list(dict.fromkeys(names))[:12]

    DIAGNOSTIC = re.compile(r"\b(?:checkNotNull|requireNotNull|require|check|error|precondition|preconditionFailure|"
                            r"fatalError|assert|assertionFailure|throw\s+\w+|StateError|ArgumentError|AssertionError|"
                            r"IllegalStateException|IllegalArgumentException)\s*\(")

    @classmethod
    def _without_diagnostics(cls, text: str) -> str:
        """The expression without the message arguments of checks that fail (`checkNotNull(x) { "closed" }`): that
        text is a diagnostic, not what the expression returns."""
        out, pos = [], 0
        for m in cls.DIAGNOSTIC.finditer(text):
            if m.start() < pos:
                continue
            end = _skip_group(text, m.end() - 1, "(", ")")
            tail = re.match(r"\s*\{", text[end:end + 8])
            if tail:
                end = _skip_group(text, end + tail.end() - 1, "{", "}")
            out.append(text[pos:m.start()])
            pos = end
        return "".join(out) + text[pos:]

    def _flow_hit(self, src: Source, a: int, b: int, kind: str) -> tuple[str, str | None, str] | None:
        """A profile-revealing value that a name in src.code[a:b] stands for through helpers, fields or parameters
        (`kind` is "file" or "log"): (rule, word, name used at the call), or None."""
        queue = [(src, n, a, 0, 0, n) for n in self._flow_names(src.code[a:b])]
        seen: set[tuple[int, str, int]] = set()
        i = 0
        while i < len(queue) and i < self.FLOW_VISITS and src._flow_left > 0:
            s, name, pos, hops, phops, via = queue[i]
            i += 1
            src._flow_left -= 1
            if (id(s), name, pos) in seen:
                continue
            seen.add((id(s), name, pos))
            for s2, text, pos2, ph in self._flow_resolve(s, name, pos, phops):
                text = self._without_diagnostics(text)
                literal = " ".join(m.group(2) for m in self.STRING_LIT.finditer(text))
                if kind == "log":
                    w = revealing(text)
                    rule = "log-leak"
                else:
                    w = revealing(literal)
                    rule = "file-name"
                    if not w and PROFILE_INTERP.search(text):
                        rule = "per-profile-name"
                if w or rule == "per-profile-name":
                    return rule, w, via
                if hops + 1 < self.FLOW_HOPS:
                    queue += [(s2, n, pos2, hops + 1, phops + ph, via) for n in self._flow_names(text)]
        return None

    def _add_flow(self, src: Source, start: int, full: str, flow: tuple[str, str | None, str]) -> None:
        rule, w, via = flow
        what = {"file-name": "uses a file name that names a profile", "log-leak": "logs something that names a profile",
                "per-profile-name": "builds a file name from a profile"}[rule]
        word = f" ('{w}')" if w else ""
        self.add_at(rule, src, start, f"{full}(…) {what}{word}, reached through `{via}`")

    def _tainted(self, src: Source) -> dict[str, str]:
        """Local names assigned from something seed-like in this file (one step of data flow)."""
        if not hasattr(src, "_taint"):
            taint: dict[str, str] = {}
            for _ in range(2):  # a second pass follows `final b = a;` after `final a = seed;`
                for m in ASSIGN_RE.finditer(src.code):
                    rhs = m.group(2)
                    w = seed_like(rhs) or next((taint[x] for x in re.findall(r"[A-Za-z_]\w*", rhs) if x in taint), None)
                    if w:
                        taint.setdefault(m.group(1), w)
            src._taint = taint
        return src._taint

    # ---- secrets followed through assignments (one function deep, inside one file)
    FLOW_LANGS = ("dart", "kt", "swift")
    FLOW_PIN_CALLS = re.compile(r"\b(?:unlock|openAdmin|open_admin)\s*\(")
    FLOW_DECL = re.compile(r"\b(?:final|var|val|let|const|late)\b([^=;\n(){}]{0,200})=(?![=>])[ \t]*(?:\n[ \t]*)?([^;\n]+)")
    FLOW_ASSIGN = re.compile(r"(?:^|[;{}\n])[ \t]*((?:(?:this|self)[ \t]*\.[ \t]*)?)([A-Za-z_]\w*)[ \t]*=(?![=>])[ \t]*"
                             r"([^;\n]+)")
    # Conversions that keep the value: `pin.trim()`, `utf8.encode(pin)`, `Data(pin.utf8)`. Any other call hides it.
    FLOW_PASS = {"toString", "trim", "toByteArray", "toCharArray", "encode", "utf8", "Data", "String", "Uint8List",
                 "fromList", "encodeToByteArray", "copyOf", "base64Encode"}
    # `pinLength`, `pinFocusNode`: names with a PIN word that are not the PIN.
    FLOW_NOT_PIN = {"count", "length", "len", "size", "number", "num", "total", "max", "min", "hint", "label", "title",
                    "style", "theme", "error", "errors", "attempts", "digits", "focus", "node", "key", "form", "field",
                    "dots", "keyboard", "policy", "is", "has", "enabled", "valid", "required", "changed", "mode"}
    FLOW_DERIVED = re.compile(r"==|!=|<=|>=|&&|\|\||\.\s*(?:length|size|count|isEmpty|isNotEmpty|isBlank|hashCode)\b")
    FLOW_INTERP = re.compile(r"\$\{([^}\n]*)\}|\$([A-Za-z_]\w*)|\\\(([^)\n]*)\)")
    FLOW_WRITES = {"writeAsString", "writeAsBytes", "writeText", "writeBytes", "appendText", "appendBytes"}

    @staticmethod
    def _secret_kind(ident: str) -> tuple[str, str | None] | None:
        """What a name says it holds: (description, severity), or None for a neutral name. Profile words are
        a warning like other rules that only have an identifier to go on."""
        ws = words(ident)
        if "device" in ws and "secret" in ws:
            return "the device secret", None
        if {"pin", "pins", "passcode"} & set(ws) and not set(ws) & Scanner.FLOW_NOT_PIN:
            return "the PIN", None
        if w := seed_like(ident):
            return f"a secret ('{w}')", None
        if w := revealing(ident):
            return f"profile data ('{w}')", "warning"
        return None

    FLOW_PROPERTY = re.compile(r"\s*[?!]?\s*\.\s*(?:length|size|count|isEmpty|isNotEmpty|isBlank|hashCode)\b")

    def _flow_idents(self, src: Source, a: int, b: int, passing: bool, sink: bool = False) -> list[str]:
        """Names used in src[a:b], with those in string interpolations. `passing`: only names whose value can still
        be the secret, that is outside calls except the conversions in FLOW_PASS."""
        out: list[str] = []
        stack: list[bool] = []
        prev = ""
        for m in re.finditer(r"[A-Za-z_]\w*|[(\[{)\]}]", src.skel[a:b]):
            t = m.group(0)
            if t in "([{":
                stack.append(t == "(" and prev in self.FLOW_PASS)
            elif t in ")]}":
                if stack:
                    stack.pop()
            elif not passing or all(stack):
                # A sink sees the value itself: not its length, not a call to a function named after it.
                rest = src.skel[a + m.end():a + m.end() + 40]
                if not (sink and (self.FLOW_PROPERTY.match(rest) or rest.lstrip().startswith("("))):
                    out.append(t)
            prev = t
        if sink and re.search(r"==|!=|<=|>=", src.skel[a:b]):
            return []  # a comparison is a boolean
        for m in self.FLOW_INTERP.finditer(src.code[a:b]):
            inner = " ".join(g or "" for g in m.groups())
            out += [n.group(0) for n in re.finditer(r"[A-Za-z_]\w*", inner)
                    if not (sink and self.FLOW_PROPERTY.match(inner[n.end():]))]
        return out

    def _flow(self, src: Source) -> dict[str, list[list]]:
        """Neutrally named variables and fields that hold a secret: name -> [start, end of scope, kind, rhs span, own
        name is neutral] per definition. A value comes from a secret by name (`val x = pin`) or goes to one (`x` is
        passed to `unlock`); a second step follows `val y = x`. The scope of a local ends with its block."""
        if hasattr(src, "_flow"):
            return src._flow
        defs: dict[str, list[list]] = {}
        src._flow = defs
        if src.lang not in self.FLOW_LANGS:
            return defs
        found = []
        for m in self.FLOW_DECL.finditer(src.skel):
            names = re.findall(r"[A-Za-z_]\w*", m.group(1).split(":")[0])
            if names:
                found.append((m.start(1), names[-1], m.start(2), m.end(2), False))
        for m in self.FLOW_ASSIGN.finditer(src.skel):
            if not src.skel[m.start(3):m.end(3)].rstrip().endswith(","):  # `name = value,` is a named argument
                wide = bool(m.group(1)) or m.group(2).startswith("_")
                found.append((m.start(2), m.group(2), m.start(3), m.end(3), wide))
        found.sort()
        closes: dict[int, int] = {}
        opens: list[int] = []
        for m in re.finditer(r"[{}]", src.skel):
            if m.group(0) == "{":
                opens.append(m.start())
            elif opens:
                closes[opens.pop()] = m.start()
        # Enclosing block of each definition in one sweep over the braces.
        braces = sorted([(o, 1) for o in closes] + [(c, -1) for c in closes.values()])
        stack: list[int] = []
        k = 0
        for pos, name, a, b, wide in found:
            while k < len(braces) and braces[k][0] < pos:
                if braces[k][1] == 1:
                    stack.append(braces[k][0])
                elif stack:
                    stack.pop()
                k += 1
            end = len(src.skel) if wide or not stack else closes[stack[-1]]
            rhs_ok = not self.FLOW_DERIVED.search(src.skel[a:b])
            defs.setdefault(name, []).append([0 if wide else pos, end, None, (a, b) if rhs_ok else None,
                                              self._secret_kind(name) is None, pos])
        # The PIN passed to unlock or openAdmin.
        pin_uses = []
        for m in self.FLOW_PIN_CALLS.finditer(src.skel):
            close = _skip_group(src.skel, m.end() - 1, "(", ")", m.end() + CALL_SCAN_LIMIT)
            spans = self._args(src.skel, m.end(), close - 1)
            labelled = [s for s in spans if re.match(r"\s*pin\s*[:=]", src.skel[s[0]:s[1]])]
            for a, b in (labelled or spans[:1]):
                pin_uses.append((m.start(), a, b))
        for _ in range(3):
            changed = False
            for name, items in defs.items():
                for d in items:
                    if d[2] is None and d[4] and d[3]:
                        for n in self._flow_idents(src, *d[3], passing=True):
                            kind = self._secret_kind(n) or self._flow_kind(defs, n, d[5])
                            if kind:
                                d[2], changed = kind, True
                                break
            for pos, a, b in pin_uses:
                for n in self._flow_idents(src, a, b, passing=False):
                    d = self._flow_def(defs, n, pos)
                    while d is not None and d[4] and d[2] is None:
                        d[2], changed = ("the PIN", None), True
                        # `val v = controller.text` is the PIN, and so is what it was copied from.
                        nxt = [x for x in self._flow_idents(src, *d[3], passing=True)] if d[3] else []
                        d = next((e for e in (self._flow_def(defs, x, d[5]) for x in nxt) if e is not None), None)
            if not changed:
                break
        return defs

    @staticmethod
    def _flow_def(defs: dict[str, list[list]], name: str, pos: int) -> list | None:
        """The definition of `name` in scope at pos: the nearest one that starts before pos and has not ended."""
        for d in reversed(defs.get(name, ())):
            if d[0] < pos <= d[1] and d[5] != pos:
                return d
        return None

    def _flow_kind(self, defs: dict[str, list[list]], name: str, pos: int):
        d = self._flow_def(defs, name, pos)
        return d[2] if d else None

    def _secret_hit(self, src: Source, a: int, b: int, names: list[str] | None = None, clipboard: bool = False):
        """(name, what it holds, severity) for the first secret variable among the names in src[a:b], or None."""
        if src.lang not in self.FLOW_LANGS:
            return None
        defs = self._flow(src)
        if names is None:
            names = self._flow_idents(src, a, b, passing=False, sink=True)
        for n in dict.fromkeys(names):
            d = self._flow_def(defs, n, a)
            kind = d[2] if d is not None and d[2] and d[4] else self._secret_kind(n)  # an alias, or the secret itself
            if kind and not (clipboard and kind[1]):
                return n, kind[0], kind[1]
        return None

    def _clipboard_secret(self, src: Source, args: str) -> str | None:
        w = seed_like(args)
        if w:
            return w
        # Only what is evaluated: string interpolation counts, the text of plain literals does not.
        evaluated = re.sub(r"(['\"`])(?:(?!\1)[^\\$\n]|\\.)*\1", " ", args)
        for name in re.findall(r"[A-Za-z_]\w*", args):
            if name in self._tainted(src):
                return f"{self._tainted(src)[name]} (via '{name}')"
        ws = set(words(evaluated))
        if ws & CLIP_PUBLIC_WORDS:
            return None
        hit = sorted(ws & CLIP_SECRET_WORDS)
        return f"secret ('{hit[0]}')" if hit else None

    def _check_dart_field(self, src: Source, name: str, start: int, args: str) -> None:
        obscure = self._named(args, "obscureText")
        sensitive = (obscure is not None and obscure != "false") or bool(set(words(args)) & PIN_WORDS)
        if not sensitive:
            return
        missing = [p for p in ("enableIMEPersonalizedLearning", "enableSuggestions", "autocorrect")
                   if self._named(args, p) in (None, "true")]
        if "enableIMEPersonalizedLearning" in missing:
            self.add_at("pin-keyboard", src, start,
                        f"{name} for a PIN/seed does not turn off: {', '.join(missing)}")
        elif missing:
            self.add_at("pin-keyboard", src, start, f"{name} for a PIN/seed does not turn off: {', '.join(missing)}",
                        severity="warning")
        m = re.search(r"onChanged\s*:\s*", args)
        if not m:
            return
        handler = args[m.end():m.end() + 600]
        # A tear-off (`onChanged: _onPinChanged`): look at the body of the function it names in the same file.
        t = re.match(r"([A-Za-z_]\w*)\s*(?:[,)]|$)", handler)
        if t:
            d = re.search(r"(?<![\w.])" + re.escape(t.group(1)) + r"\s*\([^()]*\)\s*(?:async\s*)?(?:\{|=>)", src.code)
            if d:
                handler = src.code[d.end():d.end() + 600]
        if re.search(r"\.length\s*(?:==|>=)\s*\w+", handler):
            self.add_at("pin-auto-submit", src, start, f"{name}.onChanged compares the input length")

    COMPOSE_FIELDS = {"TextField", "OutlinedTextField", "BasicTextField", "SecureTextField",
                      "OutlinedSecureTextField", "BasicSecureTextField"}
    COMPOSE_PASSWORD = re.compile(r"PasswordVisualTransformation|KeyboardType\s*\.\s*\w*Password\b")

    def _compose_scopes(self) -> None:
        """Recognize direct trailing lambdas and the expression-bodied wrapper in INTEGRATION §3."""
        self._compose_ranges = {}
        self._compose_flag = False
        wrappers = set()
        kotlin = [s for s in self.sources if s.lang == "kt"]
        for src in kotlin:
            if "InterceptPlatformTextInput" not in src.skel:
                continue
            for name, _, start, a, b in src.calls():
                if name != "InterceptPlatformTextInput":
                    continue
                args = src.skel[a:b]
                if not re.search(r"\bIME_FLAG_NO_PERSONALIZED_LEARNING\b", args):
                    continue
                self._compose_flag = True
                self._record_content(src, b + 1)
                before = src.skel[max(0, start - 500):start]
                wrapper = re.search(r"\bfun\s+(\w+)\s*\([^{}=]*\)\s*=\s*$", before)
                if wrapper and re.search(r"\bcontent\s*=\s*content\b", args):
                    wrappers.add(wrapper[1])
        if not wrappers:
            return
        for src in kotlin:
            for m in re.finditer(r"\b(\w+)\s*(?:\(\s*\)\s*)?(?=\{)", src.skel):
                if m[1] in wrappers:
                    self._record_content(src, m.end())

    def _record_content(self, src: Source, pos: int) -> None:
        while pos < len(src.skel) and src.skel[pos].isspace():
            pos += 1
        if src.skel.startswith("{", pos):
            end = _skip_group(src.skel, pos, "{", "}", pos + CALL_SCAN_LIMIT)
            self._compose_ranges.setdefault(src, []).append((pos, end))

    def _check_uikit_field(self, src: Source, start: int, end: int) -> None:
        before = src.skel[max(0, start - 150):start]
        binding = re.search(r"\b(\w+)\s*(?::\s*UITextField\s*)?=\s*$", before)
        if not binding:
            return
        field = binding[1]
        ws = set(words(field))
        if not ws & PIN_WORDS:
            return
        # Only credit assignments to this instance in the same straight-line setup.
        body = re.split(r"[{}]|\b" + re.escape(field) + r"\s*=(?!=)", src.skel[end + 1:end + 2000], maxsplit=1)[0]
        prefix = r"\b" + re.escape(field) + r"\s*\.\s*"
        secure = re.findall(prefix + r"isSecureTextEntry\s*=\s*(\w+)", body)
        if secure and secure[-1] == "true":
            return
        if ws & {"pin", "password", "passcode"}:
            problem = "set isSecureTextEntry = true"
        else:
            correction = re.findall(prefix + r"autocorrectionType\s*=\s*\.(\w+)", body)
            if correction and correction[-1] == "no":
                return
            problem = "set autocorrectionType = .no"
        self.add_at("pin-keyboard", src, start, f"UITextField {field}: {problem}", severity="warning")

    def _scan_text_inputs(self, src: Source) -> None:
        for m in re.finditer(r"<TextInput\b", src.skel):
            # Skip JSX expressions, including arrows and nested objects, before looking for the tag end.
            i = m.end()
            limit = min(len(src.skel), i + CALL_SCAN_LIMIT)
            while i < limit and src.skel[i] != ">":
                i = _skip_group(src.skel, i, "{", "}", limit) if src.skel[i] == "{" else i + 1
            if i == limit:
                continue
            props = src.skel[m.end():i]
            ws = set(words(src.code[m.end():i]))
            if not ws & PIN_WORDS:
                continue
            if re.search(r"\ssecureTextEntry(?:\s*=\s*\{\s*true\s*\}|(?=[\s/]|$)(?!\s*=))", props):
                continue
            if ws & {"pin", "password", "passcode"}:
                missing = ["secureTextEntry"]
            else:
                missing = [key + "={false}" for key in ("autoCorrect", "spellCheck")
                           if not re.search(r"\s" + key + r"\s*=\s*\{\s*false\s*\}", props)]
            if missing:
                self.add_at("pin-keyboard", src, m.start(), "TextInput: set " + ", ".join(missing),
                            severity="warning")

    def _check_compose_field(self, src: Source, name: str, start: int, args: str) -> None:
        secure = name.endswith("SecureTextField")
        password = secure or bool(self.COMPOSE_PASSWORD.search(args))
        if not password and not set(words(args)) & PIN_WORDS:
            return
        missing = []
        if not self._compose_flag:
            missing.append("IME_FLAG_NO_PERSONALIZED_LEARNING (set it in an InterceptPlatformTextInput interceptor)")
        elif not any(a < start < b for a, b in self._compose_ranges.get(src, ())):
            missing.append("personalized learning (verify the interceptor wraps this field)")
        # Password keyboard types (and the secure fields' defaults) already turn autocorrect off.
        if not password and not re.search(r"(?<![\w.])autoCorrect(?:Enabled)?\s*=\s*false\b", args):
            missing.append("autoCorrectEnabled = false")
        if not missing:
            return
        severity = None if missing[0].startswith("IME_FLAG") else "warning"
        self.add_at("pin-keyboard", src, start, f"{name} for a PIN/seed: check {', '.join(missing)}",
                    severity=severity)

    def _check_swiftui_field(self, src: Source, start: int, args: str, end: int) -> None:
        # SecureField is the right control for a PIN: obscured, and iOS swaps custom keyboards for the system one
        # in secure fields. A plain TextField is only a warning: Apple does not document whether its keyboard learns.
        ws = set(words(args))
        if not ws & PIN_WORDS:
            return
        chain = src.code[end + 1: end + 400]
        chain = chain[: m.start()] if (m := re.search(r"\n\s*\n|(?<![\w.])(?:TextField|SecureField)\s*\(", chain)) \
            else chain
        problems = []
        if ws & {"pin", "passcode", "password"}:
            problems.append("use SecureField for a PIN")
        elif not re.search(r"\.autocorrectionDisabled\(\s*(?:true)?\s*\)", chain):
            problems.append("add .autocorrectionDisabled()")
        if not any("shouldAllowExtensionPointIdentifier" in s.code
                   for s in self.sources if s.lang in ("swift", "objc")):
            problems.append("reject custom keyboards "
                            "(application(_:shouldAllowExtensionPointIdentifier:) → .keyboard)")
        if problems:
            self.add_at("pin-keyboard", src, start, f"TextField for a PIN/seed: {'; '.join(problems)}",
                        severity="warning")

    def _scan_keychain(self, src: Source) -> None:
        if src.lang not in ("swift", "objc"):
            return
        attr = r"kSecAttr(?:Service|Account|Label|ApplicationTag|ApplicationLabel|Generic)\b"
        forms = (
            # Swift and Objective-C dictionary literals: `kSecAttrService as String: value`, `(id)kSecAttrAccount: value`
            re.compile(attr + r"[^:\n,]*:\s*([^,\]\n]+)"),
            # Objective-C: CFDictionarySetValue(dict, kSecAttrService, value)
            re.compile(r"CFDictionarySetValue\s*\(\s*[^,]+,\s*" + attr + r"\s*,\s*([^\n;]+?)\)\s*;"),
            # Objective-C: [dict setObject:value forKey:(__bridge id)kSecAttrService]
            re.compile(r"setObject\s*:\s*([^\n;]+?)\s+forKey\s*:\s*(?:\([^)]*\)\s*)?" + attr),
        )
        found = sorted((m.start(), m.group(1)) for f in forms for m in f.finditer(src.code))
        for start, value in found:
            value = value.strip()
            w = revealing(value)
            if w:
                self.add_at("keystore-alias", src, start, f"Keychain item name names a profile ('{w}')")
            elif PROFILE_INTERP.search(value) or re.search(r"\w*[pP]rofile\w*", value):
                self.add_at("per-profile-name", src, start, "Keychain item name is built from a profile")

    FILE_LITERAL = re.compile(r"['\"]([\w./ -]*\.(?:db|sqlite|sqlite3|realm|isar|hive|json|dat|bin|keys|wallet|"
                              r"txt|log|plist|xml|cache|wal|lock))['\"]")

    def _scan_misc(self, src: Source) -> None:
        # file-name-looking literals anywhere
        for m in self.FILE_LITERAL.finditer(src.code):
            w = revealing(m.group(1))
            if w and not self._already(src, m.start(), "file-name"):
                self.add_at("file-name", src, m.start(), f"File name '{m.group(1)}' names a profile ('{w}')")
        # Swift / RN clipboard assignments
        for m in re.finditer(r"UIPasteboard\.general\.(?:string|strings|items)\s*=\s*([^\n]+)", src.code):
            w = seed_like(m.group(1))
            if w:
                self.add_at("clipboard-seed", src, m.start(), f"UIPasteboard copies a {w}")
        if src.lang == "dart":
            for m in re.finditer(r"\bonCompleted\s*:", src.code):
                self.add_at("pin-auto-submit", src, m.start(),
                            "onCompleted fires when the N-th digit is typed; make sure it does not check the PIN")

    def _already(self, src: Source, pos: int, rule: str) -> bool:
        line = src.line_of(pos)
        return any(f.rule in (rule, "per-profile-name") and f.path == src.rel and f.line == line for f in self.findings)

    # ---- Android
    ANDROID = "{http://schemas.android.com/apk/res/android}"

    def app_manifests(self) -> list[str]:
        out = []
        for p in self.manifests:
            parts = p.replace("\\", "/").split("/")
            if any(x in ("debug", "profile", "androidTest", "test") for x in parts):
                continue
            t = self._read_text(p) or ""
            if "android.intent.category.LAUNCHER" in t and "<application" in t:
                out.append(p)
        return out

    def _xml_rules(self, manifest: str, ref: str | None) -> tuple[str | None, ET.Element | None]:
        if not ref or not ref.startswith("@xml/"):
            return None, None
        path = os.path.join(os.path.dirname(manifest), "res", "xml", ref[5:] + ".xml")
        if not os.path.lexists(path):
            return path, None
        return path, self._xml_root(path)

    @staticmethod
    def _limits(el: ET.Element | None) -> bool:
        return el is not None and (el.find("exclude") is not None or el.find("include") is not None)

    # ---- where the vault lives on Android, to check the backup rules against its path
    # Directories by the property or call that returns them, as a path under the app's data directory (the `root`
    # domain of the backup rules); None: Android never backs it up.
    ANDROID_DIRS: dict[str, tuple[str, ...] | None] = {
        "filesDir": ("files",), "getFilesDir": ("files",),
        "getApplicationSupportDirectory": ("files",), "applicationSupportDirectory": ("files",),
        "getApplicationDocumentsDirectory": ("app_flutter",),
        "dataDir": (), "getDataDir": (),
        "getDatabasePath": ("databases",), "getDatabasesPath": ("databases",),
        "noBackupFilesDir": None, "getNoBackupFilesDir": None, "cacheDir": None, "getCacheDir": None,
        "codeCacheDir": None, "getCodeCacheDir": None, "getTemporaryDirectory": None,
    }
    # The same on iOS, as a path under the app's container; None: iOS never backs it up (Library/Caches, tmp).
    # path_provider's getTemporaryDirectory is Library/Caches on iOS.
    IOS_DIRS: dict[str, tuple[str, ...] | None] = {
        "getApplicationSupportDirectory": ("Library", "Application Support"),
        "applicationSupportDirectory": ("Library", "Application Support"),
        "getApplicationDocumentsDirectory": ("Documents",), "documentDirectory": ("Documents",),
        "documentsDirectory": ("Documents",), "getLibraryDirectory": ("Library",), "libraryDirectory": ("Library",),
        "NSHomeDirectory": (), "homeDirectory": (),
        "getTemporaryDirectory": None, "getApplicationCacheDirectory": None, "cachesDirectory": None,
        "temporaryDirectory": None, "NSTemporaryDirectory": None,
    }
    # Calls and properties that step up to the parent directory.
    PATH_UP = {"parent", "parentFile", "getParentFile", "getParent", "deletingLastPathComponent", "dirname"}
    BACKUP_DOMAINS = {"root": (), "file": ("files",), "database": ("databases",), "sharedpref": ("shared_prefs",)}
    # Words in a path expression that add nothing to the path.
    PATH_NOISE = {
        "File", "Directory", "Path", "Paths", "URL", "get", "of", "new", "await", "async", "apply", "also", "let",
        "run", "it", "this", "mkdirs", "mkdir", "createSync", "create", "existsSync", "absolutePath",
        "canonicalPath", "toString", "context", "ctx", "applicationContext", "requireContext", "getApplicationContext",
        "openDatabase", "deleteDatabase", "openReadOnlyDatabase", "sqlite3", "databaseFactory",
        "join", "p", "resolve", "toFile", "toPath", "recursive", "true", "false", "return",
        # Swift
        "try", "nil", "as", "self", "FileManager", "default", "urls", "first", "userDomainMask", "for", "in",
        "appendingPathComponent", "appending", "component", "standardizedFileURL", "resolvingSymlinksInPath",
    }
    VAR_DEF = r"(?:(?:val|var|let|final|const)\s+(?:[\w<>?.]+\s+)?|\b(?:String|File|Directory|Path)\s+)"

    def _expr_end(self, src: Source, i: int) -> int:
        """End of the expression that starts at i: `;` or a line break outside brackets (a line break followed by
        `.` continues a call chain)."""
        depth, n = 0, len(src.skel)
        while i < n:
            c = src.skel[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    return i
                depth -= 1
            elif depth == 0 and (c == ";" or (c == "\n" and not re.match(r"\n\s*\??\.", src.skel[i:i + 80]))):
                return i
            i += 1
        return n

    TYPE_WORD = re.compile(r"\b(?:class|object|struct|enum|extension|interface|protocol|mixin|actor)\b")

    @classmethod
    def _type_scope(cls, src: Source, pos: int) -> bool:
        """True if pos is at the top level of the file or directly inside class-like bodies, not inside a function."""
        stack: list[bool] = []
        start = 0
        for i in range(pos):
            c = src.skel[i]
            if c == "{":
                stack.append(bool(cls.TYPE_WORD.search(src.skel[start:i])))
                start = i + 1
            elif c == "}":
                if stack:
                    stack.pop()
                start = i + 1
            elif c == ";":
                start = i + 1
        return all(stack)

    def _definition(self, src: Source, name: str, members: bool = False) -> str | None:
        """The value of a variable or the returned expression of a function named `name` in the same file. With
        `members` a variable or property only counts where a class or the file declares it, not a local one: that is
        what another file can see."""
        def declared(m: re.Match) -> bool:
            return not members or self._type_scope(src, m.start())

        for m in re.finditer(self.VAR_DEF + re.escape(name) + r"\s*(?::\s*[\w?<>.]+\s*)?=(?![=>])\s*", src.skel):
            if declared(m):
                return src.code[m.end():self._expr_end(src, m.end())]
        # A Swift computed property: `var name: URL { … }`.
        for m in re.finditer(r"\b(?:var|let)\s+" + re.escape(name) + r"\s*:\s*[\w?<>.]+\s*\{", src.skel):
            if declared(m) and (value := self._body_value(src, m.end() - 1)) is not None:
                return value
        # A Kotlin property with a getter: `val name: File get() = …`; a Dart getter: `File get name => …`.
        for m in re.finditer(r"\b(?:va[lr]\s+" + re.escape(name) + r"\s*(?::\s*[\w?<>.]+\s*)?\bget\s*\(\s*\)|"
                             r"get\s+" + re.escape(name) + r")\s*(=>|=|\{)\s*", src.skel):
            if not declared(m):
                continue
            if m.group(1) != "{":
                return src.code[m.end():self._expr_end(src, m.end())]
            if (value := self._body_value(src, m.end(1) - 1)) is not None:
                return value
        for m in re.finditer(r"(?<![\w.])" + re.escape(name) + r"\s*\(", src.skel):
            line = src.skel[src.skel.rfind("\n", 0, m.start()) + 1:m.start()]
            if not re.search(r"\b(?:fun|func|def)\s+$|^\s*(?:static\s+)?[\w<>?, ]+\s+$", line) or \
                    re.search(r"\b(?:return|await|new|throw)\s+$|[=(,]\s*$", line):
                continue
            close = _skip_group(src.skel, m.end() - 1, "(", ")")
            rest = re.match(r"\s*(?:async\s*)?(?:throws\s*)?(?:(?::|->)\s*[\w<>?.]+\s*)?(?:throws\s*)?(?:async\s*)?"
                            r"(=>|=|\{)\s*", src.skel[close:])
            if not rest:
                continue
            body = close + rest.end()
            if rest.group(1) != "{":
                return src.code[body:self._expr_end(src, body)]
            value = self._body_value(src, close + rest.start(1))
            if value is not None:
                return value
        return None

    FAMILIES = {"kt": "jvm", "java": "jvm", "dart": "dart", "swift": "swift"}
    # Members that are not worth following into other files: they mean the same everywhere.
    MEMBER_SKIP = {"path", "name", "absoluteFile", "canonicalFile", "uri", "url", "value", "length", "size"}

    def _elsewhere(self, src: Source, name: str):
        """Where another file of the same language family defines `name` as a function, class member or top-level
        property: (file, value) if there is one definition, "many" if several files do, None if there is none."""
        found: list[tuple[Source, str]] = []
        for other in self.sources:
            if other is src or self.FAMILIES.get(other.lang) != self.FAMILIES.get(src.lang):
                continue
            value = self._definition(other, name, members=True)
            if value is not None and value.strip():
                found.append((other, value))
        if len(found) > 1:
            return "many"
        return found[0] if found else None

    def _body_value(self, src: Source, brace: int) -> str | None:
        """What a `{ … }` body at `brace` returns: its last `return`, or its only expression (Swift implicit
        return)."""
        end = _skip_group(src.skel, brace, "{", "}")
        returns = list(re.finditer(r"\breturn\s+", src.skel[brace + 1:end - 1]))
        if returns:
            start = brace + 1 + returns[-1].end()
            return src.code[start:self._expr_end(src, start)]
        start = brace + 1
        while start < end - 1 and src.skel[start].isspace():
            start += 1
        stop = self._expr_end(src, start)
        if start < stop and not src.skel[stop:end - 1].strip() and \
                not re.match(r"(?:let|var|val|final|if|guard|for|while|switch|do|try\s*\{)\b", src.skel[start:stop]):
            return src.code[start:stop]
        return None

    def _path_parts(self, src: Source, expr: str, depth: int, seen: set[str], unsure: list[str], dirs: dict) -> list:
        """The pieces of a path expression in order: ("dir", path) for a known directory in `dirs`, ("name", s) for
        each literal path component and ("up", None) for a step to the parent. Variables and functions it names are
        followed inside the same file, string constants anywhere; a name the scan cannot follow goes into `unsure`."""
        parts: list = []
        # One way to match each space before a `.`: adjacent optional spaces backtrack exponentially (CodeQL).
        token = re.compile(r"""(?<![\w.])((?:[A-Za-z_]\w*(?:\s*[?!])?\s*\.\s*)*blobName)\s*\(|"""
                           r"""(['"])((?:(?!\2)[^\\\n]|\\.)*)\2|(?<![\w.])([A-Za-z_]\w*)|\.\s*([A-Za-z_]\w*)""")
        pos = 0
        while (m := token.search(expr, pos)) is not None:
            pos = m.end()
            if m.group(1):
                # `session.blobName("x")` is one opaque file name, whatever its argument is.
                pos = _skip_group(expr, m.end() - 1, "(", ")")
                arg = expr[m.end():pos - 1].strip()
                lit = re.fullmatch(r"(['\"])([^'\"\\$]*)\1", arg)
                parts.append(("name", lit.group(2) if lit else f"<blobName({arg})>"))
                continue
            if m.group(2):
                parts += self._literal_parts(src, m.group(3), depth, seen, unsure, dirs)
                continue
            name = m.group(4) or m.group(5)
            if name in dirs:
                parts.append(("dir", dirs[name]))
            elif name in self.PATH_UP:
                parts.append(("up", None))
            elif name in self.PATH_NOISE or name in seen or re.match(r"\s*:(?!:)", expr[m.end():]):
                continue  # a word that adds nothing, or an argument label (`for:`, `path:`)
            elif m.group(5):
                # A member (`paths.vaultFile()`, `Store.dir`): followed into the one file that defines it.
                if depth < 3 and name not in self.MEMBER_SKIP and self._chain_root(expr[:m.start()]):
                    parts += self._follow_elsewhere(src, name, depth, seen, unsure, dirs)
            elif name in self._params:
                unsure.append(name)  # a parameter of the function being judged: its callers say what it is
            elif depth < 3 and (value := self._definition(src, name)) is not None:
                parts += self._path_parts(src, value, depth + 1, seen | {name}, unsure, dirs)
            elif depth < 3 and self._member_follows(src, expr[m.end():]):
                continue  # a receiver (`paths` in `paths.vaultFile()`): the member that follows says where the path goes
            elif depth < 3 and (found := self._elsewhere(src, name)) is not None:
                parts += self._follow_elsewhere(src, name, depth, seen, unsure, dirs, found)
            elif len(set(self._constants().get(name, []))) == 1:
                parts += self._literal_parts(src, self._constants()[name][0], depth, seen, unsure, dirs)
            elif not name[0].isupper():
                unsure.append(name)
        return parts

    @staticmethod
    def _chain_root(before: str) -> bool:
        """True if the member after `before` hangs off a variable or a type name (`paths.`, `Store.`), not off a
        call such as `File(x).` or a standard-library word."""
        # Walked from the end, without a regular expression: a chain such as `a .b .c …` stays linear.
        s, i = before, len(before)

        def skip_space(k: int) -> int:
            while k and before[k - 1].isspace():
                k -= 1
            return k

        last = None  # the element after the last dot: the root if the chain cannot go further back
        while True:
            i = skip_space(i)
            if i and s[i - 1] in "?!":
                i = skip_space(i - 1)
            called = bool(i) and s[i - 1] == ")"
            if called:  # `member(args)`: arguments without nested brackets
                open_i = s.rfind("(", 0, i - 1)
                i = -1 if open_i < 0 or ")" in s[open_i + 1:i - 1] else skip_space(open_i)
            j = i
            while j > 0 and (s[j - 1].isalnum() or s[j - 1] == "_"):
                j -= 1
            while j < i and s[j].isdigit():
                j += 1
            if i < 0 or j == i:
                if last is None or last[1]:
                    return False
                root = last[0]
                break
            k = skip_space(j)
            if k and s[k - 1] == ".":
                last, i = (s[j:i], called), k - 1
                continue
            if called:  # the root is a call (`File(x).`), not a variable or a type
                if last is None or last[1]:
                    return False
                root = last[0]
                break
            root = s[j:i]
            break
        return root in ("this", "self") or root not in Scanner.PATH_NOISE

    def _member_follows(self, src: Source, rest: str) -> bool:
        """True if the text after a receiver starts a member that exactly one other file defines."""
        m = re.match(r"\s*[?!]?\s*\.\s*([A-Za-z_]\w*)", rest)
        if not m or m.group(1) in self.MEMBER_SKIP or m.group(1) in self.PATH_NOISE or m.group(1) in self.PATH_UP:
            return False
        found = self._elsewhere(src, m.group(1))
        return found is not None and found != "many"

    def _follow_elsewhere(self, src: Source, name: str, depth: int, seen: set[str], unsure: list[str], dirs: dict,
                          found=None) -> list:
        """The path parts of `name` as another file defines it; several different definitions make it unsure."""
        found = self._elsewhere(src, name) if found is None else found
        if found is None:
            return []
        if found == "many":
            unsure.append(name)
            return []
        other, value = found
        return self._path_parts(other, value, depth + 1, seen | {name}, unsure, dirs)

    def _literal_parts(self, src: Source, text: str, depth: int, seen: set[str], unsure: list[str], dirs: dict) -> list:
        parts, i, plain = [], 0, ""

        def flush():
            parts.extend(("up", None) if s == ".." else ("name", s) for s in plain.split("/") if s and s != ".")

        while i < len(text):
            if text.startswith("${", i) or text.startswith("\\(", i):
                flush()
                plain, end = "", _skip_group(text, i + 1, text[i + 1], "}" if text[i + 1] == "{" else ")")
                parts += self._path_parts(src, text[i + 2:end - 1], depth, seen, unsure, dirs)
                i = end
            elif (m := re.match(r"\$([A-Za-z_]\w*)", text[i:])) and src.lang in ("dart", "kt"):
                flush()
                plain = ""
                parts += self._path_parts(src, m.group(1), depth, seen, unsure, dirs)
                i += m.end()
            else:
                plain += text[i]
                i += 1
        flush()
        return parts

    def _resolve(self, src: Source, expr: str, dirs: dict, unsure: list[str]):
        """(base, names) of a path expression: base is the known directory it starts in (None if the platform never
        backs it up, False if it starts nowhere the scan knows), names the components under it."""
        base, names = False, []
        for kind, value in self._path_parts(src, expr, 0, set(), unsure, dirs):
            if kind == "dir":
                base, names = value, []
            elif kind == "name":
                names.append(value)
            elif names:
                names.pop()
            elif base:
                base = base[:-1]
            else:
                unsure.append("..")
        return base, names

    @staticmethod
    def _first_arg(src: Source, a: int, b: int) -> str:
        cut = a
        while cut < b and src.skel[cut] != ",":
            cut = _skip_group(src.skel, cut, "(", ")") if src.skel[cut] == "(" else cut + 1
        return re.sub(r"^\s*(?:_|[A-Za-z_]\w*)\s*:(?!:)\s*|^\s*path\s*=\s*", "", src.code[a:cut])

    def vault_paths(self, langs: tuple[str, ...], dirs: dict) -> list[tuple[Source, int, tuple[str, ...] | None, bool]]:
        """(file, position, path under the platform's app directory or None if the platform never backs it up, sure)
        for every `Vault.withFile` path that starts in a directory of `dirs`."""
        out = []
        for src in self.sources:
            if src.lang not in langs:
                continue
            for name, qual, start, a, b in src.calls():
                if name not in ("withFile", "with_file") or (qual and not qual.endswith("Vault.")):
                    continue
                unsure: list[str] = []
                base, names = self._resolve(src, self._first_arg(src, a, b), dirs, unsure)
                if base is False:
                    continue
                out.append((src, start, None if base is None else base + tuple(names), not unsure and bool(names)))
        return out

    # Names that are wallet SDK data (databases, wallet files) when they appear as a literal in a path.
    SDK_LITERAL = re.compile(r"""(['"])([\w./ -]*\.(?:db|sqlite|sqlite3|realm|isar|hive|wallet|keys))\1""")
    SDK_NAME = re.compile(r"blobName\s*\(")
    # A declaration keyword and the words after it (type, modifiers, name), and a function without arguments.
    NAME_DECL = re.compile(r"\b(?:val|var|let|final|const|static|get|fun|func|def)\b((?:\s+[\w<>?.]+){1,3})|"
                           r"(?<![\w.])([A-Za-z_]\w*)\s*\(\s*\)\s*(?:=>|=|\{)")
    NAME_WORDS = {"val", "var", "let", "final", "const", "static", "get", "fun", "func", "def", "private", "public",
                  "internal", "override", "async", "lazy", "late", "return"}
    # A value that is nothing but an SDK file name: a database or wallet file literal or one `blobName(...)` call.
    NAME_VALUE = re.compile(r"[\w.?!]*blobName\s*\([^()]*\)")
    DECLARATION = re.compile(r"^\s*(?:(?:val|var|let|final|const|static|late)\s+)*(?:[\w<>?.]+\s+)?[A-Za-z_]\w*\s*"
                             r"(?::\s*[\w?<>.]+\s*)?=(?![=>])\s*")

    def _statement(self, src: Source, pos: int) -> tuple[int, int]:
        """Span of the statement around pos: it starts after the `{` of the block pos is in, at the last `;` or
        line break outside brackets (not one that continues an expression), and ends where `_expr_end` says."""
        skel, i, depth = src.skel, pos, 0
        while i > 0:
            c = skel[i - 1]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth:
                    depth -= 1
                elif c == "{":
                    break
            i -= 1
        start, depth = i, 0
        for j in range(i, pos):
            c = skel[j]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth = max(0, depth - 1)
            elif depth == 0 and c == ";":
                start = j + 1
            elif depth == 0 and c == "\n":
                before = skel[start:j].rstrip()
                if before and before[-1] not in "(,+=.?:&|" and not re.match(r"\s*[?.]", skel[j + 1:j + 20]):
                    start = j + 1
        while start < pos and skel[start].isspace():
            start += 1
        return start, self._expr_end(src, start)

    def _sdk_names(self) -> dict[str, list[tuple[Source, bool]]]:
        """Names of constants, getters and functions whose whole value is an SDK file name (a literal or one
        `blobName(...)` call): name -> [(file, declared where other files can see it)]."""
        names: dict[str, list[tuple[Source, bool]]] = {}
        for src in self.sources:
            if not (self.SDK_NAME.search(src.code) or self.SDK_LITERAL.search(src.code)):
                continue
            words: set[str] = set()
            for m in self.NAME_DECL.finditer(src.skel):
                words.update(m.group(2).split() if m.group(2) else re.findall(r"[A-Za-z_]\w*", m.group(1)))
            for name in sorted(words - self.NAME_WORDS - self.PATH_NOISE - self.MEMBER_SKIP):
                for members in (True, False):
                    value = self._definition(src, name, members=members)
                    if value is not None and (self.SDK_LITERAL.fullmatch(value.strip()) or
                                              self.NAME_VALUE.fullmatch(value.strip())):
                        names.setdefault(name, []).append((src, members))
                        break
        return names

    def sdk_paths(self, langs: tuple[str, ...], dirs: dict) -> list[tuple[Source, int, tuple[str, ...], bool]]:
        """(file, position, path under the platform's app directory, sure) for the wallet SDK files the app opens:
        a statement that names a file with `blobName(...)` or a database/wallet file literal, and starts in a
        directory of `dirs` that the platform may back up. The vault's own path is left to `vault_paths`."""
        vaults = {path for _s, _p, path, _ok in self.vault_paths(langs, dirs) if path is not None}
        out, seen = [], set()
        sdk_names = self._sdk_names()
        for src in self.sources:
            if src.lang not in langs:
                continue
            hits = [m.start() for m in self.SDK_NAME.finditer(src.code)]
            hits += [m.start() for m in self.SDK_LITERAL.finditer(src.code)]
            # A use of a name defined as an SDK file name: in its own file, or from another file of the family.
            uses: dict[int, str] = {}
            used = [n for n, defs in sdk_names.items() if any(
                d is src or (shared and self.FAMILIES.get(d.lang) == self.FAMILIES.get(src.lang))
                for d, shared in defs)]
            if used:
                use = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, used)) + r")(?!\w)")
                uses = {m.start(): m.group(0) for m in use.finditer(src.code)}
                hits += list(uses)
            for hit in sorted(hits):
                a, b = self._statement(src, hit)
                if (src.path, a) in seen:
                    continue
                seen.add((src.path, a))
                expr = src.code[a:b]
                if re.search(r"\bwith_?[fF]ile\s*\(", expr):
                    continue  # the vault itself
                expr = self.DECLARATION.sub("", expr, count=1)
                unsure: list[str] = []
                base, names = self._resolve(src, expr, dirs, unsure)
                if hit in uses and base and not names and uses[hit] in unsure:
                    names = [f"<{uses[hit]}>"]  # a name with several definitions: a file, but which one is unsure
                if base is False or base is None or not names:
                    continue  # nowhere the scan knows, or a directory the platform never backs up
                path = base + tuple(names)
                if path in vaults:
                    continue
                out.append((src, hit, path, not unsure))
        return out

    def android_vault_paths(self) -> list[tuple[Source, int, tuple[str, ...] | None, bool]]:
        return self.vault_paths(("kt", "java", "dart"), self.ANDROID_DIRS)

    # ---- what an iOS app excludes from backup, to check it against the vault's path
    _params: frozenset = frozenset()
    EXCLUDE_CALL = re.compile(r"(?i)(?:set)?exclude[ds]?\w*FromBackup")
    SWIFT_EXCLUDE = re.compile(r"isExcludedFromBackup\s*=(?!=)\s*(\w+)|"
                               r"setResourceValue\s*\(\s*(\w+)\s*,\s*forKey:\s*[\w.]*ExcludedFromBackupKey")
    # The URL a resource value is set on: `url.`, `dir.url!.`, `(url as NSURL).`
    RECEIVER = r"((?:\([^()]*\)|[A-Za-z_]\w*)(?:\s*[?!]?\s*\.\s*[A-Za-z_]\w*)*)\s*[?!]?\s*\.\s*"
    CHANNEL_HANDLER = re.compile(r"FlutterMethodC(?:all|hannel)|setMethodCallHandler")

    @staticmethod
    def _args(skel: str, a: int, b: int) -> list[tuple[int, int]]:
        """Spans of the top-level arguments between a and b."""
        out, start, i = [], a, a
        while i < b:
            c = skel[i]
            if c in "([{":
                i = _skip_group(skel, i, c, {"(": ")", "[": "]", "{": "}"}[c], b)
                continue
            if c == ",":
                out.append((start, i))
                start = i + 1
            i += 1
        if skel[start:b].strip():
            out.append((start, b))
        return out

    @staticmethod
    def _unlabel(text: str) -> str:
        return re.sub(r"^\s*(?:_|[A-Za-z_]\w*)\s*:(?!:)\s*", "", text)

    def _enclosing_func(self, src: Source, pos: int) -> tuple[str, list[str]] | None:
        """Name and parameter names of the innermost Swift function around pos."""
        best = None
        for m in re.finditer(r"\bfunc\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*\(", src.skel):
            if m.start() > pos:
                break
            close = _skip_group(src.skel, m.end() - 1, "(", ")")
            brace = src.skel.find("{", close)
            if brace < 0 or brace > pos or _skip_group(src.skel, brace, "{", "}") <= pos:
                continue
            params = []
            for a, b in self._args(src.skel, m.end(), close - 1):
                head = src.skel[a:b].split(":")[0].split()
                params.append(head[-1] if head else "")
            best = (m.group(1), params)
        return best

    def _ios_target(self, src: Source, pos: int, expr: str, targets: list, depth: int = 0) -> bool:
        """Adds what `expr` (a directory or file excluded from backup) resolves to; False if the scan cannot tell.
        A parameter of the Swift function around pos is followed to that function's callers."""
        func = self._enclosing_func(src, pos) if src.lang == "swift" and depth < 2 else None
        unsure: list[str] = []
        self._params = frozenset(p for p in (func[1] if func else []) if p and p != "_")
        try:
            base, names = self._resolve(src, expr, self.IOS_DIRS, unsure)
        finally:
            self._params = frozenset()
        if base is not False:
            targets.append((src, pos, None if base is None else base + tuple(names), not unsure))
            return True
        param = next((n for n in unsure if func and n in func[1]), None)
        if param is None:
            return False
        index, found = func[1].index(param), False
        for other in self.sources:
            if other.lang != "swift":
                continue
            for name, _q, start, a, b in other.calls():
                if name != func[0] or re.search(r"\bfunc\s+$", other.skel[max(0, start - 40):start]):
                    continue
                args = self._args(other.skel, a, b)
                if index >= len(args) or not self._ios_target(other, start, self._unlabel(
                        other.code[args[index][0]:args[index][1]]), targets, depth + 1):
                    return False
                found = True
        return found

    def ios_backup_targets(self) -> tuple[list, list]:
        """(targets, unresolved): what the app excludes from backup as (file, position, path under the app container
        or None for a directory iOS never backs up, sure), and where it excludes something the scan cannot follow."""
        targets: list = []
        unresolved: list = []
        channel = False
        for src in self.sources:
            if src.lang == "dart":
                handled = []
                for m in re.finditer(r"""\binvokeMethod\s*(?:<[^>()]*>)?\s*\(\s*(['"])(\w+)\1""", src.code):
                    if not self.EXCLUDE_CALL.fullmatch(m.group(2)) and not m.group(2).startswith("is"):
                        continue
                    handled.append((m.start(), m.end()))
                    if m.group(2).startswith("is"):
                        continue  # asks whether a path is excluded
                    channel = True
                    open_i = src.code.index("(", m.start())
                    args = self._args(src.skel, open_i + 1, _skip_group(src.skel, open_i, "(", ")") - 1)
                    if len(args) < 2 or not self._ios_target(src, m.start(), src.code[args[1][0]:args[1][1]],
                                                             targets):
                        unresolved.append((src, m.start()))
                for m in re.finditer(r"isExcludedFromBackup|NSURLIsExcludedFromBackupKey|[eE]xclude[ds]?FromBackup",
                                     src.code):
                    if not any(a <= m.start() < b for a, b in handled) and \
                            not self.EXCLUDE_CALL.fullmatch(src.code[m.start():m.end()]):
                        unresolved.append((src, m.start()))
            if src.lang in ("dart", "swift"):
                # A helper named like the action: excludeFromBackup(url), setExcludedFromBackup(dir)…
                for name, _q, start, a, b in src.calls():
                    if not self.EXCLUDE_CALL.fullmatch(name) or \
                            re.search(r"\b(?:func|fun|void|Future<void>)\s+$", src.skel[max(0, start - 40):start]):
                        continue
                    args = self._args(src.skel, a, b)
                    if not args or not self._ios_target(src, start, self._unlabel(src.code[args[0][0]:args[0][1]]),
                                                        targets):
                        unresolved.append((src, start))
            if src.lang == "swift":
                for m in self.SWIFT_EXCLUDE.finditer(src.skel):
                    value = m.group(1) or m.group(2)
                    if value in ("false",):
                        continue
                    receiver = None
                    if value == "true" and m.group(2):
                        r = re.search(self.RECEIVER + r"$", src.skel[max(0, m.start() - 200):m.start()])
                        receiver = r.group(1) if r else None
                    elif value == "true":
                        holder = re.search(r"([A-Za-z_]\w*)\s*\.\s*$", src.skel[max(0, m.start() - 80):m.start()])
                        if holder:
                            r = re.search(self.RECEIVER + r"setResourceValues\s*\(\s*" + re.escape(holder.group(1))
                                          + r"\b",
                                          src.skel[m.end():m.end() + 800])
                            receiver = r.group(1) if r else None
                    if receiver is None or not self._ios_target(src, m.start(), receiver, targets):
                        unresolved.append((src, m.start()))
            elif src.lang in ("objc", "js") and re.search(r"ExcludedFromBackup", src.code):
                unresolved.append((src, src.code.find("ExcludedFromBackup")))
        if channel:
            # The native end of a Flutter channel whose Dart callers were judged above.
            unresolved = [(s, p) for s, p in unresolved
                          if not (s.lang == "swift" and re.search(self.CHANNEL_HANDLER, s.code))]
        return targets, unresolved

    def _backs_up(self, section: ET.Element, path: tuple[str, ...]) -> bool:
        """Whether a rules section (or a whole fullBackupContent) still copies the file at `path`."""
        def target(el):
            domain = self.BACKUP_DOMAINS.get(el.get("domain", ""))
            if domain is None:
                return None
            return domain + tuple(s for s in el.get("path", "").split("/") if s not in ("", "."))

        def covers(el):
            t = target(el)
            return t is not None and path[:len(t)] == t

        includes = section.findall("include")
        if includes and not any(covers(e) for e in includes):
            return False
        return not any(covers(e) for e in section.findall("exclude"))

    def _excludes_file_only(self, section: ET.Element, path: tuple[str, ...]) -> bool:
        """Whether the section excludes exactly the file at `path` and no directory above it, so siblings stay in."""
        if len(path) < 2:
            return False
        found = False
        siblings = {path[:-1] + (path[-1] + ".tmp",), path[:-1] + (path[-1] + ".lock",)}
        excluded = set()
        for el in section.findall("exclude"):
            domain = self.BACKUP_DOMAINS.get(el.get("domain", ""))
            if domain is None:
                continue
            t = domain + tuple(s for s in el.get("path", "").split("/") if s not in ("", "."))
            if t == path:
                found = True
            elif t in siblings:
                excluded.add(t)
            elif len(t) < len(path) and path[:len(t)] == t:
                return False
        # Both siblings excluded by name as well: nothing is left in the backup.
        return found and excluded != siblings

    def scan_android(self) -> None:
        A = self.ANDROID
        vaults = self.android_vault_paths() if self.app_manifests() else []
        sdk = self.sdk_paths(("kt", "java", "dart"), self.ANDROID_DIRS) if self.app_manifests() else []
        for mf in self.app_manifests():
            data = self._read_bytes(mf)
            if data is None:
                continue
            try:
                root = ET.fromstring(data)
            except XML_ERRORS as e:
                self.add("android-backup", mf, None, f"Could not parse the manifest: {e}", severity="warning")
                continue
            app = root.find("application")
            if app is None:
                continue
            text = self._read_text(mf) or ""
            line = text[: text.find("<application")].count("\n") + 1
            snip = "<application …>"
            allow = app.get(A + "allowBackup", "true")
            der_path, der = self._xml_rules(mf, app.get(A + "dataExtractionRules"))
            fbc_path, fbc = self._xml_rules(mf, app.get(A + "fullBackupContent"))
            transfer_ok = der is not None and self._limits(der.find("device-transfer"))
            cloud_ok = der is not None and self._limits(der.find("cloud-backup"))
            legacy_ok = fbc is not None and self._limits(fbc)
            # Rules that exist but leave the vault out of what they exclude.
            sections = [("device-to-device transfer", der.find("device-transfer") if transfer_ok else None)]
            if allow != "false":
                sections += [("cloud backup", der.find("cloud-backup") if cloud_ok else None),
                             ("backup on Android 11 and older", fbc if legacy_ok else None)]
            reported = set()
            for kind, src, pos, path, sure in [("vault", *v) for v in vaults] + [("SDK file", *v) for v in sdk]:
                if path is None or path in reported:
                    continue
                leaks = [label for label, el in sections if el is not None and self._backs_up(el, path)]
                sibling_gaps = [label for label, el in sections if el is not None and label not in leaks
                                and self._excludes_file_only(el, path)]
                if sibling_gaps and kind == "vault":
                    reported.add(path)
                    # `<name>.tmp` (a full vault copy after an interrupted write) and `<name>.lock` sit next to the
                    # vault file (storage.rs sibling(".tmp")/".lock") and are not covered by an exclusion of the file.
                    self.add("android-backup", mf, line,
                             f"The backup rules exclude only the vault file {'/'.join(path)} itself (Vault.withFile in "
                             f"{src.rel}:{src.line_of(pos)}): its siblings {path[-1]}.tmp (can hold a full vault copy "
                             f"after an interrupted write) and {path[-1]}.lock are still backed up in: "
                             f"{', '.join(sibling_gaps)}; exclude the directory {'/'.join(path[:-1])} instead",
                             snip, severity="warning")
                if leaks:
                    reported.add(path)
                    where = "Vault.withFile" if kind == "vault" else "opened"
                    self.add("android-backup", mf, line,
                             f"The backup rules do not exclude the {kind} at {'/'.join(path)} (data directory; "
                             f"{where} in {src.rel}:{src.line_of(pos)}"
                             f"{'' if sure else ', path partly guessed'}) from: {', '.join(leaks)}",
                             snip, severity=None if sure else "warning")
            if allow == "false":
                if not transfer_ok:
                    self.add("android-backup", mf, line,
                             "allowBackup=\"false\" does not stop device-to-device transfer on Android 12+: add "
                             "dataExtractionRules with a <device-transfer> section that excludes the vault",
                             snip, severity="warning")
                continue
            gaps = []
            if not cloud_ok:
                gaps.append("cloud backup (Android 12+)")
            if not transfer_ok:
                gaps.append("device-to-device transfer (Android 12+)")
            if not legacy_ok:
                gaps.append("backup on Android 11 and older (fullBackupContent)")
            if gaps:
                missing = [p for p in (der_path, fbc_path) if p and not os.path.isfile(p)]
                extra = f"; rules file not found: {', '.join(self.rel(p) for p in missing)}" if missing else ""
                self.add("android-backup", mf, line,
                         f"Backup is on (allowBackup is not \"false\") and nothing excludes the vault from: "
                         f"{', '.join(gaps)}{extra}", snip)
        # FLAG_SECURE
        if self.app_manifests():
            # `clearFlags(…FLAG_SECURE)` turns it off: not evidence.
            evidence = re.compile(r"^(?![^\n]*clearFlags)[^\n]*(?:FLAG_SECURE|setRecentsScreenshotEnabled\s*\(\s*false)",
                                  re.M)
            if not any(evidence.search(s.code) for s in self.sources if s.lang in ("kt", "java", "dart", "js")) \
                    and not self._dep(("flutter_windowmanager", "flutter_windowmanager_plus", "screen_protector",
                                       "secure_application", "no_screenshot", "flutter_prevent_screenshot",
                                       "secure_content", "react-native-prevent-screenshot")):
                mf = self.app_manifests()[0]
                self.add("android-recents", mf, None, "No FLAG_SECURE or recents-screenshot protection found")
            else:
                self._judge_activities_recents(evidence)
        # native PIN fields in layouts
        flag_sources = [s for s in self.sources if "IME_FLAG_NO_PERSONALIZED_LEARNING" in s.code]
        for lp in self.layouts:
            root = self._xml_root(lp)
            if root is None:
                continue
            text = decode_text(self._read_bytes(lp) or b"") or ""
            def is_pin(el):
                return el.tag.split(".")[-1].endswith("EditText") and "Password" in el.get(A + "inputType", "")
            only_field = sum(is_pin(e) for e in root.iter()) == 1
            for el in root.iter():
                tag = el.tag.split(".")[-1]
                if not is_pin(el):
                    continue
                itype = el.get(A + "inputType", "")
                if "flagNoPersonalizedLearning" in el.get(A + "imeOptions", ""):
                    continue
                ident = el.get(A + "id", "")
                if self._flag_applies(flag_sources, lp, ident, only_field):
                    continue
                pos = text.find(ident) if ident else -1
                line = text[:pos].count("\n") + 1 if pos >= 0 else None
                self.add("pin-keyboard", lp, line,
                         f"{tag} {ident} ({itype}) without imeOptions flagNoPersonalizedLearning (code that sets "
                         f"IME_FLAG_NO_PERSONALIZED_LEARNING counts only where the same file refers to this field)"
                         .replace("  ", " "))

    @staticmethod
    def _flag_applies(flag_sources, layout_path: str, ident: str, only_field: bool) -> bool:
        """Whether code that sets IME_FLAG_NO_PERSONALIZED_LEARNING plausibly applies it to this EditText: the same
        source refers to the view's id (`R.id.x`, or a property of a view-binding object) or, when the layout has no
        other password field, inflates the layout (`R.layout.x`)."""
        name = ident.rsplit("/", 1)[-1]
        layout = os.path.splitext(os.path.basename(layout_path))[0]
        camel = re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), name)
        patterns = []
        if only_field:
            patterns.append(r"\bR\.layout\." + re.escape(layout) + r"\b")
        if name:
            patterns += [r"\bR\.id\." + re.escape(name) + r"\b",
                         r"\b\w*[Bb]inding\w*\s*\.\s*" + re.escape(camel) + r"\b"]
        return any(re.search(p, s.code) for s in flag_sources for p in patterns)

    def _kotlin_java_classes(self, evidence) -> dict[str, tuple[bool, list[str]]]:
        """Every class in the Kotlin and Java sources: qualified name -> (sets the recents protection in its body,
        simple names of its supertypes)."""
        classes: dict[str, tuple[bool, list[str]]] = {}
        for s in self.sources:
            if s.lang not in ("kt", "java"):
                continue
            pk = re.search(r"^\s*package\s+([\w.]+)", s.skel, re.M)
            pkg = pk.group(1) + "." if pk else ""
            for m in re.finditer(r"\bclass\s+(\w+)", s.skel):
                k, depth, brace = m.end(), 0, None
                while k < len(s.skel):
                    c = s.skel[k]
                    if c in "(<":
                        depth += 1
                    elif c in ")>" and not s.skel.startswith("->", k - 1):
                        depth -= 1
                    elif depth <= 0 and c == "{":
                        brace = k
                        break
                    elif depth <= 0 and c in "\n;=":
                        rest = s.skel[k:].lstrip()
                        if not rest.startswith((":", ",", "{", "extends", "implements", "where")):
                            break
                    k += 1
                header = s.skel[m.end():k]
                while True:  # drop constructor parameters and type parameters, innermost first
                    stripped = re.sub(r"\([^()]*\)|<[^<>]*>", "", header)
                    if stripped == header:
                        break
                    header = stripped
                parents = []
                for part in re.split(r"\bimplements\b|\bextends\b|:", header)[1:]:
                    for t in part.split(","):
                        n = re.match(r"\s*([\w.]+)", t)
                        if n:
                            parents.append(n.group(1).rsplit(".", 1)[-1])
                body = s.code[brace:_skip_group(s.skel, brace, "{", "}")] if brace is not None else ""
                classes[pkg + m.group(1)] = (bool(evidence.search(body)), parents)
        return classes

    def _judge_activities_recents(self, evidence) -> None:
        """Several Activities, and only some of them (or their superclasses) turn on the recents protection: the
        others still show their content in the app switcher. Only Activities declared in the manifest and found in
        the sources are judged (library Activities and aliases are not)."""
        if any(re.search(r"registerActivityLifecycleCallbacks", s.code) and evidence.search(s.code)
               for s in self.sources):
            return
        classes = self._kotlin_java_classes(evidence)
        by_simple: dict[str, list[str]] = {}
        for q in classes:
            by_simple.setdefault(q.rsplit(".", 1)[-1], []).append(q)

        def find(name: str, pkg: str, same_pkg: str = ""):
            q = pkg + name if name.startswith(".") else (pkg + "." + name if "." not in name and pkg else name)
            if q in classes:
                return q
            cands = by_simple.get(name.rsplit(".", 1)[-1], [])
            if same_pkg and same_pkg + name in classes:
                return same_pkg + name
            return cands[0] if len(cands) == 1 else None

        def covered(q: str, seen=()) -> bool:
            has, parents = classes[q]
            pkg = q.rsplit(".", 1)[0] + "." if "." in q else ""
            return has or any(r is not None and r not in seen and covered(r, seen + (q,))
                              for r in (find(p, "", pkg) for p in parents))

        for mf in self.app_manifests():
            try:
                root = ET.fromstring(self._read_bytes(mf) or b"")
            except XML_ERRORS:
                continue  # reported by scan_android
            app = root.find("application")
            if app is None:
                continue
            pkg = root.get("package", "")
            found = [find(a.get(self.ANDROID + "name", ""), pkg) for a in app.findall("activity")]
            found = [q for q in dict.fromkeys(found) if q is not None]
            bare = [q.rsplit(".", 1)[-1] for q in found if not covered(q)] \
                if len(found) > 1 and any(covered(q) for q in found) else []
            if bare:
                self.add("android-recents", mf, None,
                         f"FLAG_SECURE or setRecentsScreenshotEnabled(false) is set for some Activities only; not "
                         f"found in: {', '.join(sorted(bare))}", severity="warning")

    # ---- iOS
    def ios_apps(self) -> list[str]:
        out = []
        for p in self.xcodeprojs:
            pbx = os.path.join(p, "project.pbxproj")
            if os.path.lexists(pbx) and "iphoneos" in (self._read_text(pbx) or ""):
                out.append(p)
        return out

    def scan_ios(self) -> None:
        apps = self.ios_apps()
        if not apps:
            return
        backup = re.compile(r"isExcludedFromBackup|NSURLIsExcludedFromBackupKey|[eE]xclude[ds]?FromBackup")
        # A line that turns the exclusion off is not evidence: `isExcludedFromBackup = false`, `@NO forKey:…`.
        off = re.compile(r"=\s*false\b|:\s*false\b|@NO\b|@\(NO\)|\bNO\s*forKey")

        def excludes(code: str) -> bool:
            for m in backup.finditer(code):
                a, b = code.rfind("\n", 0, m.start()) + 1, code.find("\n", m.end())
                if not off.search(code[a:b if b >= 0 else len(code)]):
                    return True
            return False

        if not any(excludes(s.code) for s in self.sources):
            self.add("ios-backup", apps[0], None,
                     "Nothing in the code excludes files from iCloud/iTunes backup (isExcludedFromBackup)")
        else:
            self._judge_ios_exclusions()
        snap = re.compile(r"UIVisualEffectView|UIBlurEffect|ignoreSnapshotOnNextApplicationLaunch|"
                          r"\.privacySensitive\(")
        # A lifecycle hook alone changes nothing on screen: a drawing construct must sit next to it. Names such as
        # onBlur, "Privacy Policy", placeholder or Overlay.of are everywhere and prove nothing.
        hook = re.compile(r"AppLifecycleState\.inactive|AppState\.addEventListener")
        cover = re.compile(r"BackdropFilter|ImageFilter\.blur|ImageFiltered|UIBlurEffect|UIVisualEffectView|"
                           r"\bblurRadius\b|\bBlurView\b|\w*(?:PrivacyScreen|PrivacyCover|PrivacyShield|CoverScreen|"
                           r"CoverWidget|CoverView)\w*")

        def covered_hook(code: str) -> bool:
            return any(cover.search(code[max(0, h.start() - COVER_NEAR):h.end() + COVER_NEAR])
                       for h in hook.finditer(code))

        if not any(snap.search(s.code) or covered_hook(s.code) for s in self.sources) \
                and not self._dep(
            ("screen_protector", "secure_application", "privacy_screen", "flutter_privacy_screen",
             "react-native-privacy-snapshot")
        ):
            self.add("ios-snapshot", apps[0], None, "No blur or cover for the app-switcher snapshot found")

    def _judge_ios_exclusions(self) -> None:
        """Every exclusion the scan can follow is checked against every vault path it can follow; nothing is judged
        while one exclusion goes somewhere the scan cannot see."""
        targets, unresolved = self.ios_backup_targets()
        if unresolved:
            return
        known = [t for t in targets if t[2] is not None]
        reported = set()
        langs = ("swift", "dart")
        paths = [(True, *v) for v in self.vault_paths(langs, self.IOS_DIRS)] + \
                [(False, *v) for v in self.sdk_paths(langs, self.IOS_DIRS)]
        for is_vault, src, pos, path, sure in paths:
            if path is None or path in reported:
                continue
            if any(len(t[2]) < len(path) and path[:len(t[2])] == t[2] for t in known):
                continue
            if not is_vault and any(t[2] == path for t in known):
                continue  # an SDK file with the flag on itself (the SDK rewrites it in place)
            reported.add(path)
            sure = sure and all(t[3] for t in targets)
            where = f"{'Vault.withFile' if is_vault else 'opened'} in {src.rel}:{src.line_of(pos)}" \
                    f"{'' if sure else ', path partly guessed'}"
            on_file = [t for t in known if t[2] == path]
            if not is_vault:
                excluded = ", ".join(sorted({"/".join(t[2]) or "(app container)" for t in known})) or \
                    "only directories iOS never backs up"
                msg = (f"The backup exclusion does not cover the SDK file {'/'.join(path)} (app container; "
                       f"{where}); excluded: {excluded}")
            elif on_file:
                t = on_file[0]
                msg = (f"isExcludedFromBackup is set on the vault file {'/'.join(path)} itself ({t[0].rel}:"
                       f"{t[0].line_of(t[1])}): the library replaces the file on every write and the flag is lost; "
                       f"set it on the vault's directory ({where})")
            else:
                excluded = ", ".join(sorted({"/".join(t[2]) or "(app container)" for t in known})) or \
                    "only directories iOS never backs up"
                msg = (f"The backup exclusion does not cover the vault at {'/'.join(path)} (app container; {where}); "
                       f"excluded: {excluded}")
            self.add_at("ios-backup", src, pos, msg, severity=None if sure else "warning")

    # ---- dependencies
    def _dep(self, names) -> bool:
        for p in self.pubspecs:
            t = self._read_text(p) or ""
            if any(re.search(r"^\s+" + re.escape(n) + r"\s*:", t, re.M) for n in names):
                return True
        for dirpath in {os.path.dirname(s.path) for s in self.sources} | {self.root}:
            pj = os.path.join(dirpath, "package.json")
            if os.path.lexists(pj):
                t = self._read_text(pj) or ""
                if any(f'"{n}"' in t for n in names):
                    return True
        return False

    # ---- suppression
    def suppress(self, ignore: set[str]) -> None:
        kept = []
        cache: dict[str, list[str]] = {}
        for f in self.findings:
            if f.rule in ignore:
                continue
            if f.line:
                path = os.path.join(self.root, f.path)
                if path not in cache:
                    cache[path] = (decode_text(self._read_bytes(path) or b"") or "").split("\n")
                lines = cache[path]
                # A trailing comment covers its own line; a comment on a line of its own covers the next line.
                near = [lines[f.line - 1]] if f.line <= len(lines) else []
                if 2 <= f.line <= len(lines) + 1 and lines[f.line - 2].lstrip().startswith(("//", "/*", "*", "#", "<!--")):
                    near.append(lines[f.line - 2])
                if any(self._ignored(f.rule, s) for s in near):
                    continue
            kept.append(f)
        self.findings = kept

    @staticmethod
    def _ignored(rule: str, line: str) -> bool:
        m = re.search(r"duress-check:\s*ignore(?:\[([\w,\s-]+)\])?", line)
        return bool(m) and (m.group(1) is None or rule in {r.strip() for r in m.group(1).split(",")})

    def run(self, ignore: set[str] | None = None) -> list[Finding]:
        self.discover()
        self.scan_sources()
        self.scan_android()
        self.scan_ios()
        self.suppress(ignore or set())
        self._count_files()
        order = {"error": 0, "warning": 1}
        self.findings.sort(key=lambda f: (order[f.severity], f.path, f.line or 0, f.rule))
        return self.findings


# --------------------------------------------------------------------------------------------------------------
# Device reports: the PIN scenario and the app-level timing check run on a device, inside the app's integration
# tests, and print one line each (package:duress/check_report.dart). This joins them with the static scan.

REPORT_PREFIX = "duress-check-report: "
REPORT_FORMAT = 1
PARTS = {"static-scan": "static scan", "pin-scenario": "PIN scenario", "unlock-timing": "unlock timing"}
# Every check of runPinScenario except the two that need `persistentState` (package:duress/pin_scenario.dart).
SCENARIO_CHECKS = [
    "real PIN opens a wallet", "duress PIN opens a wallet", "duress PIN opens a different wallet",
    "decoy looks like the real wallet", "wrong PIN is rejected",
    "real PIN still opens the real wallet after a wrong PIN", "panic PIN opens the decoy",
    "decoy after panic looks like the real wallet", "real PIN is rejected after panic",
    "rejected real PIN looks like a wrong PIN", "wrong PIN looks the same after panic",
    "duress PIN still opens the decoy after panic", "panic PIN still opens the decoy after panic",
]
SCENARIO_STATE_CHECKS = ["app state does not depend on the open profile", "panic leaves no trace in app state"]
TIMING_THRESHOLD = 4.5  # dudect's; a report with a higher threshold is judged at this one
TIMING_MIN_SAMPLES = 30  # per outcome; fewer is a warning
TIMING_OUTCOMES = {"real", "duress", "panic", "wrong"}


def _not_measured(missing: list[str]) -> str:
    return f"outcomes not measured: {', '.join(missing)} (measure real, duress, panic and wrong PINs)"


NO_STATE = ("no persistentState given: the app's settings and files outside the vault were not compared between "
            "profiles and before/after the panic")


class ReportError(ValueError):
    """A device report line that cannot be read."""


@dataclass
class Part:
    check: str  # a key of PARTS
    result: str  # pass, fail or missing
    summary: str
    source: str = ""  # file:line of the report line
    device: str = ""
    failures: list[str] | None = None
    warnings: list[str] | None = None
    run_id: str = ""
    no_state: bool | None = None  # a PIN scenario run without persistentState
    missing_outcomes: list[str] | None = None  # timing outcomes of TIMING_OUTCOMES the report did not measure


def _num(x) -> bool:
    """A finite JSON number (NaN or an infinity would slip past every comparison with the threshold)."""
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _reject_constant(name: str):
    raise ValueError(f"{name} is not a JSON number")


def _scenario_part(r: dict, where: str) -> Part:
    steps = r.get("steps")
    if not isinstance(steps, list) or not steps or not all(
            isinstance(s, dict) and isinstance(s.get("name"), str) and isinstance(s.get("passed"), bool)
            for s in steps):
        raise ReportError(f"{where}: pin-scenario report needs a non-empty \"steps\" list of {{name, passed}}")
    failures = [f"{s['name']}: {s.get('detail') or 'failed'}" for s in steps if not s["passed"]]
    names = {s["name"] for s in steps}
    failures += [f"{n}: missing from the report" for n in SCENARIO_CHECKS if n not in names]
    warnings = []
    no_state = not any(n in names for n in SCENARIO_STATE_CHECKS)
    if no_state:
        warnings.append(NO_STATE)
    else:
        # A report that ran some state checks must have run all of them.
        failures += [f"{n}: missing from the report" for n in SCENARIO_STATE_CHECKS if n not in names]
    failed = sum(not s["passed"] for s in steps)
    summary = (f"{failed} of {len(steps)} checks failed" if failed else f"all {len(steps)} checks passed")
    if r["result"] == "pass" and failures:
        failures.append("the report says pass, but its checks do not")
    return Part("pin-scenario", "fail" if failures else "pass", summary, failures=failures, warnings=warnings,
                no_state=no_state or None)


def _timing_part(r: dict, where: str) -> Part:
    outcomes, pairs, threshold = r.get("outcomes"), r.get("pairs"), r.get("threshold")
    # Every key used below must be a string: an unhashable value (a list) would raise TypeError in `in outcomes`.
    if not (isinstance(outcomes, dict) and len(outcomes) >= 2 and all(
            isinstance(o, dict) and isinstance(o.get("n"), int) and not isinstance(o.get("n"), bool)
            and _num(o.get("median_ms"))
            for o in outcomes.values())):
        raise ReportError(f"{where}: unlock-timing report needs \"outcomes\" with at least 2 {{n, median_ms}}")
    if not (isinstance(pairs, list) and pairs and all(
            isinstance(p, dict) and isinstance(p.get("a"), str) and isinstance(p.get("b"), str)
            and p["a"] in outcomes and p["b"] in outcomes and _num(p.get("t"))
            for p in pairs)):
        raise ReportError(f"{where}: unlock-timing report needs \"pairs\" of {{a, b, t}} between its outcomes")
    if not _num(threshold) or threshold <= 0:
        raise ReportError(f"{where}: unlock-timing report needs a positive \"threshold\"")
    worst = max(pairs, key=lambda p: abs(p["t"]))
    t = abs(worst["t"])
    n = min(o["n"] for o in outcomes.values())
    failures, warnings = [], []
    if t >= TIMING_THRESHOLD:
        failures.append(f"the unlock time reveals the outcome: |t| = {t:.2f} ({worst['a']} vs {worst['b']}) "
                        f">= {TIMING_THRESHOLD}")
    if threshold > TIMING_THRESHOLD:
        warnings.append(f"the report used threshold {threshold:g}; judged at {TIMING_THRESHOLD}")
    if n < TIMING_MIN_SAMPLES:
        warnings.append(f"only {n} samples per outcome (at least {TIMING_MIN_SAMPLES} recommended): a pass rules out "
                        "only large differences")
    missing = sorted(TIMING_OUTCOMES - set(outcomes))
    if missing:
        warnings.append(_not_measured(missing))
    # Pairs are unordered and so is a JSON object: a report re-encoded with sorted keys must judge the same.
    compared = [frozenset((p["a"], p["b"])) for p in pairs]
    if any(len(c) < 2 for c in compared):
        failures.append("the report compares an outcome with itself")
    if len(set(compared)) != len(compared):
        failures.append("the report compares a pair of outcomes more than once")
    expected = {frozenset((a, b)) for i, a in enumerate(outcomes) for b in list(outcomes)[i + 1:]}
    if set(compared) != expected:
        failures.append("the report does not compare every pair of outcomes")
    medians = ", ".join(f"{k} {v['median_ms']:.0f}" for k, v in outcomes.items())
    # The sign says how t compares with the threshold; other failures are listed on their own.
    summary = (f"largest |t| = {t:.2f} ({worst['a']} vs {worst['b']}) {'>=' if t >= TIMING_THRESHOLD else '<'} "
               f"{TIMING_THRESHOLD}; n = {n} per outcome; median ms: {medians}")
    return Part("unlock-timing", "fail" if failures else "pass", summary, failures=failures, warnings=warnings,
                missing_outcomes=missing or None)


def parse_report_line(payload: str, where: str) -> Part:
    try:
        # Python accepts NaN and Infinity, which are not JSON; reject them rather than compare with them.
        r = json.loads(payload, parse_constant=_reject_constant)
    except json.JSONDecodeError as e:
        raise ReportError(f"{where}: not valid JSON ({e.msg}); was the line cut by the log?") from None
    except ValueError as e:
        raise ReportError(f"{where}: not valid JSON ({e})") from None
    if not isinstance(r, dict):
        raise ReportError(f"{where}: a report must be a JSON object")
    if r.get("format") != REPORT_FORMAT:
        raise ReportError(f"{where}: report format {r.get('format')!r} is not supported (expected {REPORT_FORMAT}); "
                          "use the duress-check that matches the package:duress version")
    if r.get("result") not in ("pass", "fail"):
        raise ReportError(f"{where}: \"result\" must be \"pass\" or \"fail\"")
    check = r.get("check")
    if check not in ("pin-scenario", "unlock-timing"):
        raise ReportError(f"{where}: unknown check {check!r}")
    try:
        part = (_scenario_part if check == "pin-scenario" else _timing_part)(r, where)
    except (TypeError, KeyError, AttributeError) as e:
        # A shape the validation above did not foresee: still a usage error with the line, never a traceback.
        raise ReportError(f"{where}: malformed {check} report ({e})") from None
    if r["result"] == "fail" and part.result == "pass":
        part.result, part.failures = "fail", ["the report says fail"]
    part.source = where
    part.device = str(r.get("device") or "")
    run_id = r.get("run_id", "")
    if not isinstance(run_id, str):
        raise ReportError(f"{where}: \"run_id\" must be a string")
    part.run_id = run_id
    return part


def read_device_reports(paths: list[str]) -> list[Part]:
    """Every report line in the given files (test output, logs; `-` for stdin), in order."""
    parts = []
    for path in paths:
        name = "<stdin>" if path == "-" else path
        try:
            if path == "-":
                lines = sys.stdin.read().splitlines()
            else:
                with open(path, "rb") as fh:
                    text = decode_text(fh.read())  # a PowerShell redirect writes UTF-16
                if text is None:
                    raise ReportError(f"{path}: not a text file")
                lines = text.splitlines()
        except OSError as e:
            raise ReportError(f"{name}: {e.strerror}") from None
        except UnicodeDecodeError:
            raise ReportError(f"{name}: not UTF-8 text") from None
        for i, line in enumerate(lines, 1):
            at = line.find(REPORT_PREFIX)
            if at >= 0:
                parts.append(parse_report_line(line[at + len(REPORT_PREFIX):].strip(), f"{name}:{i}"))
    return parts


def combine(static: Part, device: list[Part], require_all: bool, strict: bool,
            run_id: str | None = None) -> tuple[list[Part], bool]:
    """All parts, one per run, with a `missing` entry for each device part never run; and whether the whole fails.

    With `require_all`, a PIN scenario without persistentState fails: the profile-revealing state outside the vault
    is the one thing the other checks cannot see; so does a timing report that did not measure every outcome (real,
    duress, panic and wrong): the pairs that matter are duress and panic against real. With `run_id`, a report from any other run fails, so an old log
    cannot stand in for this run."""
    for p in device:
        if run_id is not None and p.run_id != run_id:
            p.result = "fail"
            p.failures = (p.failures or []) + [
                f"report is from run {p.run_id!r}, not {run_id!r}" if p.run_id else
                f"report has no run_id (expected {run_id!r}); pass --dart-define=DURESS_CHECK_RUN_ID={run_id} "
                "to flutter test"]
        if require_all and p.no_state:
            p.result = "fail"
            p.warnings = [w for w in p.warnings or [] if w != NO_STATE]
            p.failures = (p.failures or []) + [NO_STATE + " (required with --all)"]
        if require_all and p.missing_outcomes:
            p.result = "fail"
            p.warnings = [w for w in p.warnings or [] if w != _not_measured(p.missing_outcomes)]
            p.failures = (p.failures or []) + [_not_measured(p.missing_outcomes) + " (required with --all)"]
        # Apply strict mode after removing warnings promoted by --all.
        if strict and p.warnings:
            p.result = "fail"
    parts = [static] + device
    for check in ("pin-scenario", "unlock-timing"):
        if not any(p.check == check for p in device):
            parts.append(Part(check, "missing", "no report line for it in the device reports"))
    failed = any(p.result == "fail" or (require_all and p.result == "missing")
                 for p in parts)
    return parts, failed


def result_label(part: Part) -> str:
    return "NOT RUN" if part.result == "missing" else part.result.upper()


def report_parts_text(parts: list[Part], failed: bool, require_all: bool, out) -> None:
    print("\nIntegration checker: all parts", file=out)
    for p in parts:
        label = result_label(p)
        where = ", ".join(x for x in (p.device, p.source) if x)
        print(f"  {PARTS[p.check]:14} {label:9}{p.summary}{f' ({where})' if where else ''}", file=out)
        for f in p.failures or []:
            print(f"  {'':14} {'':9}FAIL: {f}", file=out)
        for w in p.warnings or []:
            print(f"  {'':14} {'':9}WARNING: {w}", file=out)
    bad = sum(p.result == "fail" for p in parts)
    missing = [PARTS[p.check] for p in parts if p.result == "missing"]
    if failed:
        why = [f"{bad} part run(s) failed"] if bad else []
        if require_all and missing:
            why.append(f"not run: {', '.join(missing)}")
        print(f"\nFAIL: {'; '.join(why)}", file=out)
    elif missing:
        print(f"\nPASS for the parts that ran; not run: {', '.join(missing)} (--all requires every part)", file=out)
    else:
        print("\nPASS: static scan, PIN scenario and unlock timing all passed. This is evidence, not proof: the "
              "change still needs human review, and the library an external audit before it protects real funds.",
              file=out)


# --------------------------------------------------------------------------------------------------------------
# CLI


def report_text(sc: Scanner, findings: list[Finding], failed: bool, out, combined: bool = False) -> None:
    android = [sc.rel(p) for p in sc.app_manifests()]
    ios = [sc.rel(p) for p in sc.ios_apps()]
    flutter = any(s.lang == "dart" for s in sc.sources)
    print(f"duress-check {VERSION}: {sc.root}", file=out)
    print(f"  Android app: {', '.join(android) or 'none'}; iOS app: {', '.join(ios) or 'none'}; "
          f"Dart sources: {'yes' if flutter else 'no'}; {sc.files_scanned} files scanned", file=out)
    print(file=out)
    seen_rules = []
    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        print(f"{f.severity.upper():7} {f.rule:17} {loc}", file=out)
        print(f"        {f.message}", file=out)
        if f.snippet:
            print(f"        > {f.snippet}", file=out)
        if f.rule not in seen_rules:
            seen_rules.append(f.rule)
    if seen_rules:
        print("\nHow to fix:", file=out)
        for r in seen_rules:
            _, title, fix, sec = RULES[r]
            print(f"  {r}: {title}. {fix} ({DOC} {sec})", file=out)
    errors = sum(f.severity == "error" for f in findings)
    warnings = len(findings) - errors
    print(f"\n{'FAIL' if failed else 'PASS'}: {errors} error(s), {warnings} warning(s)", file=out)
    if not combined:
        print("A static scan cannot prove the integration is safe: also run the end-to-end PIN scenario and the timing "
              "check on a device, and join all three with --all --device-report.", file=out)


def report_summary(files: int, findings: list[Finding], parts: list[Part], failed: bool) -> None:
    # Use only fixed labels and counts. Device messages and source paths can include app data.
    print(f"{'FAIL' if failed else 'PASS'} | {files} files | {parts[0].summary}")
    counts = Counter((f.severity, f.rule) for f in findings)
    for (severity, rule), count in sorted(counts.items()):
        print(f"  {severity.upper()} {rule} x{count} — {RULES[rule][1]}")
    for part in parts[1:]:
        label = result_label(part)
        print(f"  {PARTS[part.check]} {label} ({len(part.warnings or [])} warnings)")


def report_markdown(files: int, findings: list[Finding], parts: list[Part], failed: bool, strict: bool) -> None:
    # Keep all app-controlled strings out of pull request Markdown, including device labels.
    print(f"## duress-check — {'FAIL' if failed else 'PASS'}\n")
    print(f"{files} files scanned · {parts[0].summary} · strict mode {'on' if strict else 'off'}\n")
    print("| Check | Result | Warnings |\n| --- | --- | ---: |")
    for part in parts:
        label = result_label(part)
        warnings = (sum(f.severity == "warning" for f in findings)
                    if part.check == "static-scan" else len(part.warnings or []))
        print(f"| {PARTS[part.check]} | {label} | {warnings} |")
    if len(parts) == 1:
        print("\nStatic scan only. Device checks were not requested.")
    if findings:
        print("\n| Rule | Severity | Count |\n| --- | --- | ---: |")
        for (severity, rule), count in sorted(Counter((f.severity, f.rule) for f in findings).items()):
            print(f"| `{rule}` | {severity} | {count} |")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="duress-check", description=__doc__.split("\n\n")[0])
    ap.add_argument("path", nargs="?", default=".", help="root of the app's source tree (default: .)")
    output = ap.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print the report as JSON")
    output.add_argument("--summary", action="store_true", help="group findings by rule and omit paths and snippets")
    output.add_argument("--format", choices=("markdown", "text", "json"), help="select the report format")
    ap.add_argument("--strict", action="store_true", help="fail on warnings too")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule (repeatable)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip paths matching a glob relative to the root (repeatable)")
    ap.add_argument("--include-tests", action="store_true", help="also scan test directories")
    ap.add_argument("--device-report", action="append", default=[], metavar="FILE",
                    help="saved output of the app's integration tests with duress-check-report lines from the PIN "
                         "scenario and the timing check; '-' reads stdin (repeatable)")
    ap.add_argument("--all", action="store_true",
                    help="fail unless the static scan, the PIN scenario and the timing check all ran and passed")
    ap.add_argument("--run-id", metavar="ID",
                    help="fail any device report whose run_id is not ID (the tests get it with "
                         "--dart-define=DURESS_CHECK_RUN_ID=ID), so a report from an older run cannot be reused")
    ap.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    ap.add_argument("--version", action="version", version=f"duress-check {VERSION}")
    a = ap.parse_args(argv)
    if a.list_rules:
        for r, (sev, title, fix, sec) in RULES.items():
            print(f"{r:17} {sev:7} {title} ({sec})")
        return 0
    unknown = [r for r in a.ignore if r not in RULES]
    if unknown:
        print(f"duress-check: unknown rule(s): {', '.join(unknown)} (see --list-rules)", file=sys.stderr)
        return 2
    if a.run_id is not None and not a.run_id.strip():
        print("duress-check: --run-id is empty (is the variable holding it set?)", file=sys.stderr)
        return 2
    if not os.path.isdir(a.path):
        print(f"duress-check: {a.path} is not a directory", file=sys.stderr)
        return 2
    try:
        device = read_device_reports(a.device_report)
    except ReportError as e:
        print(f"duress-check: {e}", file=sys.stderr)
        return 2
    combined = a.all or bool(a.device_report)
    sc = Scanner(a.path, include_tests=a.include_tests, excludes=a.exclude)
    findings = sc.run(set(a.ignore))
    static_failed = any(f.severity == "error" or a.strict for f in findings)
    errors = sum(f.severity == "error" for f in findings)
    static = Part("static-scan", "fail" if static_failed else "pass",
                  f"{errors} error(s), {len(findings) - errors} warning(s)")
    parts, failed = combine(static, device, a.all, a.strict, a.run_id) if combined else ([static], static_failed)
    if a.summary:
        report_summary(sc.files_scanned, findings, parts, failed)
    elif a.format == "markdown":
        report_markdown(sc.files_scanned, findings, parts, failed, a.strict)
    elif a.json or a.format == "json":
        out = {
            "tool": "duress-check", "version": VERSION, "root": sc.root, "result": "fail" if failed else "pass",
            "files_scanned": sc.files_scanned,
            "platforms": {"android": [sc.rel(p) for p in sc.app_manifests()], "ios": [sc.rel(p) for p in sc.ios_apps()]},
            "findings": [dict(asdict(f), title=RULES[f.rule][1], fix=RULES[f.rule][2], doc=f"{DOC} {RULES[f.rule][3]}")
                         for f in findings],
        }
        if combined:
            out["all_required"] = a.all
            out["parts"] = [{k: v for k, v in asdict(p).items() if v not in (None, "", []) and k not in ("no_state", "missing_outcomes")}
                            for p in parts]
        json.dump(out, sys.stdout, indent=2)
        print()
    else:
        report_text(sc, findings, static_failed, sys.stdout, combined)
        if combined:
            report_parts_text(parts, failed, a.all, sys.stdout)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
