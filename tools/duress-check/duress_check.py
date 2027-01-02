#!/usr/bin/env python3
"""duress-check: static scan of a wallet app for leaks around a duress-vault integration.

The library hides which profiles exist inside the vault file, but most leaks found in existing wallets were outside
it: flags in app settings, file and key names, logs, OS backups, keyboards that learn PINs. This tool looks for
those traces in the app's source tree (Flutter/Dart, Android Kotlin/Java + manifest + layouts, iOS Swift/Objective-C,
React Native JS/TS) and prints a pass/fail report. Rules follow docs/INTEGRATION.md.

It is a heuristic scan: a finding can be a false positive (silence it with a `duress-check: ignore[rule]` comment
on the line or the line above, or `--ignore rule`), and a pass does not prove the integration is safe.

Usage: python3 duress_check.py [path] [--json | --summary | --format markdown] [--strict] [--ignore RULE]
                               [--no-inline-ignore] [--exclude GLOB] [--include-tests] [--all] [--device-report FILE]
With --device-report (the saved output of the app's integration tests) it also reads the reports of the two device
parts of the checker, the PIN scenario and the app-level timing check, and gives one verdict over all three; --all
fails unless all three ran and passed.
Exit code: 0 pass, 1 the check failed (errors; also warnings with --strict; with --all, a part not run on every
device), 2 usage error, nothing to scan or an unreadable device report.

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
import plistlib
import re
import stat
import sys
import xml.etree.ElementTree as ET
from xml.parsers.expat import ExpatError
from dataclasses import asdict, dataclass

VERSION = "0.1.0"
DOC = "docs/INTEGRATION.md"

# rule id -> (default severity, title, fix, INTEGRATION.md section)
RULES = {
    "storage-key": (
        "error",
        "Profile-revealing data in app settings",
        "Keep everything per profile inside the vault (Profile.settings); no duress/decoy flags, profile counts or "
        "'last opened profile' in SharedPreferences, UserDefaults, DataStore, secure storage or Hive. Do not keep a copy "
        "of the PIN or the seed outside the vault; the device secret belongs in secure storage.",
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
    "lock-file": (
        "warning",
        "The vault's lock file may be deleted",
        "Never delete `<vault>.lock`: two processes or isolates could then hold \"the same\" lock and lose each other's "
        "writes. Vault.delete() removes the vault and keeps the lock file on purpose.",
        "§2",
    ),
    "profile-text": (
        "warning",
        "Text on the screen may depend on the profile",
        "Show the same words in every profile: a text that is there only in the decoy tells whoever looks at the screen "
        "which profile is open. Texts of the management screens behind openAdmin are fine; mark them with an ignore "
        "comment.",
        "§3",
    ),
    "clipboard-seed": (
        "error",
        "Seed phrase or private key copied to the clipboard, or shown as selectable text",
        "Never copy the seed phrase or show it as selectable text; copy addresses only, with auto-clear.",
        "§3",
    ),
    "share-seed": (
        "error",
        "Seed phrase or private key handed to the system share sheet",
        "Never share the seed phrase: the app the user picks, and often its server, gets a copy. Share addresses only.",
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
    "pin-check": (
        "warning",
        "Panic PIN set up without checking the PINs",
        "Pass the PINs the user has just typed to checkPins before create, addDecoy, addPanic and every admin PIN "
        "change, and refuse them if a problem is blocking. The library compares PINs only for equality: a panic PIN one "
        "typing error away from the real PIN wipes the wallet by accident.",
        "§3",
    ),
    "v2-upgrade": (
        "error",
        "Vault migrated to format v2 from an unlocked session",
        "Call upgradeToV2 only on the Admin that create returned, for every new vault (or that openAdmin returned, to "
        "finish a setup the app was killed in). On a session it works for the real PIN and fails for a decoy's, which "
        "gives the decoy away. An existing v1 vault moves to v2 by a reset and restore.",
        "§3",
    ),
    "v2-pin-change": (
        "warning",
        "A refused PIN change says why",
        "Show one message for PinInUse and PinChangeLimit, in every profile, for example \"This PIN cannot be used now\". "
        "Never say that a limit was reached and never show how many changes are left: the count is not restored by a "
        "decoy's PIN, so it tells the decoy from the real wallet.",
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
    "ios-protection": (
        "warning",
        "iOS file protection turned off",
        "Leave the default: iOS then keeps the app's files encrypted from a restart until the first unlock of the phone. "
        "With NSFileProtectionNone the vault can be copied from a phone that was never unlocked.",
        "§4",
    ),
    "ios-snapshot": (
        "warning",
        "App-switcher snapshot on iOS",
        "Cover the window (e.g. a blur view) when the app resigns active, so the app switcher does not keep a "
        "snapshot of the real profile.",
        "§3",
    ),
    "background-lock": (
        "warning",
        "Nothing reacts when the app goes to the background",
        "Lock on every way out of the app: Flutter AppLifecycleListener(onHide), Android onStop, iOS scene phase "
        "background, React Native AppState. Wipe the session, release the Vault and clear the screen. The scan only sees "
        "that a hook exists, not that it locks: test it by hand.",
        "§3",
    ),
    "not-scanned": (
        "warning",
        "Part of the app was not checked",
        "Make the file or directory readable UTF-8 text or well-formed XML (split a source file over 2 MiB), scan the "
        "app's root with its generated platform projects, or leave the path out on purpose with --exclude.",
        "§7",
    ),
    "ignore-comment": (
        "warning",
        "Ignore comment that is not valid",
        "Write `duress-check: ignore[rule]` (several rules: `ignore[rule-a, rule-b]`; a reason may follow), or "
        "`duress-check: ignore` as the last words of the comment. Anything else ignores nothing.",
        "§7",
    ),
}

# Library defaults (docs/API.md): below them a setting weakens R11 (timing) or makes PINs cheaper to guess.
MIN_UNLOCK_MS = 750
KDF_DEFAULT_M = 64 * 1024
KDF_DEFAULT_T = 3
# What `create` accepts (KdfParams in format.rs); outside it the vault is not made.
KDF_MAX_M, KDF_MAX_T, KDF_MAX_P = 256 * 1024, 8, 4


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
    ".mjs": "js",
    ".cjs": "js",
    ".mts": "js",
    ".cts": "js",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "build", ".build", ".dart_tool", ".gradle", ".idea", ".vscode", ".cxx",
    ".externalNativeBuild", "Pods", "Carthage", "DerivedData", "node_modules", ".symlinks", "ephemeral",
    ".pub-cache", ".fvm", "target", "uniffi",
}
TEST_DIRS = {
    "test", "tests", "integration_test", "androidTest", "testDebug", "testRelease", "__tests__", "__mocks__", "e2e",
    "testFixtures", "sharedTest",
    # Kotlin Multiplatform test source sets
    "commonTest", "androidUnitTest", "androidInstrumentedTest", "androidHostTest", "androidDeviceTest", "iosTest",
    "iosArm64Test", "iosX64Test", "iosSimulatorArm64Test", "appleTest", "nativeTest", "jvmTest", "desktopTest",
}
# Skipped names that are ordinary package names in code that always ships (`lib/` of a Dart package, `src/main/`).
SHIPPED_NAMES = TEST_DIRS | {"build", "target", "ephemeral"}
SKIP_FILES = ["duress_ffi.*", "*.g.dart", "*.freezed.dart", "*.min.js", "GeneratedPluginRegistrant.*"]
MAX_FILE = 2 * 1024 * 1024
MAX_PROJECT_FILE = 16 * 1024 * 1024  # manifests, resources, pubspec.yaml, package.json and Xcode projects


def clean(text: object) -> str:
    """Text from the scanned project or a device report, safe to print: a control character, an invisible or
    direction-changing one or a line break could forge a line of the report or hide one, `##[` starts a command in a
    GitHub Actions log."""
    out = "".join(c if c.isprintable() else " " if c == "\t" else
                  f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}" for c in str(text))
    return out.replace("##[", "## [")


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
    r"|io\.duress\w*|import\s+Duress\b|DuressFFI\w*|libduress\w*"
    # The same words with another meaning: a crash of a native library, a spoofed location, a count of wrong PINs.
    r"|(?i:(?:rust|go|golang|kernel)[\s_-]?panic(?!\w*[\s_-]?(?:mode|pin|wallet)))"
    r"|(?i:fake[\s_-]?(?:gps|location|provider)\w*)"
    r"|(?i:(?:failed|wrong|invalid|incorrect)[\s_-]?pins?[\s_-]?(?:count|number|attempts?)\w*)"
)
# The same words written together in lower case (`decoywallet.db`, `isduress`, `fakepin`).
JOINED_WORD = re.compile(r"duress|decoy|(?:fake|real|panic|hidden)(?:pins?|wallets?|vault)")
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
# Narrower for the share sheet: apps also share invite keys and secret links, seldom by copying a key.
SHARE_SECRET_WORDS = SEED_WORDS | {"entropy", "words", "phrase", "priv", "xpriv"}
CLIP_PUBLIC_WORDS = {"address", "addr", "xpub", "ypub", "zpub", "pub", "public", "invoice", "txid", "uri", "url",
                     "label", "memo", "amount"}
ASSIGN_RE = re.compile(r"\b(?:final|var|val|let|const|late)\s+(?:[\w<>?,\[\]]+\s+){0,12}?(\w+)\s*(?::\s*[\w<>?\[\]]+\s*)?=\s*"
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


# Names that often, but not always, belong to a duress feature: a wallet's "stealth mode" may only hide balances.
# Warnings. Only the word right after counts: "stealth address" and "emergency contact" are ordinary terms.
AMBIGUOUS_AFTER = {
    "stealth": {"mode", "pin", "pins", "passcode", "wallet", "wallets", "vault", "profile"},
    "emergency": {"pin", "pins", "passcode", "wallet", "wallets", "vault", "profile"},
}
AMBIGUOUS_JOINED = re.compile(r"stealth(?:mode|pin|passcode|wallet|vault)|emergency(?:pin|passcode|wallet|vault)")
AMBIGUOUS_WORD = re.compile(r"(?:stealth|emergency).*")
AMBIGUOUS_NOTE = re.compile(r"\('(?:stealth|emergency)[^'\n]{0,30}'\)")


def revealing(text: str) -> str | None:
    """The first word (or word pair) that reveals profiles, or None. A word that says so for certain comes before an
    ambiguous one."""
    ws = words(text)
    return (_match(ws, SINGLE_WORDS, PAIRS) or next((m.group(0) for w in ws if (m := JOINED_WORD.search(w))), None)
            or next((f"{a} {b}" for a, b in zip(ws, ws[1:]) if b in AMBIGUOUS_AFTER.get(a, ())), None)
            or next((m.group(0) for w in ws if (m := AMBIGUOUS_JOINED.search(w))), None))


# Words that make a name with a seed word say something about the seed instead of holding it: `seedBackedUp`,
# `hasSeed`, `mnemonicLength`, `encryptedSeed`, Material's `seedColor`.
SEED_STATE = {"backed", "backedup", "verified", "confirmed", "imported", "has", "is", "length", "count", "color", "colour",
              "encrypted", "exists", "needs", "should",
              # The nodes a peer-to-peer network starts from: `seedNodes`, `dnsSeed`.
              "node", "nodes", "peer", "peers", "dns"}
IDENT = re.compile(r"[A-Za-z_]\w*")


def seed_like(text: str) -> str | None:
    text = text.replace("fromSeed", " ")  # ColorScheme.fromSeed
    return _match(words(IDENT.sub(lambda m: " " if set(words(m.group(0))) & SEED_STATE else m.group(0), text)),
                  SEED_WORDS, SEED_PAIRS)


# What selectable text shows: a chain of names such as `wallet.mnemonic.join(' ')`.
SHOWN_TOKEN = re.compile(r"[A-Za-z_]\w*|[?!]{0,2}\.|[(\[{)\]}]|\S")
# Calls that show what they are given.
SHOWN_WRAPPERS = {"TextSpan", "String", "List", "Array", "NSAttributedString", "AttributedString"}
SHOWN_GETTER = re.compile(r"(?:get|read|load|fetch)(?:_|(?=[A-Z]))")
# Translations: `l10n.seedPhrase` is a label, not the seed.
SHOWN_LABEL_ROOTS = {"l10n", "loc", "localizations", "Localizations", "AppLocalizations", "i18n", "intl", "strings",
                     "Strings", "AppStrings", "S", "R", "LocaleKeys", "t", "tr"}
# Words after the seed word that make the name a label about the seed, or something public derived from it.
SHOWN_NOT_SEED = CLIP_PUBLIC_WORDS | {
    "title", "hint", "label", "warning", "help", "info", "message", "description", "explanation", "notice",
    "instructions", "prompt", "caption", "subtitle", "heading", "note", "tip", "button", "screen", "page", "route",
    "error", "fingerprint", "path", "count", "length", "size", "date", "time", "format", "status", "type", "version",
}
SHOWN_ARG_LIMIT = 600  # characters of one shown expression that are looked at


def _seed_chain(names: list[str]) -> bool:
    """Whether a chain of names stands for a seed, mnemonic or recovery phrase itself."""
    if not names or SHOWN_LABEL_ROOTS & set(names):
        return False
    ws = [w for n in names if not set(words(n)) & SEED_STATE for w in words(n)]
    for i, w in enumerate(ws):
        if w in ("seed", "mnemonic") or w in ("recovery", "backup", "secret") and ws[i + 1:i + 2] in (
                ["phrase"], ["words"]):
            return not set(ws[i + 1:]) & SHOWN_NOT_SEED
    return False


def shown_seed(expr: str) -> str | None:
    """The first name in the expression whose value is shown and is a seed, or None. Names inside a call that is not
    a wrapper are not shown: `deriveAddress(seed)` is an address."""
    chain: list[str] = []
    stack: list[bool] = []  # per open bracket: whether what is inside is still shown
    tokens = SHOWN_TOKEN.findall(expr)
    for i, t in enumerate(tokens + [";"]):
        shown = not stack or stack[-1]
        if t in "([{" and len(t) == 1:
            prev = tokens[i - 1] if i else ""
            inner = shown and (t != "(" or prev in SHOWN_WRAPPERS or not (prev[:1].isalpha() or prev[:1] == "_"))
            if inner:
                if _seed_chain(chain):
                    return ".".join(chain)
                chain = []
            stack.append(inner)
        elif t in ")]}" and len(t) == 1:
            if shown:
                if _seed_chain(chain):
                    return ".".join(chain)
                chain = []
            if stack:
                stack.pop()
        elif not shown:
            continue
        elif t[0].isalpha() or t[0] == "_":
            if i and not tokens[i - 1].endswith(".") and chain:
                if _seed_chain(chain):
                    return ".".join(chain)
                chain = []
            if tokens[i + 1:i + 2] == ["("] and (t in SHOWN_WRAPPERS or not SHOWN_GETTER.match(t)):
                continue  # a method: the chain goes on after its arguments
            chain.append(t)
        elif not t.endswith(".") and t not in ("?", "!"):
            if _seed_chain(chain):
                return ".".join(chain)
            chain = []
    return None


def sensitive_input(text: str) -> bool:
    """Whether the code of an input field speaks of a PIN or a seed."""
    return bool(set(words(text)) & PIN_WORDS) or seed_like(text) is not None


PROFILE_ID = r"(?:[A-Za-z_]\w*[?!]?\.)+\w*[pP]rofile(?:Id|ID|Index|Key|Uuid)?\b(?!\s*\()"
PROFILE_INTERP = re.compile(
    r"\$\{?\s*_?\w*[pP]rofile\w*|\\\(\s*\w*[pP]rofile\w*|\+\s*_?\w*[pP]rofile\w*|(?<!\w)\w*[pP]rofile\w*\s*\+\s*['\"`]"
    # A member of another object: `${session.profileId}`, `\(self.profile.id)`; not `${user.profileImageUrl}`.
    r"|(?:\$\{|\\\(|\+)\s*" + PROFILE_ID +
    r"|\bformat\s*(?:\(|:)[^()]*\b\w*[pP]rofile(?:Id|ID|Index)\b"
)


# --------------------------------------------------------------------------------------------------------------
# A small lexer: blank comments (keeping line breaks) and find string literals, enough to match parentheses.


def _blank(buf: list[str], text: str, a: int, b: int) -> None:
    buf[a:b] = re.sub(r"[^\n]", " ", text[a:b])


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


# How many characters of a call's arguments are looked at, not counting white space, comments and the text of strings
# (with them, ten times as many). A widget tree can be one long call; this bounds the work on unbalanced input. A call
# the rules judge that is longer is a `not-scanned` warning.
CALL_SCAN_LIMIT = 20000
# How deep in parentheses, counted from a call, its arguments are looked at. Each nested call is scanned again by every
# call around it; this keeps thousands of them linear. The deepest in the Flutter SDK is 23. Reported like the limit above.
CALL_DEPTH_LIMIT = 100
# Data-flow work allowed per file (names followed for file names and log messages): one unit per name and per value it
# can have. Keeps a file with thousands of calls linear; reaching it is a `not-scanned` warning.
FLOW_FILE_WORK = 100000
# How far from a lifecycle hook (in characters, each way) a cover or blur counts as built for it.
COVER_NEAR = 1500


# Block comments nest in these languages; in Java, JavaScript and Objective-C the first `*/` ends the comment.
NESTED_COMMENTS = {"kt", "swift", "dart"}
QUOTES = {"dart": "\"'", "kt": "\"'`", "java": "\"'", "swift": "\"`", "objc": "\"'", "js": "\"'`"}
TRIPLE_QUOTES = {"dart": "\"'", "kt": '"', "java": '"', "swift": '"'}
LEX_TOKEN = re.compile(r"[\"'`/#]")
STRING_STOP = {c: re.compile(r"[\\\n$" + c + "]") for c in "\"'`"}
INTERP_STOP = {"{": re.compile(r"[{}\"'`]"), "(": re.compile(r"[()\"'`]")}
COMMENT_EDGE = re.compile(r"/\*|\*/")
LINE_END = re.compile(r"\n")
JS_LINE_END = re.compile("[\n\u2028\u2029]")
# A regular expression literal on one line; `/` inside `[…]` does not end it.
JS_REGEX = re.compile("/(?:[^\\\\/\\[\n\u2028\u2029]|\\\\.|\\[(?:[^\\]\\\\\n\u2028\u2029]|\\\\.)*\\])+/[a-z]*")
# Words after which a `/` starts a regular expression, and words that may stand right before a quote.
JS_OPERATOR_WORDS = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do",
                     "instanceof", "yield", "await"}
JS_WORDS_BEFORE_QUOTE = JS_OPERATOR_WORDS | {"from", "import", "default", "extends", "export"}
CALL = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*(?:<[\w\s,.?<>\[\]]{0,200}>\s*)?\(")


class Source:
    def __init__(self, path: str, rel: str, text: str, lang: str):
        self.path, self.rel, self.text, self.lang = path, rel, text, lang
        self.lines = text.split("\n")
        self.line_starts = [0]
        self._flow_left = FLOW_FILE_WORK
        for m in re.finditer("\n", text):
            self.line_starts.append(m.end())
        self.comments: list[tuple[int, int]] = []
        self.strings: list[tuple[int, int]] = []  # the text of each string literal, without its quotes
        # Where a comment, a multi-line string or an interpolation starts that is still open at the end of the file:
        # everything after it was taken for its text.
        self.unclosed: list[tuple[int, str]] = []
        self.cut: set[int] = set()  # calls cut at CALL_SCAN_LIMIT or CALL_DEPTH_LIMIT
        self.code, self.skel = self._lex()
        self._match_brackets()

    # ---- comments and strings
    def _string(self, i: int, depth: int = 0) -> tuple[int, int, int]:
        """The string literal at i: (start of its text, end of its text, index past the closing quote)."""
        text, lang, n = self.text, self.lang, len(self.text)
        c = text[i]
        triple = c in TRIPLE_QUOTES.get(lang, "") and text.startswith(c * 3, i)
        q = c * 3 if triple else c
        multi = triple or (lang == "js" and c == "`")
        dart_raw = lang == "dart" and i > 0 and text[i - 1] == "r" and (
            i < 2 or not (text[i - 2].isalnum() or text[i - 2] in "_$"))
        escapes = not dart_raw and not (lang == "kt" and triple)
        interpolates = not dart_raw and (lang in ("dart", "kt") or multi and lang == "js")
        start = j = i + len(q)
        while (m := STRING_STOP[c].search(text, j)) is not None:
            j = m.start()
            if text[j] == "\\" and c != "\\":
                if not escapes:
                    j += 1
                elif lang == "swift" and text.startswith("(", j + 1):
                    j = self._interpolation(j + 1, depth)
                else:
                    j += 2
            elif text[j] == "\n":
                if not multi:
                    return start, j, j
                j += 1
            elif text[j] == "$":
                j = self._interpolation(j + 1, depth) if interpolates and text.startswith("{", j + 1) else j + 1
            elif text.startswith(q, j):
                while lang == "kt" and triple and text.startswith('"', j + 3):
                    j += 1  # `"""a""""`: the text ends with a quote
                return start, j, j + len(q)
            else:
                j += 1
        if multi and depth == 0 and not self.unclosed:
            self.unclosed.append((i, "string"))
        return start, n, n

    def _interpolation(self, i: int, depth: int) -> int:
        """Index past the `${…}` or `\\(…)` whose bracket opens at i; brackets inside nested strings do not count."""
        text, level = self.text, 0
        open_c, j = text[i], i
        while (m := INTERP_STOP[open_c].search(text, j)) is not None:
            j = m.start()
            if text[j] == open_c:
                level += 1
            elif text[j] in ")}":
                level -= 1
                if level == 0:
                    return j + 1
            elif depth < 20 and text[j] in QUOTES[self.lang]:
                j = self._string(j, depth + 1)[2]
                continue
            j += 1
        if not self.unclosed:
            self.unclosed.append((i, "string interpolation"))
        return len(text)

    def _js_regex_end(self, code: list[str], i: int) -> int | None:
        """End of the regular expression literal that starts at the `/` at i, or None if the `/` is a division or
        belongs to a JSX tag. `code` has the comments before i blanked."""
        k = i - 1
        while k >= 0 and code[k].isspace():
            k -= 1
        if k >= 0:
            p = code[k]
            if p.isalnum() or p in "_$":
                j = k
                while j >= 0 and k - j < 12 and (code[j].isalnum() or code[j] in "_$"):
                    j -= 1
                operand = "".join(code[j + 1:k + 1]) not in JS_OPERATOR_WORDS or (j >= 0 and code[j] == ".")
            elif p == ")":
                operand = not self._js_condition(code, k)
            elif p == "}":
                operand = "\n" not in code[k + 1:i]  # `{a}/{b}` in JSX; a statement starts on a line of its own
            elif p == ">":
                operand = not (k and code[k - 1] == "=")
            elif p in "+-":
                operand = bool(k) and code[k - 1] == p
            else:
                operand = p not in "(,=:[!&|?{;*%~^"
            if operand:
                return None
        m = JS_REGEX.match(self.text, i, i + 2000)
        return m.end() if m else None

    @staticmethod
    def _js_condition(code: list[str], k: int) -> bool:
        """True if the `)` at k closes the condition of `if (…)`, `while (…)`, `for (…)` or `with (…)`."""
        depth, i = 0, k
        while i >= 0 and k - i < 500:
            if code[i] == ")":
                depth += 1
            elif code[i] == "(":
                depth -= 1
                if depth == 0:
                    return re.search(r"(?<![\w.$])(?:if|while|for|with)\s*$", "".join(code[max(0, i - 12):i])) is not None
            i -= 1
        return False

    def _comment_end(self, i: int) -> int:
        """Index past the comment at i (`//` or `/*`)."""
        text = self.text
        if text[i + 1] == "/":
            m = (JS_LINE_END if self.lang == "js" else LINE_END).search(text, i)
            return m.start() if m else len(text)
        if self.lang in NESTED_COMMENTS:
            depth, j = 1, i + 2
            while depth and (m := COMMENT_EDGE.search(text, j)) is not None:
                depth, j = depth + (1 if m.group(0) == "/*" else -1), m.end()
            if not depth:
                return j
        elif (j := text.find("*/", i + 2)) >= 0:
            return j + 2
        self.unclosed.append((i, "comment"))
        return len(text)

    def _lex(self) -> tuple[str, str]:
        """(code, skel): the text with comments blanked, and the same with the text of strings blanked too."""
        text, lang = self.text, self.lang
        n = len(text)
        code, skel = list(text), list(text)
        i = 0
        while (token := LEX_TOKEN.search(text, i)) is not None:
            i = token.start()
            c = text[i]
            if c == "/":
                if text[i + 1:i + 2] in ("/", "*") and i + 1 < n:
                    j = self._comment_end(i)
                    self.comments.append((i, j))
                    _blank(code, text, i, j)
                    _blank(skel, text, i, j)
                    i = j
                elif lang == "js" and (end := self._js_regex_end(code, i)) is not None:
                    _blank(code, text, i + 1, end - 1)
                    _blank(skel, text, i + 1, end - 1)
                    i = end
                else:
                    i += 1
            elif c == "#":
                # Raw string: #"…"#, ##"…"##, #"""…"""# (no escapes, so the quote-and-backslash rules do not apply).
                j = i
                while j < n and text[j] == "#":
                    j += 1
                if lang == "swift" and j < n and text[j] == '"':
                    q = '"""' if text.startswith('"""', j) else '"'
                    closing = q + "#" * (j - i)
                    end = text.find(closing, j + len(q))
                    if end < 0:
                        self.unclosed.append((i, "string"))
                        end = n
                    _blank(skel, text, j + len(q), end)
                    self.strings.append((j + len(q), end))
                    j = min(n, end + len(closing))
                i = j
            elif c not in QUOTES[lang] or (lang == "js" and c == "'" and self._apostrophe(i)):
                i += 1
            else:
                a, b, i = self._string(i)
                _blank(skel, text, a, b)
                self.strings.append((a, b))
        return "".join(code), "".join(skel)

    def _apostrophe(self, i: int) -> bool:
        """`don't` in JSX text: in code only a keyword can stand right before a quote."""
        j = i
        while j > 0 and i - j < 12 and self.text[j - 1].isalnum():
            j -= 1
        return j < i and self.text[j:i] not in JS_WORDS_BEFORE_QUOTE

    # ---- positions and brackets
    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.line_starts, pos)

    def snippet(self, line: int) -> str:
        s = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        return s if len(s) <= 110 else s[:107] + "…"

    def _match_brackets(self) -> None:
        """Every bracket of the file with its partner. Each kind is matched on its own, so one stray bracket of
        another kind changes nothing."""
        self._ends: dict[int, int] = {}
        self._opens: dict[int, int] = {}
        self._statements: dict[int, tuple[list[int], list[int]]] = {}  # see statement_start
        stacks: dict[str, list[int]] = {"(": [], "[": [], "{": []}
        kinds = {")": "(", "]": "[", "}": "{"}
        for m in re.finditer(r"[()\[\]{}]", self.skel):
            c, i = m.group(0), m.start()
            if c in stacks:
                stacks[c].append(i)
            elif stacks[kinds[c]]:
                o = stacks[kinds[c]].pop()
                self._ends[o], self._opens[i] = i + 1, o

    def group_end(self, i: int) -> int:
        """Index just past the group that opens at i; the end of the file when it does not close."""
        return self._ends.get(i, len(self.skel))

    def in_block(self, pos: int) -> bool:
        """True if the innermost bracket around pos is a `{` (or there is none): a statement, not an argument."""
        if not hasattr(self, "_around"):
            # After each bracket: the kind of the innermost open one, and where the innermost open block starts.
            marks, kinds, stack = [], [], [("{", 0)]
            for m in re.finditer(r"[()\[\]{}]", self.skel):
                if m.group(0) in "([{":
                    stack.append((m.group(0), m.end() if m.group(0) == "{" else stack[-1][1]))
                elif len(stack) > 1:
                    stack.pop()
                marks.append(m.start())
                kinds.append(stack[-1])
            self._around = marks, kinds
        return self._innermost(pos)[0] == "{"

    def _innermost(self, pos: int) -> tuple[str, int]:
        marks, kinds = self._around
        k = bisect.bisect_left(marks, pos)
        return kinds[k - 1] if k else ("{", 0)

    def statement_start(self, pos: int) -> int:
        """Where the statement around pos starts: after the `{` of its block, or the last `;` or line break outside
        brackets that does not continue an expression. Each block is read once, however many positions are asked."""
        self.in_block(pos)
        block = self._innermost(pos)[1]
        starts, state = self._statements.setdefault(block, ([block], [block, 0]))
        j, depth = state
        while j < pos:
            c = self.skel[j]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth = max(0, depth - 1)
            elif depth == 0 and c == ";":
                starts.append(j + 1)
            elif depth == 0 and c == "\n":
                before = self.skel[starts[-1]:j].rstrip()
                if before and before[-1] not in "(,+=.?:&|" and not re.match(r"\s*[?.]", self.skel[j + 1:j + 20]):
                    starts.append(j + 1)
            j += 1
        state[:] = j, depth
        start = starts[bisect.bisect_right(starts, pos) - 1]
        while start < pos and self.skel[start].isspace():
            start += 1
        return start

    def type_scope(self, pos: int) -> bool:
        """True if pos is at the top level of the file or directly inside class-like bodies, not inside a function."""
        if not hasattr(self, "_scopes"):
            marks, states, stack, start = [], [], [], 0
            for m in re.finditer(r"[{};]", self.skel):
                i = m.start()
                if m.group(0) == "{":
                    is_type = TYPE_WORD.search(self.skel, start, i) is not None
                    stack.append(is_type and (not stack or stack[-1]))
                elif m.group(0) == "}" and stack:
                    stack.pop()
                start = i + 1
                marks.append(i)
                states.append(not stack or stack[-1])
            self._scopes = marks, states
        marks, states = self._scopes
        k = bisect.bisect_left(marks, pos)
        return k == 0 or states[k - 1]

    def _cut_end(self, a: int, end: int) -> int:
        """Where the arguments a..end stop being looked at: see CALL_SCAN_LIMIT."""
        if not hasattr(self, "_solid"):
            self._solid = [m.start() for m in re.finditer(r"\S", self.skel)]
        k = bisect.bisect_left(self._solid, a) + CALL_SCAN_LIMIT
        return min(end, a + 10 * CALL_SCAN_LIMIT, self._solid[k] if k < len(self._solid) else end)

    def _deep_ends(self) -> dict[int, int]:
        """For each `(` with more than CALL_DEPTH_LIMIT parentheses nested in it: where the first one too deep opens."""
        ends: dict[int, int] = {}
        opens: list[int] = []
        for m in re.finditer(r"[()]", self.skel):
            if m.group(0) == ")":
                if opens:
                    opens.pop()
                continue
            opens.append(m.start())
            if len(opens) > CALL_DEPTH_LIMIT:
                ends.setdefault(opens[-1 - CALL_DEPTH_LIMIT], m.start())
        return ends

    def calls(self) -> list[tuple[str, str, int, int, int]]:
        """(name, qualifier, start, args_start, args_end) for every `name(` and `name<T>(` in code."""
        if not hasattr(self, "_calls"):
            self._calls = out = []
            deep = self._deep_ends()
            for m in CALL.finditer(self.skel):
                open_i = m.end() - 1
                close_i = self.group_end(open_i)
                if close_i - open_i > CALL_SCAN_LIMIT and (end := self._cut_end(open_i, close_i)) < close_i:
                    self.cut.add(m.start())
                    close_i = end
                if (end := deep.get(open_i, close_i)) < close_i:
                    self.cut.add(m.start())
                    close_i = end + 1  # the last character is taken for the closing one below
                before = self.skel[max(0, m.start() - 120): m.start()]
                # One way to match each space (no `\s*[?!]?\s*`): an ambiguous pattern backtracks exponentially.
                q = QUALIFIER.search(before) if before.rstrip()[-1:] == "." else None
                out.append((m.group(1), re.sub(r"\s", "", q.group(1)) if q else "", m.start(), open_i + 1, close_i - 1))
        return self._calls

    def chain(self, pos: int) -> str:
        """The receiver chain right before the member at pos, with the calls in it: `Crashlytics.crashlytics().`."""
        skel, i = self.skel, pos

        def back(k: int, extra: str = "") -> int:
            low = max(0, k - 2000)
            while k > low and (skel[k - 1].isspace() or skel[k - 1] in extra):
                k -= 1
            return k

        for _ in range(12):
            k = back(i)
            if not k or skel[k - 1] != ".":
                break
            k = back(k - 1, "?!.")
            while k and skel[k - 1] in ")]":
                if k - 1 not in self._opens:
                    return skel[i:pos]
                k = back(self._opens[k - 1])
            if k and skel[k - 1] == ">" and (m := re.search(r"<[\w\s,.?<>]*$", skel[max(0, k - 200):k - 1])):
                k = max(0, k - 200) + m.start()
            j = k
            while j and (skel[j - 1].isalnum() or skel[j - 1] == "_"):
                j -= 1
            i = j
            if j == k:
                break
        return skel[i:pos]

    def positions(self, name: str) -> list[int]:
        """Where the word `name` stands in the code, in order (one pass over the file for all names)."""
        if not hasattr(self, "_words"):
            self._words: dict[str, list[int]] = {}
            for m in re.finditer(r"(?<!\w)[A-Za-z_]\w*", self.skel):
                self._words.setdefault(m.group(0), []).append(m.start())
        return self._words.get(name, [])

    def line_before(self, pos: int) -> str:
        """The text between the start of the line (at most 400 characters back) and pos."""
        return self.skel[max(self.skel.rfind("\n", max(0, pos - 400), pos) + 1, pos - 400, 0):pos]


class SqlFile(Source):
    """A SQLDelight file (`.sq`, `.sqm`): plain SQL, of which only the comments are blanked."""
    TOKEN = re.compile(r"--[^\n]*|/\*.*?(?:\*/|\Z)|'[^']*'", re.S)

    def _lex(self) -> tuple[str, str]:
        code = list(self.text)
        for m in self.TOKEN.finditer(self.text):
            if m.group(0)[0] not in "'\"":
                self.comments.append(m.span())
                _blank(code, self.text, *m.span())
        return "".join(code), "".join(code)


class ProtoFile(SqlFile):
    """A protobuf schema (`.proto`)."""
    TOKEN = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|'[^'\n]*'|\"[^\"\n]*\"", re.S)


class GradleFile(SqlFile):
    """A Gradle build file in Groovy; the Kotlin ones are read as Kotlin."""
    TOKEN = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|'(?:[^'\n\\]|\\.)*'|\"(?:[^\"\n\\]|\\.)*\"", re.S)


class CoreDataModel(SqlFile):
    """The XML of a Core Data model (`contents` in an `.xcdatamodel` folder)."""
    TOKEN = re.compile(r"<!--.*?(?:-->|\Z)", re.S)


QUALIFIER = re.compile(r"((?:[A-Za-z_]\w*\s*(?:[?!]\s*)?\.\s*)*)$")
TYPE_WORD = re.compile(r"\b(?:class|object|struct|enum|extension|interface|protocol|mixin|actor)\b")


def parse_plist(data: bytes) -> dict | None:
    """The dictionary of a property list, None if it holds none or is damaged."""
    try:
        found = plistlib.loads(data)
    except (ValueError, ArithmeticError, AttributeError, LookupError, TypeError, RecursionError, ExpatError):
        return None
    return found if isinstance(found, dict) else None


# --------------------------------------------------------------------------------------------------------------
# Scanner


class Scanner:
    def __init__(self, root: str, include_tests: bool = False, excludes: list[str] | None = None):
        self.root = os.path.abspath(root)
        self.include_tests = include_tests
        self.excludes = excludes or []
        self.findings: list[Finding] = []
        self._reported: set[tuple[str, str, int | None]] = set()  # the first `_reported_upto` findings, for `_already`
        self._reported_upto = 0
        self.sources: list[Source] = []
        self.manifests: list[str] = []
        self.layouts: list[str] = []
        self.storyboards: list[str] = []  # and .xib files
        self.sql_files: list[SqlFile] = []  # and the other files that describe what is stored
        self.info_plists: list[str] = []
        self.entitlements: list[str] = []
        self.pubspecs: list[str] = []
        self.xcconfigs: list[str] = []
        self.dart_libs: list[str] = []  # `lib/` directories next to a pubspec.yaml
        self.skipped_tests = 0  # files left out by their name (`*_test.dart`, `*.spec.ts`)
        self.ignored: dict[str, Counter] = {"comments": Counter(), "options": Counter()}
        self.xcodeprojs: list[str] = []
        self.files_scanned = 0
        self._flow_cache: dict = {}
        self._flow_shared: dict = {}
        self._contents: dict[str, bytes | None] = {}
        self._unchecked: set[str] = set()

    # ---- reading: every file is read once, and whatever cannot be checked is reported once
    def _not_scanned(self, path: str, message: str, line: int | None = None) -> None:
        if path not in self._unchecked:
            self._unchecked.add(path)
            self.add("not-scanned", path, line, message)

    def _read_bytes(self, path: str, limit: int = MAX_PROJECT_FILE) -> bytes | None:
        if path in self._contents:
            return self._contents[path]
        data = None
        try:
            # Opening a FIFO blocks and reading a device may never end.
            if not stat.S_ISREG(os.stat(path).st_mode):
                self._not_scanned(path, "Not a regular file; it was not checked")
            else:
                with open(path, "rb") as fh:
                    data = fh.read(limit + 1)
        except OSError as e:
            why = "symlink without a target" if os.path.islink(path) and not os.path.exists(path) else e.strerror
            self._not_scanned(path, f"Could not read the file ({why}); it was not checked")
        if data is not None and len(data) > limit:
            self._not_scanned(path, f"Larger than {limit // (1024 * 1024)} MiB; the file was not scanned")
            data = None
        self._contents[path] = data
        return data

    def _read_text(self, path: str, limit: int = MAX_PROJECT_FILE) -> str | None:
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

    def _limit(self, src: Source, what: str, pos: int | None = None) -> None:
        self._not_scanned(src.path, f"{what}; part of the file was not checked",
                          None if pos is None else src.line_of(pos))

    def _count_files(self) -> None:
        listed = self.manifests + self.layouts + self.storyboards + self.pubspecs
        self.files_scanned = len(self.sources) + len(self.sql_files) + sum(p not in self._unchecked for p in listed)

    # ---- discovery
    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root)

    def _excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.rstrip("/") + "/*") for g in self.excludes)

    def _skip_dir(self, parent: str, d: str) -> bool:
        """True if the directory `d` of `parent` holds no app source: build output, dependencies, tests."""
        if d.startswith(".") and d not in (".github",) or d.endswith((".xcworkspace", ".xcassets", ".framework",
                                                                      ".xcframework")):
            return True
        test = not self.include_tests and (d in TEST_DIRS or d.endswith("Tests"))
        if d not in SKIP_DIRS and not test:
            return False
        if d in SKIP_DIRS and d not in SHIPPED_NAMES:
            return True
        # Below `lib/` of a Dart package and `src/main/` a folder named `test` or `build` is part of the app.
        path = parent + os.sep
        return not (any(path.startswith(lib + os.sep) for lib in self.dart_libs)
                    or re.search(r"[\\/]src[\\/](?:main|\w+Main)[\\/]", path[len(self.root):]))

    def _hidden_target(self, target: str, real_root: str) -> str | None:
        """The skipped directory a link target inside the root lies in, if any."""
        here = self.root
        for d in os.path.relpath(target, real_root).split(os.sep):
            if d != "." and self._skip_dir(here, d):
                return self.rel(os.path.join(here, d))
            here = os.path.join(here, d)
        return None

    def discover(self) -> None:
        if os.path.isfile(self.root):
            raise SystemExit(f"duress-check: {clean(self.root)} is a file; pass the app's root directory")
        real_root = os.path.normcase(os.path.join(os.path.realpath(self.root), ""))
        for dirpath, dirnames, filenames in os.walk(self.root, onerror=self._walk_error):
            if "pubspec.yaml" in filenames:
                self.dart_libs.append(os.path.join(dirpath, "lib"))
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                if self._excluded(self.rel(full)):
                    continue
                if d.endswith(".xcodeproj"):
                    self.xcodeprojs.append(full)
                    continue
                if self._skip_dir(dirpath, d):
                    continue
                # os.walk does not follow links. A target inside the root is scanned where it is, unless that is a
                # skipped directory.
                if os.path.islink(full):
                    target = os.path.realpath(full)
                    if not os.path.normcase(os.path.join(target, "")).startswith(real_root):
                        self._not_scanned(full, "Symlinked directory that leads outside the scanned root; its files "
                                                "were not checked (scan the target too)")
                    elif hidden := self._hidden_target(target, real_root):
                        self._not_scanned(full, f"Symlinked directory that leads into the skipped directory {hidden}; "
                                                "its files were not checked")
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
                stem, ext = os.path.splitext(f)
                ext = ext.lower()
                if f == "AndroidManifest.xml":
                    self.manifests.append(path)
                elif f == "pubspec.yaml":
                    self.pubspecs.append(path)
                    self._read_text(path)
                elif ext == ".xml" and os.path.basename(dirpath).startswith("layout"):
                    self.layouts.append(path)
                elif ext in (".storyboard", ".xib"):
                    self.storyboards.append(path)
                elif ext in (".sq", ".sqm"):
                    if (text := self._read_text(path, MAX_FILE)) is not None:
                        self.sql_files.append(SqlFile(path, rel, text, "sql"))
                elif ext == ".proto":
                    if (text := self._read_text(path, MAX_FILE)) is not None:
                        self.sql_files.append(ProtoFile(path, rel, text, "proto"))
                elif f == "build.gradle":
                    if (text := self._read_text(path, MAX_FILE)) is not None:
                        self.sql_files.append(GradleFile(path, rel, text, "groovy"))
                elif ext == ".entitlements":
                    self.entitlements.append(path)
                elif f == "contents" and dirpath.endswith(".xcdatamodel"):
                    if self._current_model(dirpath) and (text := self._read_text(path, MAX_FILE)) is not None:
                        self.sql_files.append(CoreDataModel(path, rel, text, "xml"))
                elif f.endswith("Info.plist"):
                    self.info_plists.append(path)
                elif ext == ".xcconfig":
                    self.xcconfigs.append(path)
                elif ext in CODE_EXT:
                    if not self.include_tests and re.search(r"(Test|Tests|_test|\.test|\.spec)$", stem) and not (
                            CODE_EXT[ext] in ("kt", "java") and re.search(r"[\\/]src[\\/]main[\\/]", path)):
                        self.skipped_tests += 1
                        continue
                    text = self._read_text(path, MAX_FILE)
                    if text is not None:
                        src = Source(path, rel, text, CODE_EXT[ext])
                        self.sources.append(src)
                        if src.unclosed:
                            pos, what = src.unclosed[0]
                            line = src.line_of(pos)
                            self._not_scanned(path, f"The {what} that starts at line {line} does not end; the rest of "
                                                    "the file was not checked", line)
                elif (not ext and not f.startswith(".") and f not in SKIP_DIRS
                      and (self.include_tests or (f not in TEST_DIRS and not f.endswith("Tests")))
                      and os.path.islink(path) and not os.path.exists(path)):
                    # `os.walk` lists a link to a missing directory as a file.
                    self._not_scanned(path, "Symlink without a target; if it names a directory, its files were not "
                                            "checked")
        self._count_files()

    @staticmethod
    def _current_model(folder: str) -> bool:
        """Whether a Core Data model is the version in use: the older ones only describe files to migrate."""
        try:
            with open(os.path.join(os.path.dirname(folder), ".xccurrentversion"), "rb") as fh:
                name = (parse_plist(fh.read(MAX_FILE)) or {}).get("_XCCurrentVersionName")
        except OSError:
            return True
        return not name or name == os.path.basename(folder)

    def nothing_found(self) -> bool:
        """True if the root holds nothing of an app: a pass would say nothing."""
        return not (self.sources or any(not isinstance(s, GradleFile) for s in self.sql_files) or self.manifests or self.layouts or self.storyboards
                    or self.pubspecs or self.xcodeprojs
                    or self._unchecked)

    def check_platforms(self) -> None:
        """Source code without the platform project it belongs to: the rules that read the project (backup, recents,
        snapshots) have nothing to look at, so a pass would leave them out without a word."""
        android, ios = self.app_manifests(), self.ios_apps()
        langs: dict[str, list[Source]] = {}
        mac = [os.path.join(os.path.dirname(p), "") for p in self.xcodeprojs if p not in ios
               and os.path.lexists(os.path.join(p, "project.pbxproj"))
               and re.search(r"SDKROOT\s*=\s*\"?macosx", self._read_text(os.path.join(p, "project.pbxproj")) or "")]
        for s in self.sources:
            if s.path.lower().endswith((".kts", ".h")) or (s.lang in ("swift", "objc")
                                                           and any(s.path.startswith(m) for m in mac)):
                continue
            langs.setdefault(s.lang, []).append(s)
        jvm, apple = langs.get("kt", []) + langs.get("java", []), langs.get("swift", []) + langs.get("objc", [])
        shared = langs.get("dart", []) + langs.get("js", [])
        if jvm and not android and not any(p in self._unchecked for p in self.manifests):
            self._not_scanned(self.root, "Kotlin or Java code, but no AndroidManifest.xml with a launcher activity: the "
                                         "backup and recent-apps rules were not checked (scan the app's root)")
        if apple and not ios and not any({p, os.path.join(p, "project.pbxproj")} & self._unchecked
                                         for p in self.xcodeprojs):
            self._not_scanned(os.path.dirname(apple[0].path), "Swift or Objective-C code, but no Xcode project of an "
                              "iOS app: the backup and snapshot rules were not checked (generate the project first if "
                              "a tool such as XcodeGen or Tuist makes it)")
        if shared and not android and not ios and not jvm and not apple:
            self._not_scanned(self.root, "Dart or JavaScript code, but no Android or iOS project: the backup, "
                                         "recent-apps and snapshot rules were not checked (scan the app's root; "
                                         "generate the projects first, for example with `expo prebuild`)")

    # ---- reporting
    def add(self, rule: str, path: str, line: int | None, message: str, snippet: str = "", severity: str | None = None):
        if AMBIGUOUS_NOTE.search(message):
            severity = "warning"
        self.findings.append(Finding(rule, severity or RULES[rule][0], self.rel(path), line, message, snippet))

    def add_at(self, rule: str, src: Source, pos: int, message: str, severity: str | None = None) -> None:
        line = src.line_of(pos)
        self.add(rule, src.path, line, message, src.snippet(line), severity)

    # ---- source rules
    STORAGE_CALLS = re.compile(
        r"^(?:set|get)(?:Bool|String|Int|Double|StringList)$|^(?:put|get)(?:Boolean|String|Int|Long|Float|StringSet)$"
        r"|^getSharedPreferences$|^(?:boolean|string|int|long|float|double|stringSet|byteArray)PreferencesKey$"
        r"|^open(?:Lazy)?Box$|^(?:set|get|remove|delete|merge|multiGet|multiSet)Item(?:Async|Sync)?$|^(?:App|Scene)Storage$"
        r"|^SceneStorage$|^preferencesDataStore(?:File)?$|^useMMKV\w+$|^mmkvWithID$|^ColumnInfo$|^Entity$"
    )
    # Key-value stores with everyday method names (`box.put`, `storage.set`): judged by what the call is made on.
    STORE_METHODS = re.compile(r"^(?:put|putAll|get|set|write|read|remove|delete|containsKey|contains|box|lazyBox|"
                               r"(?:en|de)code\w*|getNumber|getBool)$")
    STORE_CHAIN = re.compile(r"(?<!\w)(?:Hive|GetStorage|MMKV)\b")
    STORE_VALUE = r"(?:Hive\s*\.\s*(?:\w*[bB]ox)|GetStorage|MMKV|createMMKV)\b"
    STORE_DECL = re.compile(
        r"(?<!\w)(\w+)\s*(?::\s*\w+\s*)?=\s*(?:await\s+)?(?:new\s+)?" + STORE_VALUE +
        r"|(?<![\w.])(?:Box|LazyBox|GetStorage|MMKV)\s*(?:<[^<>;(){}]*>)?\??\s+(\w+)\s*[,;)=]"
        r"|(?<![\w.])(\w+)\s*:\s*(?:MMKV|ObservableSettings)\b")
    # Rows of a database: `db.insert('t', {'is_decoy': 1})`, `ContentValues().apply { put("is_decoy", 1) }`.
    DB_CHAIN = re.compile(r"(?i)(?<!\w)(?:db|database|txn|batch|\w*Database)[?!]?\.\s*$")
    ROW_CHAIN = re.compile(r"(?i)(?<!\w)(?:values|cv|contentValues)[?!]?\.\s*$")
    SQL = re.compile(r"(?i)\s*(?:create|alter|insert|update|select|delete|drop)\s")
    SECURE_STORAGE_CALLS = {"write", "read", "delete", "containsKey"}
    FILE_CALLS = {
        "File", "Directory", "openFileOutput", "openFileInput", "getFileStreamPath", "getDatabasePath",
        "deleteDatabase", "openDatabase", "databaseBuilder", "getDir", "FileOutputStream", "FileInputStream",
        "appendingPathComponent", "appendPathComponent", "join", "withFile", "createFile", "createDirectory",
        "openRealm", "Realm", "Isar", "openIsar", "writeAsBytes", "writeAsString", "Path", "resolve",
        "openOrCreateDatabase", "openDatabaseAsync", "openDatabaseSync", "AndroidSqliteDriver", "NativeSqliteDriver",
        "driftDatabase", "SqliteDbConfiguration", "NSPersistentContainer", "NSPersistentCloudKitContainer",
        "ModelConfiguration", "DatabaseQueue", "DatabasePool", "writeAsStringAsync", "readAsStringAsync",
        "writeAsStringSync", "writeAsBytesSync",
    }
    FILE_CHAINS = {
        "open": re.compile(r"(?i)\b(?:sqlite3?|isar|realm)\s*\.\s*$"),
        **dict.fromkeys(("writeFile", "readFile", "appendFile", "unlink", "exists", "mkdir", "moveFile", "copyFile"),
                        re.compile(r"\b(?:RNFS|FileSystem|fs|ReactNativeBlobUtil|RNFetchBlob\.fs)\s*\.\s*$")),
    }
    KEYSTORE_CALLS = {"getKey", "containsAlias", "deleteEntry", "getEntry", "setEntry", "getCertificate",
                      # Keychain wrappers: react-native-keychain, flutter_secure_storage options
                      "setGenericPassword", "getGenericPassword", "resetGenericPassword", "setInternetCredentials",
                      "getInternetCredentials", "resetInternetCredentials", "IOSOptions", "AndroidOptions"}
    LOG_NAMES = {
        "print", "debugPrint", "println", "NSLog", "os_log", "logEvent", "setCustomKey", "setUserProperty",
        "recordError", "captureMessage", "captureException", "addBreadcrumb", "logError", "logInfo", "logDebug",
        "debugPrintSynchronously", "debugPrintThrottled", "printToConsole", "logWarning", "logMessage",
        "DDLogError", "DDLogWarn", "DDLogInfo", "DDLogDebug", "DDLogVerbose", "os_log_info", "os_log_debug",
        "os_log_error", "os_log_fault", "os_log_with_type", "logScreenView", "leaveBreadcrumb", "setCustomValue",
    }
    LOG_LEVELS = {"v", "d", "i", "w", "e", "wtf", "log", "debug", "info", "warning", "warn", "error", "notice",
                  "fault", "trace", "verbose", "critical", "fine", "finer", "severe", "shout", "track", "call", "fatal"}
    # What a level method is called on, with the calls in the chain: `Log.`, `appLogger.`, `Logger().`,
    # `Timber.tag("x").`, `ref.read(loggerProvider).`, `Crashlytics.crashlytics().`.
    LOG_CHAIN = re.compile(r"(?<!\w)(?:_?log|_?logger|\w*Logger|\w*Log|\w+_log(?:ger)?|loggerProvider|Timber|Napier|"
                           r"_?talker|Talker\w*|console|Reactotron|developer|os|logging|Firebase\w*)(?!\w)")
    ANALYTICS_CHAIN = re.compile(r"(?i)(?<!\w)_?(?:firebase)?(?:analytics|crashlytics|mixpanel|amplitude|posthog|sentry|"
                                 r"bugsnag|datadog|telemetry|rollbar)\w*")
    ANALYTICS_CALLS = {"capture", "identify", "screen", "setTag", "setExtra", "setContext", "setContexts", "notify",
                       "trackEvent", "sendEvent", "setUserProperties", "register", "setCustomKeys"}
    STDOUT_CHAIN = re.compile(r"(?:^|\W)(?:stdout|stderr|System\s*\.\s*(?:out|err))\s*\.\s*$")
    # The number or the kinds of profiles, read from the vault for a message.
    PROFILE_LIST = re.compile(r"\bprofiles\s*(?:\(\s*\))?\s*[?!]?\.\s*(?:size|length|count|map|joinToString)\b")
    TEXT_FIELDS = {"TextField", "TextFormField", "CupertinoTextField", "CupertinoTextFormFieldRow", "EditableText"}

    def scan_sources(self) -> None:
        self._compose_scopes()
        for src in self.sources:
            if src.lang == "js":
                self._scan_text_inputs(src)
            self._scan_calls(src)
            self._scan_log_lambdas(src)
            self._scan_text_choices(src)
            self._scan_subscripts(src)
            self._scan_objc_defaults(src)
            self._scan_models(src)
            self._scan_serializers(src)
            self._scan_swift_encoders(src)
            self._scan_js_stores(src)
            self._scan_clipboard_assignments(src)
            self._scan_guard_assignments(src)
            self._scan_auto_submit(src)
            self._scan_keychain(src)
            self._scan_selectable(src)
            self._scan_misc(src)
        for src in self.sql_files:
            if isinstance(src, CoreDataModel):
                self._scan_core_data(src)
            elif not isinstance(src, (ProtoFile, GradleFile)):
                self._scan_sql_file(src)
        self._scan_protos()
        self._scan_gradle()
        self._scan_pin_check()
        self._scan_v2()

    # Comments are blanked in `code`; the Dart import is a string, so `code` is searched and not `skel`.
    USES_LIBRARY = re.compile(r"package:duress/|(?<![\w.])(?:io|uniffi)\.duress\b|\bimport\s+Duress(?:FFI)?\b")
    CHECKS_PINS = re.compile(r"(?<!\w)(?<!fun )(?<!func )(?:checkPins|check_pins)\s*\(|::\s*checkPins\b")

    def _scan_pin_check(self) -> None:
        """`admin.addPanic(…)` in an app that calls `checkPins` nowhere. Whether every PIN passes through the check is
        not visible to the scan, so one call anywhere is enough."""
        if any(self.CHECKS_PINS.search(s.skel) for s in self.sources) or \
                not any(self.USES_LIBRARY.search(s.code) for s in self.sources):
            return
        for src in self.sources:
            for name, _, start, _, _ in src.calls():
                if name in ("addPanic", "add_panic") and src.skel[max(0, start - 80):start].rstrip().endswith("."):
                    self.add_at("pin-check", src, start, f"{name}(…) sets up a panic PIN, but the app never calls "
                                "checkPins")

    # ---- format v2: the migration and the answers of Session.changePin
    LIMIT_NAMES = ("PinChangeLimit", "PinChangeLimitDuressException")
    IN_USE_NAMES = ("PinInUse", "PinInUseDuressException")
    # Calls whose PinInUse may have a message of its own: only the owner gets there.
    ADMIN_PIN_CALLS = {"addDecoy", "addPanic", "changePrimaryPin", "changeProfilePin", "openAdmin"}
    # Migrations and error handlers looked at per file; each is compared with the whole file.
    V2_HANDLERS = 100

    def _scan_v2(self) -> None:
        if not any(self.USES_LIBRARY.search(s.code) for s in self.sources):
            return
        for src in self.sources:
            if src.lang in ("dart", "kt", "java", "swift"):
                self._scan_v2_upgrade(src)
                self._scan_v2_pin_change(src)

    def _scan_v2_upgrade(self, src: Source) -> None:
        typed: dict[str, bool] = {}  # whether a name is declared as a Session, one pass over the file per name
        for pos in src.positions("upgradeToV2")[:self.V2_HANDLERS]:
            chain = src.chain(pos)
            if not chain:
                continue  # a declaration, or a method of the app's own
            session = re.search(r"(?<!\w)unlock\s*\(", chain) is not None
            if not session and (m := re.fullmatch(r"(?:(?:this|self)\s*[?!]*\.\s*)?([A-Za-z_]\w*)\s*[?!]*\.\s*", chain)):
                name = m.group(1)
                if name not in typed:
                    typed[name] = re.search(rf"(?<!\w)Session\s*[?!]?\s+{name}(?!\w)|(?<!\w){name}\s*:\s*Session(?!\w)",
                                            src.skel) is not None
                value = "" if typed[name] else self._definition_at(src, name, pos) or ""
                session = typed[name] or re.search(r"\.\s*unlock\s*\(", value) is not None
            if session:
                self.add_at("v2-upgrade", src, pos, "upgradeToV2() on a session: it fails for a decoy's PIN")

    def _scan_v2_pin_change(self, src: Source) -> None:
        for name, _, start, _, _ in src.calls():
            if name == "maxSessionRotations" and not re.search(r"\b(?:fun|func|int)\s+$", src.line_before(start)):
                self.add_at("v2-pin-change", src, start, "maxSessionRotations() in the app: the number of PIN changes must "
                            "not be shown")
        limits = [p for n in self.LIMIT_NAMES for p in src.positions(n)]
        whole = None
        for pos in limits[:self.V2_HANDLERS]:
            if (answer := self._answer(src, pos)) is None:
                continue
            whole = whole if whole is not None else re.sub(r"\s+", "", src.code)
            if whole.count(answer) < 2 and not self._shares_answer(src, pos):
                self.add_at("v2-pin-change", src, pos, "PinChangeLimit gets an answer of its own")
        if limits or any(c[0] in self.ADMIN_PIN_CALLS for c in src.calls()):
            return
        # PinInUse has a message, and the limit falls through to another one.
        if change := next((c[2] for c in src.calls() if c[0] == "changePin" and src.chain(c[2])), None):
            for pos in [p for n in self.IN_USE_NAMES for p in src.positions(n)][:self.V2_HANDLERS]:
                answer = self._answer(src, pos)
                if answer is not None and re.sub(r"\s+", "", src.code).count(answer) < 2:
                    self.add_at("v2-pin-change", src, change, "changePin(…) handles PinInUse but not PinChangeLimit, so "
                                "the two get different answers")
                    break

    def _shares_answer(self, src: Source, pos: int) -> bool:
        """True if the same handler is for PinInUse too: `case .PinInUse, .PinChangeLimit:`."""
        at = self._answer_at(src, pos)
        return any(self._answer_at(src, p) == at for n in self.IN_USE_NAMES for p in src.positions(n) if abs(p - pos) < 400)

    def _answer(self, src: Source, pos: int) -> str | None:
        """What the app does for the error named at pos, without white space; None if nothing or only a rethrow."""
        span = self._answer_at(src, pos)
        text = re.sub(r"\s+", "", src.code[slice(*span)]) if span else ""
        return None if re.fullmatch(r"\{?(?:rethrow|throw\w*|break|continue)?;?\}?", text) else text

    def _answer_at(self, src: Source, pos: int) -> tuple[int, int] | None:
        """Where the code of the handler for the error named at pos is: a catch block, a branch of `when` or `switch`, or
        the value of `e is PinChangeLimit ? … : …`. None if the name is used in another way."""
        skel, i = src.skel, pos
        end = min(len(skel), pos + 400)
        while i < end:
            c = skel[i]
            if c == "{":
                return i, src.group_end(i)
            if c in ":?" or skel.startswith(("->", "=>"), i):
                if c == "?" and skel[i + 1:i + 2] in (".", "?", ":"):
                    return None
                start = i + (1 if c in ":?" else 2)
                while start < len(skel) and skel[start].isspace():
                    start += 1
                if skel[start:start + 1] == "{":
                    return start, src.group_end(start)
                return start, self._answer_end(src, start, c)
            if c in ";}":
                return None
            if c == "(":
                i = src.group_end(i)
                continue
            if c == "\n" and skel[max(0, i - 200):i].rstrip()[-1:] not in (",", "|", "(") \
                    and not re.match(r"\s*[{|&)?]|\s*->|\s*=>", skel[i:i + 200]):
                return None
            i += 1
        return None

    @staticmethod
    def _answer_end(src: Source, start: int, opener: str) -> int:
        """Where a branch without braces ends: at the next `case` after a `:`, else at the end of the expression."""
        skel, i = src.skel, start
        end = min(len(skel), start + 2000)
        while i < end:
            c = skel[i]
            if c in "([{":
                i = src.group_end(i)
                continue
            if c in ")]}" or c == "," and opener != ":":
                return i
            if opener == "?" and c == ":":
                return i
            if opener == ":" and re.match(r"(?:case|default)\b", skel[i:i + 8]) and not skel[i - 1].isalnum():
                return i
            if opener in "-=" and c in ";\n" and i > start:
                return i
            i += 1
        return end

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
        if self._varies(src, name):
            return None
        if value is not None:
            return self._eval_int(src, value, depth + 1, seen | {name})
        found = self._elsewhere(src, name)
        if found is None or found == "many" or self._varies(found[0], name, members=True):
            return None
        return self._eval_int(found[0], found[1], depth + 1, seen | {name})

    def _varies(self, src: Source, name: str, members: bool = False) -> bool:
        """True if `name` can hold more than its first definition says: it is assigned again, defined twice in the
        file or also the name of a number parameter. Telling the scopes apart is beyond this scan. With `members`
        (a name used from another file) local definitions and parameters do not count."""
        cache = src.__dict__.setdefault("_varying", {})
        if (name, members) not in cache:
            cache[name, members] = self._find_varies(src, name, members)
        return cache[name, members]

    def _find_varies(self, src: Source, name: str, members: bool) -> bool:
        n = re.escape(name)
        declared = 0
        for m in self._around(src, name, self.VAR_DEF + n + r"\s*(?::\s*[\w?<>.]+\s*)?=(?![=>])"):
            declared += not members or src.type_scope(m.start())
        if declared > 1:
            return True
        for m in self._around(src, name, r"(?<!\w)" + n + r"\s*(?:=(?![=>])|(?:[-+*/%|&^]|<<|>>|\?\?)=|\+\+|--)|"
                                         r"(?:\+\+|--)\s*" + n + r"\b"):
            before = src.line_before(m.start())
            # Not a declaration, and not a named argument (`f(ms = 3)`).
            if src.in_block(m.start()) and not re.search(r"\b(?:val|var|let|final|const|int|long|num|late)\s+"
                                                         r"(?:[\w<>?.]+\s+)?$", before):
                return True
        if members:
            return False
        types = r"(?:U?Int(?:8|16|32|64)?|U?Long|U?Short|int|long|num)\b\??"
        return any(not src.in_block(m.start()) for m in self._around(
            src, name, r"(?<![\w.])" + n + r"\s*:\s*" + types + r"\s*(?=[,)=])|\b" + types + r"\s+" + n +
            r"\s*(?=[,)}\]=])"))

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

    GUARD_FIELD = re.compile(r"(?:([\w)\]])\s*[?!]?\.\s*)?(?<!\w)`?(deviceSecret|device_secret|minUnlockMs|"
                             r"allowWithoutDeviceSecret|mCostKib|tCost|pCost)`?\s*=(?!=)\s*")

    def _scan_guard_assignments(self, src: Source) -> None:
        """`config.deviceSecret = null`, `config.apply { minUnlockMs = 0uL }` (Kotlin and Swift records are mutable;
        the Dart fields are final)."""
        if src.lang not in ("kt", "swift", "java"):
            return
        for m in self.GUARD_FIELD.finditer(src.skel):
            name, value = m.group(2), src.code[m.end():self._expr_end(src, m.end())].strip()
            if not m.group(1) and (not src.in_block(m.start()) or re.search(r"\b(?:val|var|let|const)\s+$",
                                                                            src.line_before(m.start()))):
                continue  # a named argument or a declaration
            if name in ("deviceSecret", "device_secret"):
                if m.group(1) and re.match(r"(?:null|nil)\b", value):
                    self.add_at("device-secret", src, m.start(),
                                f"the device secret is cleared after construction ({value[:4].strip()})")
                elif why := self._constant_secret(value):
                    self.add_at("device-secret", src, m.start(), f"the device secret is {why}")
            elif name == "allowWithoutDeviceSecret":
                self._judge_allow(src, m.start(), value, "the configuration")
            elif name == "minUnlockMs":
                self._judge_padding(src, m.start(), self._millis(src, value), "the configuration")
            else:
                n = self._eval_int(src, value, 0, frozenset())
                self._judge_kdf(src, m.start(), *(n if name == field else None for field in ("mCostKib", "tCost", "pCost")),
                                "the KDF settings")

    def _judge_allow(self, src: Source, pos: int, value: str, what: str) -> bool:
        """True if decoys without a device secret are allowed, which it reports."""
        if self._may_be_true(src, value):
            self.add_at("device-secret", src, pos, f"{what} allows decoys and panic PINs without a device secret")
            return True
        return False

    DURATION = re.compile(r"(?:const\s+)?Duration\s*\(([^()]*)\)")
    DURATION_MS = re.compile(r"(?:const\s+)?Duration\s*\(([^()]*)\)\s*\.\s*inMilliseconds\b")
    KT_DURATION_MS = re.compile(r"\b(\d[\d_]*)\s*\.\s*(milliseconds|seconds|minutes)\s*\.\s*inWholeMilliseconds\b")
    NAMED_DURATION = re.compile(r"(?:[A-Za-z_]\w*\s*\.\s*){0,4}([A-Za-z_]\w*)\s*\.\s*in(?:Whole)?Milliseconds\b")
    KT_DURATION = re.compile(r"(\d[\d_]*)\s*\.\s*(milliseconds|seconds|minutes)")
    UNIT_MS = {"milliseconds": 1, "seconds": 1000, "minutes": 60000}
    KT_CHOICE = re.compile(r"if\s*\(")
    DEBUG_WORDS = {"debug", "test", "tests", "testing", "profile", "dev"}
    NOT_WORDS = {"not", "non", "no", "disabled"}
    PLAIN_NAME = re.compile(r"(?:\w+\s*\.\s*)*([A-Za-z_]\w*)")

    @staticmethod
    def _split_top(text: str, op: str) -> list[str]:
        """`text` split at every `op` outside brackets."""
        parts, depth, at, i = [], 0, 0, 0
        while i < len(text):
            if text[i] in "([{":
                depth += 1
            elif text[i] in ")]}":
                depth -= 1
            elif depth == 0 and text.startswith(op, i):
                parts.append(text[at:i])
                i += len(op)
                at = i
                continue
            i += 1
        return [*parts, text[at:]]

    def _in_release(self, src: Source, cond: str, depth: int = 0) -> bool | None:
        """What a condition gives in a release build, or None if it can be either. Names are judged by their constant
        value, else by their words: `kDebugMode` is false there, `isRelease` and `!kDebugMode` are true."""
        cond = cond.strip()
        while cond.startswith("(") and _skip_group(cond, 0, "(", ")") == len(cond) and cond.endswith(")"):
            cond = cond[1:-1].strip()
        if not cond or len(cond) > 600 or depth > 8:
            return None
        if cond in ("true", "True", "false", "False"):
            return cond in ("true", "True")
        if branches := self._branches(cond):
            picked = self._release_branches(src, branches, depth)
            values = {self._in_release(src, b, depth + 1) for b in picked}
            return values.pop() if len(values) == 1 else None
        for op, decides in (("||", True), ("&&", False)):
            parts = self._split_top(cond, op)
            if len(parts) > 1:
                values = [self._in_release(src, p, depth + 1) for p in parts]
                return decides if decides in values else None if None in values else not decides
        if cond.startswith("!"):
            value = self._in_release(src, cond[1:], depth + 1)
            return None if value is None else not value
        flip, compared = False, False
        for op in ("!=", "=="):
            sides = [s.strip().strip("=").strip() for s in self._split_top(cond, op)]
            if len(sides) == 2:
                compared, flip = True, op == "!="
                for literal, other in (sides, sides[::-1]):
                    if literal in ("true", "false"):
                        value = self._in_release(src, other, depth + 1)
                        return None if value is None else value == ((literal == "true") != flip)
                break
        if (m := self.PLAIN_NAME.fullmatch(cond)) and not self._varies(src, m.group(1)):
            value = self._in_release(src, self._definition(src, m.group(1)) or "", depth + 1)
            if value is not None:
                return value
        found = set(words(cond))
        debug, release = bool(found & self.DEBUG_WORDS), "release" in found
        if debug == release or (release and not m and not compared):
            return None
        return release != (flip != bool(found & self.NOT_WORDS))

    def _release_branches(self, src: Source, branches: tuple[str, str, str], depth: int = 0) -> tuple[str, ...]:
        """The values of a condition that a release build can use."""
        chosen = self._in_release(src, branches[0], depth + 1)
        return branches[1:] if chosen is None else (branches[1] if chosen else branches[2],)

    def _may_be_true(self, src: Source, value: str, depth: int = 0) -> bool:
        """Whether a flag is true in a release build, or in one branch that a release build can use."""
        if len(value) <= 600 and depth <= 8 and (branches := self._branches(value.strip())):
            return any(self._may_be_true(src, b, depth + 1) for b in self._release_branches(src, branches))
        return self._in_release(src, value) is True

    def _duration_sum(self, args: str) -> str | None:
        """`milliseconds: 100, seconds: 1` as an integer expression in milliseconds."""
        parts = []
        for arg in filter(str.strip, args.split(",")):
            m = re.fullmatch(r"\s*(\w+)\s*:(.*)", arg, re.S)
            if not m or m.group(1) not in self.UNIT_MS:
                return None
            parts.append(f"({m.group(2)}) * {self.UNIT_MS[m.group(1)]}")
        return "(" + " + ".join(parts) + ")" if parts else None

    def _millis(self, src: Source, value: str) -> int | None:
        """The milliseconds an expression gives: an integer expression, a `Duration` turned into milliseconds, or the
        lower branch of a condition. With a condition about the build type only the branch of a release build counts."""
        value = value.strip()
        if not value or len(value) > 600:
            return None
        if branches := self._branches(value):
            known = [self._millis(src, b) for b in self._release_branches(src, branches)]
            return min((k for k in known if k is not None), default=None)

        def named(m: re.Match) -> str:
            name, at = m.group(1), src
            text = self._definition(src, name)
            if text is None and isinstance(found := self._elsewhere(src, name), tuple):
                at, text = found
            if text is None or self._varies(at, name, members=at is not src):
                return m.group(0)
            if d := self.DURATION.fullmatch(text.strip()):
                return self._duration_sum(d.group(1)) or m.group(0)
            if d := self.KT_DURATION.fullmatch(text.strip()):
                return f"({d.group(1)} * {self.UNIT_MS[d.group(2)]})"
            return m.group(0)

        value = self.DURATION_MS.sub(lambda m: self._duration_sum(m.group(1)) or m.group(0), value)
        value = self.KT_DURATION_MS.sub(lambda m: f"({m.group(1)} * {self.UNIT_MS[m.group(2)]})", value)
        return self._eval_int(src, self.NAMED_DURATION.sub(named, value), 0, frozenset())

    def _branches(self, value: str) -> tuple[str, str, str] | None:
        """(condition, one value, other value) of `c ? a : b` or `if (c) a else b`."""
        if m := self.KT_CHOICE.match(value):
            end = _skip_group(value, m.end() - 1, "(", ")")
            rest = re.split(r"\belse\b", value[end:], maxsplit=1)
            return (value[m.end():end - 1], *(r.strip().strip("{}").strip() for r in rest)) if len(rest) == 2 else None
        depth, mark = 0, None
        for i, c in enumerate(value):
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif depth == 0 and c == "?" and mark is None:
                if value[i + 1:i + 2] in ("?", ".", ":") or value[i - 1:i] == "?":
                    return None
                mark = i
            elif depth == 0 and c == ":" and mark is not None:
                return value[:mark], value[mark + 1:i], value[i + 1:]
        return None

    def _judge_padding(self, src: Source, pos: int, ms: int | None, what: str) -> None:
        if ms is not None and ms < MIN_UNLOCK_MS:
            self.add_at("unlock-padding", src, pos, f"{what} turns the minimum unlock time off (minUnlockMs 0)"
                        if ms == 0 else f"{what} lowers minUnlockMs to {ms} ms (default {MIN_UNLOCK_MS})",
                        severity=None if ms == 0 else "warning")

    def _judge_kdf(self, src: Source, pos: int, m: int | None, t: int | None, p: int | None, what: str) -> None:
        weak = []
        if m is not None and m < KDF_DEFAULT_M:
            weak.append(f"mCostKib {m} < {KDF_DEFAULT_M}")
        if t is not None and t < KDF_DEFAULT_T:
            weak.append(f"tCost {t} < {KDF_DEFAULT_T}")
        if weak:
            self.add_at("weak-kdf", src, pos, f"{what} below the defaults: {', '.join(weak)}")
        refused = []
        if m is not None and m > KDF_MAX_M:
            refused.append(f"mCostKib {m} > {KDF_MAX_M}")
        if t is not None and (t < 1 or t > KDF_MAX_T):
            refused.append(f"tCost {t} is not 1 to {KDF_MAX_T}")
        if p is not None and (p < 1 or p > KDF_MAX_P):
            refused.append(f"pCost {p} is not 1 to {KDF_MAX_P}")
        elif p is not None and m is not None and m < 8 * p:
            refused.append(f"mCostKib {m} < 8 * pCost {p}")
        if refused:
            self.add_at("weak-kdf", src, pos, f"{what} outside what the library accepts, so no vault is made: "
                        f"{', '.join(refused)}")

    # A whole expression that is the same bytes in every copy of the app: zeros, or a literal and its conversion.
    ZERO_SECRET = re.compile(r"(?:ByteArray|Uint8List|new\s+byte)\s*[(\[]\s*\d+\s*[)\]]|Data\s*\(\s*(?:count|repeating)\s*:"
                             r"[^()]*\)|Data\s*\(\s*\)")
    LITERAL_SECRET = re.compile(r"""(?:(?:utf8\s*\.\s*encode|Data|base64Decode|hexDecode)\s*\(\s*)?(['"])[^'"$\\]*\1"""
                                r"(?:\s*\.\s*(?:toByteArray|encodeToByteArray|getBytes|utf8)\s*(?:\([^()]*\))?)?\s*\)?")

    IN_THE_CODE = "a constant in the code: anyone with the app has it"
    # Words that only build or convert bytes. An expression of literals and these has the same value in every copy of
    # the app; any other name may read or make a real secret, so the value is left alone.
    FIXED_WORDS = {
        "const", "new", "byte", "int", "Int", "List", "Uint8List", "ByteArray", "UByteArray", "Array", "UInt8", "Data",
        "String", "filled", "generate", "fromList", "of", "from", "unmodifiable", "byteArrayOf", "ubyteArrayOf",
        "toByte", "toUByte", "toByteArray", "encodeToByteArray", "getBytes", "Charsets", "StandardCharsets", "UTF_8",
        "utf8", "ascii", "latin1", "encode", "encoder", "convert", "codeUnits", "bytes", "toList", "also", "apply",
        "fill", "it", "this", "base64", "base64Url", "base64Decode", "base64Encoded", "Base64", "Default", "DEFAULT",
        "NO_WRAP", "getDecoder", "decode", "hex", "hexDecode", "sha256", "sha512", "SHA256", "SHA512", "hash",
        "MessageDigest", "getInstance", "digest", "repeating", "count", "growable", "true", "false",
    }
    ANY_STRING = re.compile(r"""(['"])((?:(?!\1)[^\\\n]|\\.)*)\1""")

    def _fixed_bytes(self, value: str) -> bool:
        """True for an expression made of literals only: `Uint8List.fromList(List.filled(32, 7))`,
        `sha256.convert(utf8.encode('x')).bytes`, `ByteArray(32).also { it.fill(7) }`."""
        if len(value) > 2000 or any(re.search(r"\$|\\\(", m.group(2)) for m in self.ANY_STRING.finditer(value)):
            return False  # text put into a string can be anything
        bare = self.ANY_STRING.sub(" 0 ", value)
        own = set(re.findall(r"([A-Za-z_]\w*)\s*(?:->|\)\s*=>)", bare))  # the index of `List.generate(32, (i) => i)`
        words = re.findall(r"(?<!\w)[A-Za-z_]\w*(?!\w|\s*:(?!:))", bare)
        return re.search(r"(?<!\w)\d", bare) is not None and set(words) <= self.FIXED_WORDS | own

    def _constant_secret(self, value: str) -> str | None:
        value = re.sub(r"^const\s+", "", value.strip().rstrip(";,"))
        if self.ZERO_SECRET.fullmatch(value):
            return "all zeros: the same for every install"
        if self.LITERAL_SECRET.fullmatch(value):
            return self.IN_THE_CODE
        if self._fixed_bytes(value):
            return self.IN_THE_CODE
        if self.DEVICE_ID.search(value):
            return "made from a device identifier, which is not a secret"
        if self.FRESH_RANDOM.search(value) and not self.KEPT.search(value):
            return "new random bytes on every start: the vault cannot be opened again"
        return None

    DEVICE_ID = re.compile(r"\bidentifierForVendor\b|\bANDROID_ID\b|\bBuild\s*\.\s*(?:FINGERPRINT|SERIAL|getSerial)\b")
    FRESH_RANDOM = re.compile(r"\bSecureRandom\s*\(\s*\)\s*\.\s*generateSeed\b|\bRandom\s*\.\s*secure\s*\(|"
                              r"\bSymmetricKey\s*\(\s*size\s*:")
    # Anything that may read a stored value first or save the new one.
    KEPT = re.compile(r"\?\?|\?:|\bif\b|[{]|(?<=\W)(?:also|let)\b")

    # ---- a device secret made before the call: `val s = Random.nextBytes(32)` … `VaultConfig(deviceSecret = s)`
    # The argument: one name, at most converted to bytes.
    SECRET_NAME = re.compile(r"(?:(?:Uint8List\s*\.\s*fromList|utf8\s*\.\s*encode|Data)\s*\(\s*)*([A-Za-z_]\w*)!{0,2}"
                             r"(?:\s*\.\s*(?:toByteArray|encodeToByteArray|copyOf|utf8|encoded|uuidString)\b!{0,2}"
                             r"(?:\s*\(\s*(?:Charsets\s*\.\s*UTF_8\s*)?\))?)*"
                             r"(?:\s*\.\s*withUnsafeBytes\s*\{\s*Data\s*\(\s*\$0\s*\)\s*\})?(?:\s*\))*")
    ZERO_BUFFER = (r"(?:(?:ByteArray|Uint8List|new\s+byte)\s*[(\[]\s*\d+\s*[)\]]|\[\s*UInt8\s*\]\s*\(\s*repeating\s*:\s*0\s*,"
                   r"\s*count\s*:\s*\d+\s*\)|Data\s*\(\s*(?:repeating\s*:\s*0\s*,\s*)?count\s*:\s*\d+\s*\))")
    RANDOM_SOURCE = (r"(?:(?:new\s+)?SecureRandom\s*\(\s*\)|Random(?:\s*\.\s*Default|\s*\.\s*secure\s*\(\s*\))?|"
                     r"(?:secureRandom|random|rng|rnd))")
    # The whole value is new random bytes: nothing in it can read a stored secret.
    RANDOM_VALUE = re.compile(
        r"(?:kotlin\s*\.\s*random\s*\.\s*)?Random(?:\s*\.\s*Default)?\s*\.\s*nextBytes\s*\(\s*\d+\s*\)|"
        r"(?:new\s+)?SecureRandom\s*(?:\(\s*\))?\s*\.\s*(?:generateSeed|getSeed)\s*\(\s*\d+\s*\)|"
        + ZERO_BUFFER + r"\s*\.\s*(?:also|apply)\s*\{\s*" + RANDOM_SOURCE + r"\s*\.\s*nextBytes\s*\(\s*(?:it|this)"
        r"\s*\)\s*\}|"
        r"(?:Uint8List\s*\.\s*fromList\s*\(\s*)?List(?:\s*<\s*int\s*>)?\s*\.\s*generate\s*\(\s*\d+\s*,\s*\(\s*\w+\s*\)"
        r"\s*=>\s*" + RANDOM_SOURCE + r"\s*\.\s*nextInt\s*\(\s*256\s*\)\s*(?:,\s*)?\)(?:\s*\))?|"
        r"SymmetricKey\s*\(\s*size\s*:\s*\.\s*bits\d+\s*\)|"
        r"Data\s*\(\s*\(\s*0\s*\.\.<\s*\d+\s*\)\s*\.\s*map\s*\{[^{}]*\bUInt8\s*\.\s*random\s*\([^{}]*\}\s*\)")
    # Words of an expression that only reads and converts a device identifier; any other name may be a real secret
    # mixed in, so the value is left alone.
    DEVICE_WORDS = {
        "Settings", "Secure", "getString", "contentResolver", "getContentResolver", "context", "ctx",
        "applicationContext", "requireContext", "android", "provider", "ANDROID_ID", "Build", "FINGERPRINT", "SERIAL",
        "getSerial", "toByteArray", "encodeToByteArray", "getBytes", "Charsets", "UTF_8", "StandardCharsets",
        "UIDevice", "current", "identifierForVendor", "uuidString", "utf8", "Data", "data", "using", "String",
        "Uint8List", "fromList", "encode", "await", "deviceInfo", "deviceInfoPlugin", "DeviceInfoPlugin", "iosInfo",
        "sha256", "SHA256", "digest", "hash", "convert", "MessageDigest", "getInstance",
    }
    SECRET_USES = 200  # places one name may stand in before the scan gives up on it

    # `activity.` in `activity.contentResolver`: whose resolver it is does not matter.
    RESOLVER_OWNER = re.compile(r"\w+\s*\.\s*(?=(?:getC|c)ontentResolver\b)")
    VALUE_NAME = re.compile(r"(?<![\w.])([A-Za-z_]\w*)(?!\w|\s*\()")

    def _with_device_id(self, src: Source, value: str, pos: int) -> str:
        """`value` with the variables that hold a device identifier replaced by what they were made from, one step."""
        if self.DEVICE_ID.search(value):
            return value
        for name in sorted(set(self.VALUE_NAME.findall(value))):
            made = self._definition_at(src, name, pos)
            if made and self.DEVICE_ID.search(made):
                value = re.sub(rf"(?<![\w.]){name}(?!\w)", lambda _m, made=made: made, value)
        return value

    def _made_before(self, src: Source, call: int, expr: str, depth: int = 0,
                     own: list[tuple[int, int]] | None = None) -> str | None:
        """Why the variable given as a device secret is none: it holds a device identifier, or new random bytes that
        nothing but VaultConfig can have seen. Anything that could store or load them keeps the scan silent. `own` is
        the argument of the call being judged, when that call is not a VaultConfig."""
        if src.lang not in self.FAMILIES or depth > 1 or len(expr) > 200:
            return None
        got = self.SECRET_NAME.fullmatch(expr.strip().rstrip(";,").strip())
        if not got or not 0 < len(src.positions(name := got.group(1))) <= self.SECRET_USES:
            return None
        n = re.escape(name)
        decls = list(self._around(src, name, rf"(?<![\w.])(?:(?:val|var|let|final|const|late)\s+(?:[\w<>?.\[\]]+\s+)?|"
                                             rf"(?:byte\s*\[\s*\]|Uint8List|Data|ByteArray|String)\??\s+){n}\s*"
                                             rf"(?::\s*[\w?<>.\[\]]+\s*)?=(?![=>])\s*"))
        fn = self._func_at(src, call)
        lo, hi = fn["body"] if fn else (0, len(src.skel))
        here = [m for m in decls if lo <= m.start() < hi] if fn else []
        shared = False
        if not here:
            # A field or a top-level value: other files must not be able to reach it.
            if len(decls) != 1 or not src.type_scope(decls[0].start()) or (fn and name in [p[1] for p in fn["params"]]):
                return None
            hidden = self.HIDDEN_DECL.search(src.line_before(decls[0].start())) \
                or (src.lang == "dart" and name[0] == "_")
            shared = not hidden and any(s is not src and s.positions(name) for s in self.sources
                                        if self.FAMILIES.get(s.lang) == self.FAMILIES[src.lang])
            here, lo, hi = decls, 0, len(src.skel)
        if len(here) != 1:
            return None
        decl = here[0]
        value = src.code[decl.end():self._expr_end(src, decl.end())].strip().rstrip(";").strip()
        if not value or len(value) > 400:
            return None
        again = re.compile(rf"(?<!\w){n}\s*(?:\[[^\]\n]{{0,40}}\]\s*)?(?:[-+^|&]|\?\?)?=(?![=>])")
        if any(not decl.start() <= m.start() < decl.end() and src.in_block(m.start())  # a named argument is not one
               for m in again.finditer(src.skel, lo, hi)):
            return None
        fixed = re.sub(r"^const\s+", "", value)
        # A buffer of zeros is left alone: it is there to be filled, and the library refuses an all-zero secret.
        if not re.fullmatch(self.ZERO_BUFFER, fixed) and (
                self.LITERAL_SECRET.fullmatch(fixed) or self._fixed_bytes(fixed)):
            # Other files can write to a shared `var`, and any other code can fill a buffer; text stays what it is.
            text = self.ANY_STRING.search(fixed) is not None
            if text and (not shared or re.match(r"(?:val|let|final|const)\b", decl.group(0))) or \
                    not shared and not self._used_elsewhere(src, name, lo, hi, [(decl.start(), decl.end())]):
                return f"`{name}`, {self.IN_THE_CODE}"
        if shared:
            return None
        value = self._with_device_id(src, value, decl.start())
        if self.DEVICE_ID.search(value):
            bare = self.RESOLVER_OWNER.sub("", self.STRING_LIT.sub(" ", value))
            if set(re.findall(r"[A-Za-z_]\w*", bare)) <= self.DEVICE_WORDS:
                return f"`{name}`, which is made from a device identifier, which is not a secret"
            return None
        fills = []
        for m in re.compile(rf"\bnextBytes\s*\(\s*{n}\s*\)|\bSecRandomCopyBytes\s*\(|"
                            rf"(?<![\w.]){n}\s*\.\s*withUnsafeMutableBytes\s*\{{").finditer(src.skel, lo, hi):
            end = m.end() if m.group(0).endswith(")") else src.group_end(m.end() - 1)
            text = src.skel[m.start():end]
            if re.search(rf"(?<![\w.]){n}(?!\w)", text) and ("nextBytes" in text or "SecRandomCopyBytes" in text):
                fills.append((m.start(), end))
        if not (self.RANDOM_VALUE.fullmatch(value) or fills and re.fullmatch(self.ZERO_BUFFER, value)):
            inner = self.SECRET_NAME.fullmatch(value)
            if inner and inner.group(1) != name:
                return self._made_before(src, decl.start(), value, depth + 1)
            return None
        if self._secret_escapes(src, name, lo, hi, [(decl.start(), decl.end()), *fills, *(own or [])]):
            return None
        return f"`{name}`, new random bytes that are never stored: the vault cannot be opened again"

    def _secret_escapes(self, src: Source, name: str, lo: int, hi: int, known: list[tuple[int, int]]) -> bool:
        """True if src[lo:hi] does anything with `name` besides making it, measuring or wiping it and handing it to
        VaultConfig: it could be stored there."""
        family = self.FAMILIES[src.lang]
        if not hasattr(self, "_secret_read"):
            self._secret_read: dict[str, bool] = {}
        if family not in self._secret_read:  # `config.deviceSecret` read back somewhere: it could be saved from there
            read = re.compile(r"\.\s*device(?:Secret|_secret)\b(?!\s*=(?!=))")
            self._secret_read[family] = any(read.search(s.skel) for s in self.sources
                                            if self.FAMILIES.get(s.lang) == family)
        return self._secret_read[family] or self._used_elsewhere(src, name, lo, hi, known)

    def _used_elsewhere(self, src: Source, name: str, lo: int, hi: int, known: list[tuple[int, int]]) -> bool:
        """True if src[lo:hi] uses `name` outside the spans in `known`, other than to measure or wipe it or to hand it
        to VaultConfig."""
        if not hasattr(src, "_secret_args"):  # the deviceSecret arguments of the file, by the name they pass on
            src._secret_args = {}
            for called, _q, _start, a, b in src.calls():
                if called != "VaultConfig":
                    continue
                for k, (x, y) in enumerate(self._args(src.skel, a, b)):
                    label = re.match(r"\s*deviceSecret\s*[:=](?![=:])\s*", src.skel[x:y])
                    if label or (k == 0 and src.lang in ("kt", "java")):
                        text = src.code[x + (label.end() if label else 0):y].strip()
                        if got := self.SECRET_NAME.fullmatch(text):
                            src._secret_args.setdefault(got.group(1), []).append((x, y))
        known += src._secret_args.get(name, [])
        n = re.escape(name)
        for m in re.compile(rf"(?<![\w.]){n}\s*\.\s*(?:(?:count|size|length)\b(?!\s*\()|fill\s*\(\s*0\s*\))") \
                .finditer(src.skel, lo, hi):
            known.append((m.start(), m.end()))
        known.sort()
        if any(lo <= p < hi and not any(a <= p < b for a, b in known) for p in src.positions(name)):
            return True
        word = re.compile(rf"(?<!\w){n}(?!\w)")
        return any(lo <= a < hi and re.search(r"\$|\\\(", text := src.code[a:b]) and word.search(text)
                   for a, b in src.strings)

    def _check_vault_config(self, src: Source, start: int, a: int, b: int) -> None:
        args = src.code[a:b]
        spans = self._args(src.skel, a, b)
        # Kotlin and Java also take the fields in order: deviceSecret, minUnlockMs, allowWithoutDeviceSecret.
        by_order = [src.code[x:y].strip() for x, y in spans
                    if not re.match(r"\s*`?[A-Za-z_]\w*`?\s*[:=](?![=:])", src.skel[x:y])] \
            if src.lang in ("kt", "java") else []
        ds = self._named(args, "deviceSecret") or self._named(args, "device_secret")
        secret = self._arg_value(src, a, b, "deviceSecret")
        if ds is None and by_order:
            ds = secret = by_order[0]
        allow = self._arg_value(src, a, b, "allowWithoutDeviceSecret") or \
            self._arg_value(src, a, b, "allow_without_device_secret") or (by_order[2] if len(by_order) > 2 else "")
        # One finding is enough for a config that has no secret and says that it needs none.
        allowed = self._judge_allow(src, start, allow, "VaultConfig(…)")
        if ds is None and not allowed and (not args.strip() or re.search(r"\w+\s*[:=]", args)):
            if (src.lang == "dart" or not self._given_later(src, start, b)) and not self._only_deletes(src, start):
                self.add_at("device-secret", src, start, "VaultConfig(…) without deviceSecret" if args.strip() else
                            "VaultConfig() without a device secret")
        elif ds is not None:
            self._judge_secret(src, start, ds, secret, "VaultConfig(…)")
        self._judge_min_unlock(src, start, a, b, "VaultConfig(…)", by_order[1] if len(by_order) > 1 else "")

    def _judge_secret(self, src: Source, pos: int, ds: str, secret: str, what: str,
                      own: list[tuple[int, int]] | None = None) -> None:
        """What a VaultConfig is given as its device secret, by the constructor or by a copy of one (`own` is then
        the copy's argument)."""
        copied = own is not None
        if ds in ("null", "nil", "None"):
            self.add_at("device-secret", src, pos, f"{what} clears the device secret (deviceSecret {ds})" if copied
                        else f"{what} with deviceSecret {ds}")
        elif why := self._constant_secret(secret):
            self.add_at("device-secret", src, pos,
                        f"{what} {'sets' if copied else 'with'} a deviceSecret that is {why}")
        else:
            verb = "sets the" if copied else "takes its"
            if why := self._made_before(src, pos, secret, own=own):
                self.add_at("device-secret", src, pos, f"{what} {verb} deviceSecret from {why}")
            elif why := self._nullable_secret(src, secret):
                self.add_at("device-secret", src, pos, f"{what} {verb} deviceSecret from {why}", severity="warning")

    def _judge_min_unlock(self, src: Source, pos: int, a: int, b: int, what: str, positional: str = "") -> None:
        ms = self._millis(src, self._arg_value(src, a, b, "minUnlockMs") or self._arg_value(src, a, b, "min_unlock_ms"))
        if ms is None and positional:
            ms = self._millis(src, positional)
        self._judge_padding(src, pos, ms, what)

    def _check_copy(self, src: Source, start: int, a: int, b: int, full: str) -> bool:
        """`copy`, `copyWith` and `replace`. Only the labels of VaultConfig and KdfConfig are looked at, so copies of
        other classes pass. True if the call gives a device secret."""
        args = src.code[a:b]
        ds = self._named(args, "deviceSecret") or self._named(args, "device_secret")
        secret = self._arg_value(src, a, b, "deviceSecret") or self._arg_value(src, a, b, "device_secret")
        # A string is no byte array: such a `deviceSecret` belongs to another class.
        if ds is not None and not re.fullmatch(r"(['\"])[^'\"]*\1", secret):
            own = [(x, y) for x, y in self._args(src.skel, a, b)
                   if re.match(r"\s*device(?:Secret|_secret)\s*[:=](?![=:])", src.skel[x:y])]
            self._judge_secret(src, start, ds, secret, f"{full}(…)", own)
        self._judge_allow(src, start, self._arg_value(src, a, b, "allowWithoutDeviceSecret"), f"{full}(…)")
        self._judge_min_unlock(src, start, a, b, f"{full}(…)")
        self._check_kdf_config(src, start, a, b, full)
        return ds is not None

    # ---- a secret given after the constructor: `VaultConfig().copy(deviceSecret = s)`, `config.deviceSecret = s`
    # A label or assignment of the secret with a value other than null.
    GIVEN = r"device(?:Secret|_secret)\s*{op}(?!=)(?!\s*(?:null|nil)\b)"
    CHAIN_LINK = re.compile(r"\s*(?:[?!]+\s*)?\.\s*([A-Za-z_]\w*)\s*")
    ASSIGNED_TO = re.compile(r"(?<![\w.])(?:(?:this|self)\s*\.\s*)?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?\[\]]+\s*)?=\s*"
                             r"(?:[\w.]+\s*(?:\?:|\?\?)\s*)?(?:new\s+)?(?:[A-Za-z_]\w*\s*\.\s*)*$")
    DECLARES = r"\b(?:val|var|let|final|const|late|VaultConfig)\s+(?:[\w<>?.\[\]]+\s+)?"
    LOOK_LIMIT = 4000  # characters of one block or argument list looked at

    def _only_deletes(self, src: Source, start: int) -> bool:
        """True if the vault made at `start` (`final v = Vault…(config: VaultConfig())`) is only ever deleted or
        disposed of nearby. Such a call never unlocks, so a missing device secret cannot make a decoy copyable.
        Looks at the rest of the enclosing function; any other use keeps the finding."""
        before = src.skel[max(src.statement_start(start), start - 300):start]
        held = re.search(r"(?<![\w.])([A-Za-z_]\w*)\s*(?::\s*[\w.<>?\[\]]+\s*)?=\s*(?:new\s+)?"
                         r"(?:[A-Za-z_]\w*\s*\.\s*)*Vault\s*(?:\.\s*\w+\s*)?\([^;]*$", before)
        if not held:
            return False
        fn = self._func_at(src, start)
        if not fn or not fn.get("body"):
            return False
        name = held.group(1)
        uses = [p for p in src.positions(name) if start < p < fn["body"][1]]
        if not uses:
            return False
        return all(re.match(rf"{re.escape(name)}\s*\??\.\s*(?:delete|dispose)\s*\(", src.skel[p:p + 80])
                   for p in uses)

    def _given_later(self, src: Source, start: int, b: int) -> bool:
        """True if the VaultConfig made at `start`, whose arguments end at b, is given its secret afterwards: by a
        call chained to it, or through the variable it is put in."""
        i = b + 1
        for _ in range(8):
            if not (m := self.CHAIN_LINK.match(src.skel, i)):
                break
            found, i = self._link_gives(src, m.group(1), m.end())
            if found:
                return True
        before = src.skel[max(src.statement_start(start), start - 300):start]
        if re.search(r"(?<![\w.])with\s*\(\s*$", before):
            block = re.match(r"\s*\)\s*(?=\{)", src.skel[i:i + 80])
            return bool(block) and self._link_gives(src, "apply", i + block.end())[0]
        held = self.ASSIGNED_TO.search(before) if src.in_block(start) else None
        return bool(held) and self._variable_given(src, start, held.group(1),
                                                   re.search(self.DECLARES + "$", before[:held.start(1)]) is not None)

    def _link_gives(self, src: Source, name: str, i: int) -> tuple[bool, int]:
        """Whether the chained `name(…)` or `name {…}` at i gives the secret, and where the link ends."""
        if src.skel[i:i + 1] == "(":
            end = src.group_end(i)
            label = self.GIVEN.format(op="[:=]")
            if name == "copy" and re.search(r"(?<![\w.])" + label, src.skel[i:min(end, i + self.LOOK_LIMIT)]):
                return True, end
            return False, end
        if src.skel[i:i + 1] != "{":
            return False, i
        end = src.group_end(i)
        body = src.skel[i:min(end, i + self.LOOK_LIMIT)]
        assigned = self.GIVEN.format(op="=")
        if name in ("apply", "run"):  # the config is `this`
            found = re.search(r"(?<![\w.])(?:this\s*\.\s*)?" + assigned + r"|(?<![\w.])copy\s*\([^{}]*?(?<![\w.])"
                              + assigned, body)
        elif name in ("also", "let"):  # the config is `it` or the named parameter
            param = re.match(r"\{\s*([A-Za-z_]\w*)\s*->", body)
            it = r"(?<![\w.])" + (param.group(1) if param else "it") + r"\s*(?:[?!]+\s*)?\.\s*"
            found = re.search(it + assigned + "|" + it + r"copy\s*\([^{}]*?(?<![\w.])" + assigned, body)
        else:
            found = None
        return found is not None, end

    def _variable_given(self, src: Source, start: int, name: str, declared: bool) -> bool:
        """True if the variable `name`, which holds the config made at `start`, is given the secret: in the block that
        declares it, or for one declared elsewhere in the function that does (a field: in the file)."""
        fn = self._func_at(src, start)
        local = re.compile(self.DECLARES + re.escape(name) + r"(?!\w)")
        if declared:
            src.in_block(start)
            lo = src._innermost(start)[1]
            hi = src.group_end(lo - 1) if lo else len(src.skel)
        elif fn and local.search(src.skel, *fn["body"]):
            lo, hi = fn["body"]
        else:
            lo, hi = 0, len(src.skel)
        places = src.positions(name)
        first = bisect.bisect_left(places, lo)
        for pos in places[first:first + self.SECRET_USES]:
            if pos >= hi:
                break
            after, m = pos + len(name), None
            if re.search(r"(?<![\w.])with\s*\(\s*$", src.skel[max(0, pos - 40):pos]):
                block = re.match(r"\s*\)\s*(?=\{)", src.skel[after:after + 80])
                found = bool(block) and self._link_gives(src, "apply", after + block.end())[0]
            elif re.search(r"(?<!this)(?<!self)\.\s*$", src.skel[max(0, pos - 40):pos]):
                continue  # a member of another object
            elif not (m := self.CHAIN_LINK.match(src.skel, after)):
                continue
            elif m.group(1) in ("deviceSecret", "device_secret"):
                found = re.match(self.GIVEN.format(op="="), src.skel[m.start(1):m.start(1) + 80]) is not None
            else:
                found = self._link_gives(src, m.group(1), m.end())[0]
            if not found:
                continue
            # Another function's own variable or parameter of the same name is not this config.
            other = self._func_at(src, pos)
            if other and (not fn or other["body"] != fn["body"]) and (
                    name in [p[1] for p in other["params"]] or local.search(src.skel, other["body"][0], pos)):
                continue
            if self._comes_too_late(src, name, start, pos, places) or m and m.group(1) == "copy" and \
                    self._dropped(src, pos, m.end()):
                continue
            return True
        return False

    OPENS_VAULT = re.compile(r"\b(?:Vault\s*\.\s*)?with(?:File|Storage\w*)\s*$")

    def _comes_too_late(self, src: Source, name: str, start: int, pos: int, places: list[int]) -> bool:
        """True if a vault is opened with the variable `name`, made at `start`, without what happens to it at `pos`:
        before it, or after an `if` without `else` that holds it. Only inside one function: elsewhere the order of the
        calls is not known."""
        fn = self._func_at(src, start)
        if not fn or fn != self._func_at(src, pos):
            return False
        skipped = self._if_end(src, start, pos)
        first = bisect.bisect_right(places, start)
        for use in places[first:first + self.SECRET_USES]:
            if use >= fn["body"][1]:
                break
            if (use < pos or skipped is not None and use >= skipped) and self._opens_vault(src, use, len(name)):
                return True
        return False

    def _opens_vault(self, src: Source, use: int, length: int) -> bool:
        """Whether the name at `use` is, as it is, an argument of `withFile`, `withStorage` or a relative."""
        if not re.match(r"\s*[,)]", src.skel[use + length:use + length + 80]):
            return False
        depth = 0
        for i in range(use - 1, max(0, use - 600), -1):
            c = src.skel[i]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    return c == "(" and self.OPENS_VAULT.search(src.skel, max(0, i - 80), i) is not None
                depth -= 1
        return False

    def _if_end(self, src: Source, start: int, pos: int) -> int | None:
        """Where the outermost `if` without `else` ends that holds `pos` and not `start`, or None."""
        found, at = None, pos
        for _ in range(8):
            head = src.statement_start(at)
            if head <= start:
                break
            block = src._innermost(head)[1]
            if re.match(r"if\b", src.skel[head:at]):
                if at == pos:  # `if (ready) config.deviceSecret = s`
                    end = re.compile(r"[;\n}]|\belse\b|$").search(src.skel, pos).start()
                else:
                    end = src.group_end(at)
                if not re.match(r"[\s;}]*else\b", src.skel[end:end + 200]):
                    found = end
            if not block or block <= start and src.group_end(block - 1) > start:
                break
            at = block - 1
        return found

    def _dropped(self, src: Source, pos: int, args: int) -> bool:
        """True if nothing uses the value of the call that starts at `pos` and whose arguments open at `args`: it is a
        statement, and not the last one of its block, which may be the block's value."""
        if src.skel[args:args + 1] != "(" or not src.in_block(pos) or src.statement_start(pos) != pos:
            return False
        rest = re.compile(r"\s*(\S?)").match(src.skel, src.group_end(args))
        return rest.group(1) not in ("", "}", ".", "?", "!")

    def _check_kdf_config(self, src: Source, start: int, a: int, b: int, full: str) -> None:
        m = self._int_arg(src, a, b, "mCostKib", "m_cost_kib")
        t = self._int_arg(src, a, b, "tCost", "t_cost")
        p = self._int_arg(src, a, b, "pCost", "p_cost")
        if src.lang in ("kt", "java") and full.endswith("KdfConfig"):
            order = [src.code[x:y] for x, y in self._args(src.skel, a, b)]
            if order and not re.search(r"[A-Za-z_]\w*\s*=", src.skel[a:b]):
                m = self._eval_int(src, order[0], 0, frozenset())
                t = self._eval_int(src, order[1], 0, frozenset()) if len(order) > 1 else None
                p = self._eval_int(src, order[2], 0, frozenset()) if len(order) > 2 else None
        self._judge_kdf(src, start, m, t, p, f"{full}(…)")

    # ---- calls
    def _stores(self, src: Source) -> set[str]:
        """Names of key-value stores (Hive boxes, GetStorage, MMKV) declared in this file."""
        if not hasattr(src, "_store_names"):
            src._store_names = {n for m in self.STORE_DECL.finditer(src.skel) for n in m.groups() if n} \
                if src.lang in ("dart", "kt", "java", "js", "swift") else set()
        return src._store_names

    def _is_store_call(self, src: Source, name: str, chain: str, start: int, args: str) -> bool:
        last = re.search(r"(\w+)\s*(?:\([^()]*\)\s*)?[?!]?\.\s*$", chain)
        receiver = last.group(1) if last else ""
        if self.STORE_METHODS.match(name) and chain and (
                self.STORE_CHAIN.search(chain) or receiver in self._stores(src)):
            return True
        if src.lang == "js" and name in ("multiSet", "multiMerge") and receiver == "AsyncStorage":
            return True  # `AsyncStorage.multiSet([["key", "value"]])`
        if src.lang == "kt" and name in ("boolean", "string", "int", "long", "float", "stringSet") and \
                re.search(r"(?i)(?:prefs|preferences|settings)$", receiver):
            return True  # a property delegate: `by prefs.boolean("key", false)`
        if name == "create" and chain.startswith("EncryptedSharedPreferences"):
            return True
        if name in ("insert", "update", "query", "rawInsert") and self.DB_CHAIN.search(chain):
            return True
        if name == "put" and src.lang in ("kt", "java") and (self.ROW_CHAIN.search(chain) or (
                not chain and re.search(r"\bContentValues\s*\([^()]*\)\s*\.\s*(?:apply|also|run)\s*\{[^{}]*$",
                                        src.skel[max(0, start - 400):start]))):
            return True
        if src.lang == "swift":
            if name == "UserDefaults" and "suiteName" in args or name == "Key" and re.search(r"\bdefault\s*:", args):
                return True
            if name == "column" and chain and re.match(r"\s*\"", args):
                return True  # GRDB: `t.column("is_decoy", .boolean)`
        return False

    def _is_log(self, src: Source, name: str, chain: str) -> bool:
        if name in self.LOG_NAMES or (name == "dump" and src.lang == "swift" and not chain):
            return True
        if not chain:
            return name == "log" and src.lang in ("dart", "js")
        if name in ("write", "writeln", "print", "printf"):
            return self.STDOUT_CHAIN.search(chain) is not None
        if name == "call" and not re.search(r"(?<!\w)_?(?:log|logger|console)[?!]?\.$", chain):
            return False  # `onLog?.call(…)` is a callback
        if name in self.LOG_LEVELS and (self.LOG_CHAIN.search(chain) or self.ANALYTICS_CHAIN.search(chain)):
            return True
        return name in self.ANALYTICS_CALLS and (self.ANALYTICS_CHAIN.search(chain) is not None or (
            re.search(r"(?<!\w)scope[?!]?\.\s*$", chain) is not None and "Sentry" in src.skel))

    def _judge_log(self, src: Source, start: int, a: int, b: int, full: str) -> None:
        args = src.code[a:b]
        if w := self._unless_secret(src, revealing(args), a, b):
            self.add_at("log-leak", src, start, f"{full}(…) logs something that names a profile ('{w}')")
        elif self.PROFILE_LIST.search(args):
            self.add_at("log-leak", src, start, f"{full}(…) logs the number or the kinds of the profiles")
        elif hit := self._secret_hit(src, a, b):
            self.add_at("log-leak", src, start, f"{full}(…) logs '{hit[0]}', which holds {hit[1]}", severity=hit[2])
        elif flow := self._flow_hit(src, a, b, "log"):
            self._add_flow(src, start, full, flow)

        elif w := _match(words(args), set(), self.UNLOCK_OUTCOME):
            self.add_at("log-leak", src, start, f"{full}(…) may log the outcome of an unlock ('{w}')", severity="warning")

    # `logEvent(name: 'unlock_result', …)`: neutral words, but a record of which kind of PIN was typed, or how often.
    UNLOCK_OUTCOME = [({"unlock", "unlocked", "unlocking"}, {"outcome", "outcomes", "result", "results", "kind"})]

    TRAILING_LAMBDA = re.compile(r"\)\s*\{")
    LOG_LAMBDA = re.compile(r"\.\s*([a-z]\w*)\s*(?:\([^()\n]*\)\s*)?\{")

    def _scan_log_lambdas(self, src: Source) -> None:
        """`logger.info { "…" }`: Kotlin loggers that take the message as a trailing lambda. Also the block of another
        logging call, Firebase's `logEvent("open") { param("wallet", "…") }`."""
        if src.lang != "kt":
            return
        for name, qual, start, _a, b in src.calls():
            if name not in self.LOG_LEVELS and (m := self.TRAILING_LAMBDA.match(src.skel, b)) and \
                    self._is_log(src, name, src.chain(start)):
                self._judge_log(src, start, m.end(), src.group_end(m.end() - 1) - 1, qual + name)
        for m in self.LOG_LAMBDA.finditer(src.skel):
            if m.group(1) in self.LOG_LEVELS:
                chain = src.chain(m.start(1))
                if self.LOG_CHAIN.search(chain):
                    self._judge_log(src, m.start(1), m.end(), src.group_end(m.end() - 1) - 1,
                                    re.sub(r"\s|\(.*\)", "", chain) + m.group(1))

    # `defaults["key"] = …`, `it[KEY] = …` inside `dataStore.edit { … }`
    SUBSCRIPT = re.compile(r"(?<!\w)([A-Za-z_]\w*)[?!]?\s*\[")
    SUBSCRIPT_STORE = re.compile(r"(?i)(?:settings|prefs|preferences|defaults|keychain|mmkv)$")
    SUBSCRIPT_EDIT = re.compile(r"\.\s*edit\s*\{\s*(?:(\w+)\s*->)?[^{}]*$")

    def _scan_subscripts(self, src: Source) -> None:
        if src.lang not in ("kt", "swift"):
            return
        for m in self.SUBSCRIPT.finditer(src.skel):
            name, end = m.group(1), src.group_end(m.end() - 1)
            edit = self.SUBSCRIPT_EDIT.search(src.skel[max(0, m.start() - 400):m.start()]) if src.lang == "kt" else None
            in_edit = edit is not None and name == (edit.group(1) or "it")
            if not (in_edit or self.SUBSCRIPT_STORE.search(name)
                    or (name == "standard" and re.search(r"UserDefaults\s*\.\s*$", src.line_before(m.start())))):
                continue
            a, b = m.end(), end - 1
            w, sev = self._revealing_name(src, a, b)
            if w := self._unless_secret(src, w, a, b):
                self.add_at("storage-key", src, m.start(), f"{name}[…] stores something that names a profile ('{w}')"
                            + self._ident_note(sev), severity=sev)
            elif PROFILE_INTERP.search(src.code[a:b]):
                self.add_at("per-profile-name", src, m.start(), f"{name}[…] uses a settings key built from a profile")
            elif (value := re.compile(r"\s*=(?!=)\s*").match(src.skel, end)) and "keychain" not in name.lower() and (
                    hit := self._secret_hit(src, value.end(), self._expr_end(src, value.end()), plain=True)):
                self.add_at("storage-key", src, m.start(), f"{name}[…] stores '{hit[0]}', which holds {hit[1]}",
                            severity=hit[2])

    # `[[NSUserDefaults standardUserDefaults] setObject:pin forKey:@"k"]`, `[defaults boolForKey:@"k"]`
    OBJC_STORE = re.compile(r"\[\s*(?:\[\s*NSUserDefaults\s+standardUserDefaults\s*\]|"
                            r"NSUserDefaults\s*\.\s*standardUserDefaults|(?:self\s*\.\s*)?(\w+))\s+(?=(\w+)\s*:)")
    OBJC_DEFAULTS = re.compile(r"\bNSUserDefaults\s*\*\s*(\w+)")
    OBJC_FOR_KEY = re.compile(r"(?:\b|(?<=[a-z]))[fF]orKey\s*:")

    def _scan_objc_defaults(self, src: Source) -> None:
        """Messages to NSUserDefaults that read or write a key."""
        if src.lang != "objc":
            return
        stores = set(self.OBJC_DEFAULTS.findall(src.skel))
        for m in self.OBJC_STORE.finditer(src.skel):
            a, b = m.end(), src.group_end(m.start()) - 1
            key = self.OBJC_FOR_KEY.search(src.skel, a, b)
            if not key or (m.group(1) and m.group(1) not in stores and m.group(1).lstrip("_") not in stores):
                continue
            w, sev = self._revealing_name(src, key.end(), b)
            if w := self._unless_secret(src, w, a, key.start()):
                self.add_at("storage-key", src, m.start(), f"NSUserDefaults {m.group(2)}: uses a key that names a "
                            f"profile ('{w}')" + self._ident_note(sev), severity=sev)
            elif hit := self._secret_hit(src, a, key.start(), plain=True):
                self.add_at("storage-key", src, m.start(), f"NSUserDefaults {m.group(2)}: stores '{hit[0]}', which "
                            f"holds {hit[1]}", severity=hit[2])

    # ---- classes that are written to disk field by field
    # What makes a class a stored one: before its name (annotations) and after it (supertypes). True: a database or box,
    # False: only serialized, so it may also be a network message.
    MODELS = {
        "kt": (r"@Entity\b", r"\bRealmObject\b", r"@(?:kotlinx\.serialization\.)?Serializable\b|@JsonClass\b", None),
        "java": (r"@(?:Entity|RealmClass)\b", r"\bextends\s+RealmObject\b", None, None),
        "dart": (r"@HiveType\b|@[cC]ollection\b|@Entity\b", r"\bextends\s+(?:Table|HiveObject|RealmObject)\b",
                 r"@JsonSerializable\b", None),
        "swift": (r"@Model\b", r"\bNSManagedObject\b", None, r"\b(?:Codable|Encodable)\b"),
    }
    MODEL_HEAD = re.compile(r"\b(class|struct|record)\s+([A-Za-z_]\w*)")
    # A component of a Java record, up to the comma after it: `@NonNull String pin`.
    RECORD_FIELD = re.compile(r"[\w.$>\]]+\s+([A-Za-z_]\w{0,80})\s*(?=,|\Z)")
    MODEL_FIELD = {
        "kt": re.compile(r"\b(?:val|var)\s+([A-Za-z_]\w*)\s*:"),
        "dart": re.compile(r"(?m)^[ \t]*(?:@[\w.]{1,40}(?:\([^()\n]{0,80}\))?[ \t]+){0,3}"
                           r"(?:(?:late|final|external)[ \t]+){0,3}[A-Za-z_][\w<>?,. ]{0,80}?[ \t](?:get[ \t]+)?([A-Za-z_]\w{0,80})\s*(?:=|;)"),
        "swift": re.compile(r"\b(?:var|let)\s+([A-Za-z_]\w*)\s*[:=][^\n{]*(?=\n|;|$)"),
        # Constants and fields that are not stored are left out.
        "java": re.compile(r"(?m)^(?![^;=\n]{0,200}(?:\b(?:static|transient)\b|@(?:Ignore|Transient)\b))"
                           r"[ \t]*(?:@[\w.]{1,40}(?:\([^()\n]{0,80}\))?[ \t]+){0,3}"
                           r"[A-Za-z_][\w<>?,.\[\] ]{0,80}?[ \t]([A-Za-z_]\w{0,80})\s*(?:=|;)"),
    }
    ANNOTATION = re.compile(r"@[\w.]{1,60}\s{0,4}\(")
    ANNOTATIONS_LIMIT = 1000  # characters before a class that are searched for its annotations
    MODEL_KEY = re.compile(r"@(?:SerialName|Json|SerializedName)\s*\(\s*(?:name\s*=\s*)?\"([^\"\n]*)\"")

    def _scan_models(self, src: Source) -> None:
        """A field such as `isDecoy` in a class that Room, Hive, Drift, Isar, SwiftData or a serializer writes."""
        if src.lang not in self.MODELS:
            return
        store_before, store_after, serial_before, serial_after = self.MODELS[src.lang]
        last = 0  # the end of the class before: its annotations are not this one's
        for m in self.MODEL_HEAD.finditer(src.skel):
            record = m.group(1) == "record"
            if record and src.lang != "java":
                continue
            low = max(last, m.start() - self.ANNOTATIONS_LIMIT)
            before = src.skel[low:m.start()]
            i = 0  # `@Entity(indices = {@Index("a")})`: these braces end nothing
            while note := self.ANNOTATION.search(before, i):
                i = min(src.group_end(low + note.end() - 1) - low, len(before))
                before = before[:note.end()] + " " * (i - note.end()) + before[i:]
            before = before[max(before.rfind(c) for c in ";{}") + 1:]
            opened = re.compile(r"[({;]").search(src.skel, m.end(), m.end() + 400)
            if not opened or opened.group(0) == ";" or record and opened.group(0) != "(":
                continue
            spans, at = [], opened.start()
            if opened.group(0) == "(":  # the primary constructor of a Kotlin class, the components of a record
                end = src.group_end(at)
                spans.append((at + 1, end - 1))
                last = end
                brace = re.compile(r"[^{};@()]*(?:\([^()]*\)[^{};@()]*)*\{").match(src.skel, end, end + 300)
                after = src.skel[end:brace.end() - 1] if brace else src.skel[end:end + 1]
                at = brace.end() - 1 if brace else -1
            else:
                after = src.skel[m.end():at]
            if at >= 0:
                spans.append((at + 1, src.group_end(at) - 1))
            stored = re.search(store_before, before) or re.search(store_after, after)
            serial = (serial_before and re.search(serial_before, before)) or (
                serial_after and re.search(serial_after, after))
            if not stored and not serial:
                continue
            # The body of a record has no fields of its own but static ones.
            for a, b in spans[:1] if record else spans:
                self._judge_fields(src, m.group(2), a, b, bool(stored),
                                   self.RECORD_FIELD if record else self.MODEL_FIELD[src.lang])

    def _judge_fields(self, src: Source, owner: str, a: int, b: int, stored: bool, field: re.Pattern) -> None:
        # Only what stands directly in the body: the insides of functions and nested types are blanked.
        flat, i = [], a
        for m in re.finditer(r"\{", src.skel[a:b]):
            if a + m.start() >= i:
                end = min(src.group_end(a + m.start()), b)
                flat.append(src.skel[i:a + m.start() + 1] + " " * (end - a - m.start() - 1))
                i = end
        flat.append(src.skel[i:b])
        fields = [(a + m.start(1), m) for m in field.finditer("".join(flat))]
        if stored:
            for pos, m in fields:
                rest = self.FIELD_REST.match(src.skel, a + m.end()).group(0)
                what = self._row_secret(m.group(1))
                # A number can hold a PIN, but no seed or key.
                plain = self.FIELD_FLAG_TYPE if what == "the PIN" else self.FIELD_PLAIN_TYPE
                if what and not plain.search(m.group(0) + rest):
                    self.add_at("storage-key", src, pos, f"{owner} has a field '{m.group(1)}', which by its name holds "
                                f"{what}, and is stored on the device: a copy outside the vault defeats it; delete it "
                                "once the wallet is migrated", severity="warning")
        found = [(pos, m.group(1)) for pos, m in fields]
        found += [(a + m.start(1), m.group(1)) for m in self.MODEL_KEY.finditer(src.code[a:b])]
        for pos, name in sorted(found):
            # A serialized class is often a server's answer: there only the unmistakable words count.
            w = revealing(name) if stored else _match(words(name), SINGLE_WORDS, [])
            if w:
                self.add_at("storage-key", src, pos, f"{owner} has a field '{name}' that names a profile ('{w}')" + (
                    " and is stored on the device" if stored else "; check that it is written nowhere outside the vault"),
                    severity=None if stored else "warning")

    FIELD_REST = re.compile(r"[^,;\n)]{0,80}")
    FIELD_PLAIN_TYPE = re.compile(r"(?i)\b(?:bool|boolean|int|integer|int32|int64|long|double|float|date|datetime)\b")
    FIELD_FLAG_TYPE = re.compile(r"(?i)\b(?:bool|boolean|double|float|date|datetime)\b")
    ROW_KEYS = {"xprv", "tprv", "zprv", "yprv", "wif", "privkey"}
    ROW_ENCODINGS = {"hex", "bytes", "wif", "base58", "base64", "string", "data"}

    def _row_secret(self, name: str) -> str | None:
        """What a database field holds by its name: the PIN, the seed, a private key or a passphrase itself, not a hash or
        an encrypted copy, a label (`seedLabel`) or a marker on a map (`pinColor`)."""
        ws = words(name)
        if self.BARE_PROTECTED.search(name):
            return None
        if ws and (ws[-1] in ("pin", "passcode") or ws[-2:] == ["pin", "code"]) and not set(ws) & self.FLOW_NOT_PIN:
            return "the PIN"
        if _seed_chain([name]):
            return "the seed"
        if set(ws) & SEED_STATE:
            return None
        while len(ws) > 1 and ws[-1] in self.ROW_ENCODINGS:  # `privateKeyHex`
            ws.pop()
        if ws and ws[-1] == "passphrase":
            return "a passphrase"
        if ws and ws[-1] in self.ROW_KEYS or ws[-2:] in (["private", "key"], ["spend", "key"], ["secret", "key"]):
            return "a private key"
        return None

    # ---- Swift `encode(to:)` and the raw values of its keys
    ENCODE_TO = re.compile(r"\bfunc\s+encode\s*\(\s*to\s+\w+\s*:[^(){}]{0,80}\)\s*(?:throws\s*)?\{")
    CODING_KEYS = re.compile(r"\benum\s+\w+\s*:[^{}]{0,120}\bCodingKey\b[^{}]{0,80}\{")
    KEY_CASE = re.compile(r"([A-Za-z_]\w*)`?\s*=\s*$")

    def _scan_swift_encoders(self, src: Source) -> None:
        """`case kind = "decoy_kind"` in a CodingKey enum and `container.encode("decoy")` in `encode(to:)`: strings
        that are written under a neutral name. A warning with the unmistakable words only, as for other serializers."""
        if src.lang != "swift" or not re.search(r"\b(?:Codable|Encodable)\b", src.skel):
            return
        starts = [a for a, _ in src.strings]

        def inside(m: re.Match) -> list[tuple[int, int]]:
            end = src.group_end(m.end() - 1)
            return src.strings[bisect.bisect_left(starts, m.end()):bisect.bisect_left(starts, end)]

        for m in self.CODING_KEYS.finditer(src.skel):
            for a, b in inside(m):
                case = self.KEY_CASE.search(src.skel[max(m.end(), a - 100):a - 1])
                # A case whose own name says it is reported at the field or at `forKey:`.
                if case and not _match(words(case.group(1)), SINGLE_WORDS, []):
                    self._judge_encoded(src, a, b)
        for m in self.ENCODE_TO.finditer(src.skel):
            for a, b in inside(m):
                if re.search(r"\.\s*encode(?:IfPresent)?\s*\([^(){};]{0,200}$", src.skel[max(m.end(), a - 240):a - 1]):
                    self._judge_encoded(src, a, b)

    def _judge_encoded(self, src: Source, a: int, b: int) -> None:
        text = src.text[a:b] if b - a <= 80 else ""
        if " " not in text and (w := _match(words(text), SINGLE_WORDS, [])) and not self._already(src, a, "storage-key"):
            self.add_at("storage-key", src, a, f"An encoder writes '{text}', which names a profile ('{w}'); check that "
                        "it is written nowhere outside the vault", severity="warning")

    # ---- hand-written serializers: `toJson()`, `toMap()`, `toDictionary`
    SERIALIZER = r"(?:toJson|toJSON|toMap|toJsonObject|toJSONObject)"
    SWIFT_SERIALIZER = r"(?:toJson|toJSON|toMap|toDictionary|toDict|asDictionary|dictionaryRepresentation)"
    # For each language: (the start of a declaration, what stands between its parameters or name and its body).
    SERIALIZERS = {
        **dict.fromkeys(("dart", "java"), ((re.compile(
            r"(?<![\w.$])" + SERIALIZER + r"\s*(?:<[^<>(){};]{0,60}>\s*)?\("),
            re.compile(r"\s*(?:async\s*|throws\s[\w\s,.]{0,80})?(\{|=>)")),)),
        "kt": ((re.compile(r"\bfun\s+(?:<[^<>(){};]{0,60}>\s*)?(?:[\w.<>?]{0,80}\.)?" + SERIALIZER + r"\s*\("),
                re.compile(r"\s*(?::[^{}=;\n]{0,80})?(\{|=)")),),
        "swift": ((re.compile(r"\bfunc\s+" + SWIFT_SERIALIZER + r"\s*\("),
                   re.compile(r"\s*(?:(?:throws|async)\s*){0,2}(?:->[^{};=\n]{0,80})?(\{)")),
                  (re.compile(r"\bvar\s+" + SWIFT_SERIALIZER + r"(?!\w)"), re.compile(r"\s*:[^{};=\n]{0,80}(\{)"))),
    }
    PUT_KEY = re.compile(r"(?<!\w)(?:put|putOpt|putIfAbsent|addProperty)\s*\(\s*$")
    KEY_SEPARATOR = re.compile(r"\s*(:|\]\s*=(?!=)|,|to(?!\w))")
    VALUE_EDGE = re.compile(r"[()\[\]{},;]")
    PLAIN_STRING = re.compile(r"(['\"])[^'\"\n]*\1")

    def _scan_serializers(self, src: Source) -> None:
        """A key or value such as `'isDecoy'` that a hand-written serializer writes. What is serialized may go
        anywhere, so this is a warning and only the unmistakable words count, as for `@Serializable` classes."""
        starts = [a for a, _ in src.strings]
        for head, tail in self.SERIALIZERS.get(src.lang, ()):
            done = 0  # the end of the last body: a serializer inside it has been looked at
            for m in head.finditer(src.skel):
                if m.start() < done:
                    continue
                at = src.group_end(m.end() - 1) if m.group(0).endswith("(") else m.end()
                if not (body := tail.match(src.skel, at)):
                    continue
                if body.group(1) == "{":
                    a, done = body.end(), src.group_end(body.start(1)) - 1
                else:
                    a = re.compile(r"\s*").match(src.skel, body.end()).end()
                    done = self._expr_end(src, a)
                for k in range(bisect.bisect_left(starts, a), bisect.bisect_left(starts, done)):
                    self._judge_entry(src, *src.strings[k])

    def _value_end(self, src: Source, i: int, stop: int | None = None) -> int:
        """End of the property value or argument that starts at i; it is not followed past `stop`."""
        stop = len(src.skel) if stop is None else min(stop, len(src.skel))
        while i < stop and (m := self.VALUE_EDGE.search(src.skel, i, stop)):
            if m.group(0) not in "([{":
                return m.start()
            i = src.group_end(m.start())
        return stop

    def _judge_entry(self, src: Source, a: int, b: int) -> None:
        """The string at a..b, if it is the key of an entry: judges the key and the value."""
        key = src.text[a:b] if b - a <= 80 else ""
        sep = self.KEY_SEPARATOR.match(src.skel, b + 1)
        if not sep or not re.fullmatch(r"[\w.$-]+", key):
            return
        before = src.skel[max(0, a - 80):a - 1].rstrip()
        kind = sep.group(1)[0]
        if kind == ":":
            entry = before.endswith(("{", "[", ",", ")", "else"))
        elif kind == "]":
            entry = before.endswith("[")
        elif kind == ",":
            entry = self.PUT_KEY.search(before) is not None
        else:
            entry = src.lang == "kt"
        if not entry:
            return
        start = sep.end()
        if kind == "]":  # an assignment: the rest of its line
            value = src.code[start:start + 300].lstrip().split("\n")[0].split(";")[0]
        else:
            value = src.code[start:min(self._value_end(src, start, start + 300), start + 300)]
        # A nested map is judged entry by entry; a sentence is a text for the user, not a name.
        value = value.split("{")[0]
        value = self.PLAIN_STRING.sub(lambda m: " " if " " in m.group(0) else m.group(0), value)
        w = _match(words(key), SINGLE_WORDS, []) or _match(words(value), SINGLE_WORDS, [])
        if w and not self._already(src, a, "storage-key"):
            self.add_at("storage-key", src, a, f"A serializer writes '{key}', which names a profile ('{w}'); check "
                        "that it is written nowhere outside the vault", severity="warning")

    # ---- JavaScript stores that are written to the device: zustand `persist`, redux-persist, WatermelonDB
    OBJECT_EDGE = re.compile(r"[(\[{,]")
    OBJECT_ENTRY = re.compile(r"\s*(?:(['\"])([\w$.-]*)\1|([A-Za-z_$][\w$]*))\s*(:|$)")
    FUNCTION_VALUE = re.compile(r"\s*(?:async(?![\w$])|function(?![\w$])|[A-Za-z_$][\w$]*\s*=>)")
    ARROW_AFTER_PARAMS = re.compile(r"\s*(?::[^=;{}\n]{0,80})?=>")
    ARROW_BODY = re.compile(r"=>\s*(\(\s*)?\{")
    RETURN_OBJECT = re.compile(r"(?<![\w$.])return\s*(?:\(\s*)?\{")
    JS_DEFINITION = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([\w$]+)\s*(?::\s*[\w$.<>\[\]]{1,80}\s*)?=\s*")
    JS_FUNCTION = re.compile(r"(?<![\w$.])function\s+([\w$]+)\s*\(")
    STORE_IMPORT = re.compile(r"(?<![\w$.])import\s+(?:([\w$]+)\s*(?:,\s*)?)?(?:\{([^{}]*)\}\s*)?from\s*(['\"])"
                           r"(\.[^'\"\n]*)\3")
    WATERMELON_COLUMN = re.compile(r"@(?:field|text|date|json|relation|immutableRelation|nochange)\s*\(\s*(['\"])"
                                   r"([\w$-]+)\1")
    WATERMELON_NAME = re.compile(r"(?<![\w$.])name\s*:\s*(['\"])([\w$-]+)\1")

    def _parts(self, src: Source, a: int, b: int) -> list[tuple[int, int]]:
        """Spans of what the commas between a and b separate, skipping nested brackets in one step each."""
        out, start, i = [], a, a
        while (m := self.OBJECT_EDGE.search(src.skel, i, b)) is not None:
            if m.group(0) == ",":
                out.append((start, m.start()))
                start = i = m.end()
            else:
                i = src.group_end(m.start())
        out.append((start, max(start, b)))
        return out

    def _entries(self, src: Source, brace: int) -> list[tuple[str, int, int]]:
        """(name, position, start of the value) of the properties of the object literal that opens at brace;
        methods and spreads are left out, a shorthand property is its own value."""
        cache = src.__dict__.setdefault("_object_entries", {})
        if brace not in cache:
            cache[brace] = out = []
            for a, b in self._parts(src, brace + 1, src.group_end(brace) - 1):
                if m := self.OBJECT_ENTRY.match(src.code, a, b):
                    n = 2 if m.group(2) is not None else 3
                    out.append((m.group(n), m.start(n), m.end() if m.group(4) else m.start(n)))
        return cache[brace]

    def _is_function(self, src: Source, i: int) -> bool:
        """A value that is a function: stores do not write actions."""
        if self.FUNCTION_VALUE.match(src.skel, i):
            return True
        paren = re.compile(r"\s*\(").match(src.skel, i)
        return paren is not None and self.ARROW_AFTER_PARAMS.match(src.skel, src.group_end(paren.end() - 1)) is not None

    def _judge_persisted(self, src: Source, pos: int, name: str, what: str) -> None:
        if (w := revealing(name)) and not self._already(src, pos, "storage-key"):
            self.add_at("storage-key", src, pos, f"{what} '{name}' names a profile ('{w}') and is stored on the device")

    def _scan_js_stores(self, src: Source) -> None:
        if src.lang != "js":
            return
        if "@nozbe/watermelondb" in src.code:
            self._scan_watermelon(src)
        if "zustand/middleware" in src.code:
            for name, qual, _, a, b in src.calls():
                if name == "persist" and not qual:
                    self._scan_zustand(src, a, b)
        if "redux-persist" in src.code:
            for name, _, _, a, b in src.calls():
                if name == "persistReducer" and len(args := self._parts(src, a, b)) > 1:
                    self._scan_redux(src, args[0], args[1])

    WATERMELON_TYPE = re.compile(r"(?<![\w$.])type\s*:\s*(['\"])(\w+)\1")

    def _judge_column(self, src: Source, pos: int, name: str, kind: str, what: str) -> None:
        """A database column that by its name and type holds the PIN, the seed or a key."""
        secret = self._row_secret(name)
        plain = self.FIELD_FLAG_TYPE if secret == "the PIN" else self.FIELD_PLAIN_TYPE
        if secret and not plain.search(kind) and not self._already(src, pos, "storage-key"):
            self.add_at("storage-key", src, pos, f"{what} '{name}' by its name holds {secret} and is stored on the device: "
                        "a copy outside the vault defeats it; delete it once the wallet is migrated", severity="warning")

    def _scan_watermelon(self, src: Source) -> None:
        for m in self.WATERMELON_COLUMN.finditer(src.code):
            self._judge_persisted(src, m.start(), m.group(2), "The WatermelonDB column")
            # The type of the property: `@field('pin') pin!: boolean`.
            self._judge_column(src, m.start(), m.group(2), re.split(r"[;=@]", src.skel[m.end():m.end() + 120])[0],
                               "The WatermelonDB column")
        for name, _, _, a, b in src.calls():
            if name in ("tableSchema", "createTable", "addColumns"):
                for m in self.WATERMELON_NAME.finditer(src.code, a, b):
                    self._judge_persisted(src, m.start(), m.group(2), "The WatermelonDB schema")
                    # A column has a type next to its name, a table has not.
                    low = max(a, m.start() - 200)
                    entry = src.code[max(low, src.skel.rfind("{", low, m.start())):m.start()] + \
                        re.split(r"[{}]", src.code[m.end():min(b, m.end() + 200)])[0]
                    if kind := self.WATERMELON_TYPE.search(entry):
                        self._judge_column(src, m.start(), m.group(2), kind.group(2), "The WatermelonDB column")

    def _returned_object(self, src: Source, a: int, b: int) -> int | None:
        """The `{` of the object that the first arrow function between a and b returns."""
        if not (m := self.ARROW_BODY.search(src.skel, a, b)):
            return None
        if m.group(1):
            return m.end() - 1
        brace = m.end() - 1
        for x, y in self._parts(src, brace + 1, src.group_end(brace) - 1):
            i = x
            while (edge := self.OBJECT_EDGE.search(src.skel, i, y)) is not None:
                if found := self.RETURN_OBJECT.search(src.skel, i, edge.end()):
                    return found.end() - 1
                i = src.group_end(edge.start())
        return None

    def _scan_zustand(self, src: Source, a: int, b: int) -> None:
        args = self._parts(src, a, b)
        state = self._returned_object(src, *args[0])
        if state is None:
            return
        options: dict[str, int] = {}
        if len(args) > 1 and src.code[args[1][0]:args[1][1]].strip():
            x, y = args[1]
            brace = re.compile(r"\s*\{").match(src.skel, x, y)
            if not brace:
                return  # options from elsewhere may leave fields out
            options = {name: value for name, _, value in self._entries(src, brace.end() - 1)}
            if any(src.skel.startswith("...", p) for p in (
                    re.compile(r"\s*").match(src.skel, x).end() for x, _ in self._parts(
                        src, brace.end(), src.group_end(brace.end() - 1) - 1))):
                return
        if "storage" in options and "sessionStorage" in src.skel[options["storage"]:self._value_end(
                src, options["storage"])]:
            return
        if "partialize" in options:  # only what it returns is written; a filter such as `...rest` says nothing
            start = options["partialize"]
            kept = self._returned_object(src, start, self._value_end(src, start))
            for name, pos, value in self._entries(src, kept) if kept is not None else ():
                self._judge_persisted(src, pos, name, "The persisted zustand field")
                text = src.skel[value:self._value_end(src, value)][:300]
                self._judge_persisted(src, pos, text.strip(), "The persisted zustand value")
            return
        for name, pos, value in self._entries(src, state):
            if value == pos or not self._is_function(src, value):
                self._judge_persisted(src, pos, name, "The persisted zustand field")

    def _scan_redux(self, src: Source, config: tuple[int, int], reducer: tuple[int, int]) -> None:
        brace = self._js_object(src, *config)
        if brace is None:
            return
        only: set[str] | None = None
        never: set[str] = set()
        for x, _ in self._parts(src, brace + 1, src.group_end(brace) - 1):
            if src.skel.startswith("...", re.compile(r"\s*").match(src.skel, x).end()):
                return  # the rest of the config may leave the field out
        for name, _, value in self._entries(src, brace):
            text = src.code[value:self._value_end(src, value)].strip()
            if name in ("whitelist", "blacklist"):
                if not text.startswith("["):
                    return
                listed = {m.group(0)[1:-1] for m in self.PLAIN_STRING.finditer(text)}
                if name == "whitelist":
                    only = listed
                else:
                    never = listed
            elif name == "storage" and re.search(r"(?i)session|memory", text):
                return
        self._judge_reducer(src, src.code[reducer[0]:reducer[1]].strip(), reducer, only, never, 0)

    def _js_object(self, src: Source, a: int, b: int) -> int | None:
        """The `{` of an object written at a..b, or of the constant of this file that a name there stands for."""
        if m := re.compile(r"\s*\{").match(src.skel, a, b):
            return m.end() - 1
        at = self._js_definitions(src)[0].get(src.code[a:b].strip())
        return at if at is not None and src.skel.startswith("{", at) else None

    def _js_definitions(self, src: Source) -> tuple[dict, dict, dict]:
        """(constants: where their value starts, functions: their `(`, imports: the file and the name there)."""
        if not hasattr(src, "_js_names"):
            constants = {m.group(1): m.end() for m in self.JS_DEFINITION.finditer(src.skel)}
            functions = {m.group(1): m.end() - 1 for m in self.JS_FUNCTION.finditer(src.skel)}
            imports = {}
            for m in self.STORE_IMPORT.finditer(src.code):
                if m.group(1):
                    imports[m.group(1)] = (m.group(4), None)
                for part in (m.group(2) or "").split(","):
                    if names := part.split():
                        imports[names[-1]] = (m.group(4), names[0])
            src._js_names = constants, functions, imports
        return src._js_names

    def _judge_reducer(self, src: Source, expr: str, span: tuple[int, int] | None, only: set[str] | None,
                       never: set[str], depth: int) -> None:
        """Follows a reducer to its initial state and judges the keys that redux-persist writes. `span` is where
        `expr` stands in src, if it is written there."""
        seen = self.__dict__.setdefault("_reducers", set())
        key = (src.path, expr[:200], frozenset(only) if only is not None else None, frozenset(never))
        if depth > 4 or key in seen:
            return
        seen.add(key)
        constants, functions, imports = self._js_definitions(src)
        if expr.startswith(("combineReducers", "createSlice", "createReducer")) and span:
            at = re.compile(r"\s*(combineReducers|createSlice|createReducer)\s*\(").match(src.skel, *span)
            if at:
                self._judge_factory(src, at.group(1), at.end(), only, never, depth)
            return
        if not (m := re.fullmatch(r"([\w$]+)(?:\s*\.\s*reducer)?", expr)):
            return
        name = m.group(1)
        if name in constants:
            at = constants[name]
            call = re.compile(r"(combineReducers|createSlice|createReducer)\s*(?:<[^()]{0,200}>\s*)?\(").match(
                src.skel, at)
            if call:
                self._judge_factory(src, call.group(1), call.end(), only, never, depth)
            elif src.skel.startswith("(", at):
                self._judge_state_parameter(src, at, only, never)
        elif name in functions:
            self._judge_state_parameter(src, functions[name], only, never)
        elif name in imports:
            spec, there = imports[name]
            if (module := self._module(src, spec)) is None:
                return
            if there and there != "default":
                self._judge_reducer(module, there, None, only, never, depth + 1)
            elif exported := re.search(r"(?<![\w$.])export\s+default\s+", module.skel):
                rest = module.skel[exported.end():exported.end() + 200]
                if found := re.match(r"(?:async\s+)?function\s*[\w$]*\s*\(", rest):
                    self._judge_state_parameter(module, exported.end() + found.end() - 1, only, never)
                elif found := re.match(r"(combineReducers|createSlice|createReducer)\s*\(", rest):
                    self._judge_factory(module, found.group(1), exported.end() + found.end(), only, never, depth)
                elif found := re.match(r"[\w$]+(?:\s*\.\s*reducer)?", rest):
                    self._judge_reducer(module, found.group(0), None, only, never, depth + 1)

    def _judge_factory(self, src: Source, factory: str, a: int, only: set[str] | None, never: set[str],
                       depth: int) -> None:
        """`combineReducers({…})`, `createSlice({…, initialState})` or `createReducer(initialState, …)`: a is
        just past its `(`."""
        args = self._parts(src, a, src.group_end(a - 1) - 1)
        if factory == "createReducer":
            self._judge_state(src, *args[0], only, never)
        elif (brace := self._js_object(src, *args[0])) is not None:
            for name, pos, value in self._entries(src, brace):
                end = self._value_end(src, value)
                if factory == "createSlice":
                    if name == "initialState":
                        self._judge_state(src, value, end, only, never)
                elif (only is None or name in only) and name not in never:
                    self._judge_persisted(src, pos, name, "The persisted redux key")
                    self._judge_reducer(src, src.code[value:end].strip(), (value, end), None, set(), depth + 1)

    def _judge_state_parameter(self, src: Source, paren: int, only: set[str] | None, never: set[str]) -> None:
        """A reducer written as a function: the default value of its first parameter is the initial state."""
        a, b = self._parts(src, paren + 1, src.group_end(paren) - 1)[0]
        if m := re.compile(r"\s*[\w$]+\s*(?::\s*[\w$.<>\[\]]{1,80}\s*)?=(?!>)\s*").match(src.skel, a, b):
            self._judge_state(src, m.end(), b, only, never)

    def _judge_state(self, src: Source, a: int, b: int, only: set[str] | None, never: set[str]) -> None:
        if (brace := self._js_object(src, a, b)) is None:
            return
        for name, pos, value in self._entries(src, brace):
            if (only is None or name in only) and name not in never and (
                    value == pos or not self._is_function(src, value)):
                self._judge_persisted(src, pos, name, "The persisted redux field")

    # ---- clipboard
    CLIP_CALLS = {"setData", "setPrimaryClip", "newPlainText", "setString", "setStringAsync", "setText", "setClipboard",
                  "writeText", "copy", "setClipEntry", "setItems", "setValue", "setObjects", "plainText"}
    CLIP_ALWAYS = {"setPrimaryClip", "newPlainText", "setClipEntry"}
    CLIP_VAR = re.compile(r"(?<!\w)(\w+)\s*(?::\s*\w+\s*)?=\s*(?:UIPasteboard\s*\.\s*general\b|\[\s*UIPasteboard\b|"
                          r"[^;\n]*\bCLIPBOARD_SERVICE\b)")
    CLIP_HOOK = re.compile(r"\[\s*\w*\s*,\s*(\w+)\s*\]\s*=\s*useClipboard\b")

    def _clip_names(self, src: Source) -> set[str]:
        """Variables that hold the clipboard, and setters from React Native's `useClipboard`."""
        if not hasattr(src, "_clips"):
            src._clips = {m.group(1) for rx in (self.CLIP_VAR, self.CLIP_HOOK) for m in rx.finditer(src.skel)}
        return src._clips

    def _is_clipboard(self, src: Source, name: str, chain: str) -> bool:
        if not chain:
            return name in self.CLIP_ALWAYS or (src.lang == "js" and name in self._clip_names(src))
        if name not in self.CLIP_CALLS:
            return False
        receiver = re.search(r"(\w+)\s*[?!]?\.\s*$", chain)
        return name in self.CLIP_ALWAYS or re.search(r"(?i)clipboard|pasteboard", chain) is not None or (
            name == "plainText" and re.search(r"\bFormats\s*\.\s*$", chain) is not None) or (
            receiver is not None and receiver.group(1) in self._clip_names(src))

    def _judge_clipboard(self, src: Source, start: int, a: int, b: int, full: str) -> None:
        w = self._clipboard_secret(src, src.code[a:b], start)
        if w:
            self.add_at("clipboard-seed", src, start, f"{full} copies a {w} to the clipboard")
        elif hit := self._secret_hit(src, a, b, clipboard=True):
            self.add_at("clipboard-seed", src, start, f"{full} copies '{hit[0]}', which holds {hit[1]}")

    CLIP_ASSIGN = re.compile(r"(?:UIPasteboard\s*\.\s*general|\[\s*UIPasteboard\s+generalPasteboard\s*\]|(?<![\w.])(\w+))"
                             r"\s*[?!]?\.\s*(?:string|strings|items|text)\s*=(?!=)\s*")
    CLIP_MESSAGE = re.compile(r"\[\s*(?:\[\s*UIPasteboard\s+generalPasteboard\s*\]|(\w+))\s+set(?:String|Strings|Items|Value)"
                              r"\s*:\s*([^\n;]*)")

    def _scan_clipboard_assignments(self, src: Source) -> None:
        """`UIPasteboard.general.string = …`, `[[UIPasteboard generalPasteboard] setString:…]`, `clipboard.text = …`."""
        if src.lang not in ("swift", "objc", "kt"):
            return
        for m in self.CLIP_ASSIGN.finditer(src.skel):
            if not m.group(1) or m.group(1) in self._clip_names(src):
                self._judge_clipboard(src, m.start(), m.end(), self._expr_end(src, m.end()), "The clipboard assignment")
        if src.lang == "objc":
            for m in self.CLIP_MESSAGE.finditer(src.skel):
                if not m.group(1) or m.group(1) in self._clip_names(src):
                    self._judge_clipboard(src, m.start(), m.start(2), m.end(2), "The UIPasteboard message")

    JUDGED_WHOLE = re.compile(r"^(?:VaultConfig|KdfConfig|with_?(?:F|f)ile|with_?(?:S|s)torage\w*)$")

    def _scan_calls(self, src: Source) -> None:
        for name, qual, start, a, b in src.calls():
            args = src.code[a:b]
            full = qual + name
            chain = src.chain(start) if qual or src.line_before(start).rstrip()[-1:] == "." or (
                start and re.search(r"\.\s*$", src.skel[max(0, start - 80):start])) else ""
            judged = len(self.findings)
            if name in self.DELETE_CALLS:
                self._check_lock_delete(src, chain, full, start, args)
            kind = self._scan_call(src, name, qual, chain, full, start, a, b, args)
            if start in src.cut and len(self.findings) == judged and (kind or self.JUDGED_WHOLE.match(name)):
                self._limit(src, f"The arguments of {name}(…) are too long or nested too deeply", start)

    DELETE_CALLS = {"delete", "deleteSync", "deleteRecursively", "deleteIfExists", "deleteOnExit", "deleteFile",
                    "deleteAsync", "removeItem", "unlink", "unlinkSync", "deleteDirectory"}
    LOCK_NAME = re.compile(r"\.lock['\"`]")  # the end of a string literal
    LOCK_RECEIVER = re.compile(r"\.lock['\"`]\s*\)*\s*[?!]{0,2}\s*\.\s*$")
    PLAIN_NAME = re.compile(r"\s*(?:(?:this|self)\s*\.\s*)?([A-Za-z_]\w*)\s*[?!]{0,2}\s*(?:\.\s*)?$")

    def _check_lock_delete(self, src: Source, chain: str, full: str, start: int, args: str) -> None:
        """`File("$path.lock").delete()`, `removeItem(atPath: path + ".lock")`, or a variable that holds such a file."""
        found = self.LOCK_NAME.search(args) or self.LOCK_RECEIVER.search(src.code[max(0, start - 300):start])
        for text in () if found else (chain, re.sub(r"^\s*\w+\s*:", "", args)):
            if (m := self.PLAIN_NAME.match(text)) and self.LOCK_NAME.search(
                    self._definition_at(src, m.group(1), start) or ""):
                found = m
        if found:
            self.add_at("lock-file", src, start, f"{full}(…) deletes a lock file")
        elif self._deletes_vault_folder(src, chain, full.rpartition(".")[2], start, args):
            self.add_at("lock-file", src, start, f"{full}(…) deletes the folder that holds the vault, and the lock file "
                        "with it")

    # The directories of ANDROID_DIRS and IOS_DIRS that are never backed up; here they need a place of their own.
    UNSAVED_DIRS = {
        "android": {"noBackupFilesDir": ("no_backup",), "codeCacheDir": ("code_cache",), None: ("cache",)},
        "ios": {"temporaryDirectory": ("tmp",), "NSTemporaryDirectory": ("tmp",), None: ("Library", "Caches")},
    }

    def _vault_folders(self) -> list[tuple[tuple[str, ...], dict, set[tuple[str, ...]]]]:
        """Per platform: the languages, the known directories and the paths of the vaults the app opens."""
        if not hasattr(self, "_folders"):
            self._folders = []
            for platform, langs, known in (("android", ("kt", "java", "dart"), self.ANDROID_DIRS),
                                           ("ios", ("swift", "dart"), self.IOS_DIRS)):
                unsaved = self.UNSAVED_DIRS[platform]
                dirs = {}
                for name, path in known.items():
                    plain = name[3:4].lower() + name[4:] if name.startswith("get") else name
                    dirs[name] = path if path is not None else unsaved.get(plain, unsaved[None])
                paths = self.vault_paths(langs, dirs, bare=True)
                self._folders.append((langs, dirs, {path for _s, _p, path, sure in paths if sure}))
        return self._folders

    def _deletes_vault_folder(self, src: Source, chain: str, name: str, start: int, args: str) -> bool:
        """`Directory(support.path).deleteSync(recursive: true)`, `dir.deleteRecursively()`, `removeItem(at: dir)` on a
        folder above the path of a vault. Silent if the scan cannot tell which folder it is."""
        if name in ("removeItem", "deleteDirectory"):
            target = self._first_arg(src, a := src.skel.index("(", start) + 1, a + len(args))
        elif name == "deleteRecursively" or name in ("delete", "deleteSync") and src.lang == "dart" and \
                re.search(r"\brecursive\s*:\s*true\b", args):
            target = src.code[start - len(chain):start]
        else:
            return False
        if src.lang not in self.FAMILIES or not target.strip() or len(target) > 1000:
            return False
        fn = self._func_at(src, start)
        params = frozenset(p[1] for p in fn["params"]) if fn else frozenset()
        for langs, dirs, vaults in self._vault_folders():
            if src.lang not in langs or not vaults:
                continue
            unsure: list[str] = []
            before, self._params = self._params, params
            try:
                base, names = self._resolve(src, self._visible(src, target, start, dirs), dirs, unsure)
            finally:
                self._params = before
            folder = None if base is False or unsure else base + tuple(names)
            if folder is not None and any(len(folder) < len(v) and v[:len(folder)] == folder for v in vaults):
                return True
        return False

    def _visible(self, src: Source, expr: str, pos: int, dirs: dict) -> str:
        """`expr` with the variables visible at `pos` replaced by their values, so that a variable of the same name in
        another function is not taken for one of them."""
        word = re.compile(self.ANY_STRING.pattern + r"|(?<![\w.])([A-Za-z_]\w*)(?!\w|\s*\()")

        looked_up: dict[str, str | None] = {}

        def value(m: re.Match) -> str:
            if not (name := m.group(3)) or name in dirs or name in self.PATH_NOISE:
                return m.group(0)
            if name not in looked_up:
                looked_up[name] = self._definition_at(src, name, pos)
            found = looked_up[name]
            return f"({found})" if found and len(found) < 1000 else name

        for _ in range(3):
            if (after := word.sub(value, expr)) == expr or len(after) > 4000:
                break
            expr = after
        return self._bare_dirs(expr, dirs)

    @staticmethod
    def _bare_dirs(expr: str, dirs: dict) -> str:
        """`context.filesDir` without `context`: it is the same directory whatever variable `context` is."""
        known = "|".join(map(re.escape, dirs))
        return re.sub(rf"(?<![\w.])[A-Za-z_]\w*\s*[?!]{{0,2}}\.\s*(?=(?:{known})\b)", "", expr)

    LITERAL = r"(?:'[^'\n]{0,200}'|\"[^\"\n]{0,200}\")"
    TEXT_CHOICE = re.compile(rf"\?\s*({LITERAL})\s*:\s*({LITERAL})")
    KT_TEXT_CHOICE = re.compile(rf"\)\s*({LITERAL})\s*else\s*({LITERAL})")

    def _scan_text_choices(self, src: Source) -> None:
        """`isDecoy ? 'Vault' : 'My wallet'`, in Kotlin `if (isDecoy) "Vault" else "My wallet"`."""
        kt = src.lang == "kt"
        if not kt and src.lang not in ("dart", "swift", "js", "java"):
            return
        for m in (self.KT_TEXT_CHOICE if kt else self.TEXT_CHOICE).finditer(src.code):
            # A match that starts inside a string literal is no expression.
            if m.group(1)[1:-1] == m.group(2)[1:-1] or src.skel[m.start()] != src.code[m.start()]:
                continue
            i, low, depth = m.start(), max(0, m.start() - 200), 0
            while i > low:
                c = src.skel[i - 1]
                if c in ")]":
                    depth += 1
                elif c in "([":
                    if depth == 0:
                        break
                    depth -= 1
                elif c in ",;{}" and depth == 0:
                    break
                elif c == "=" and depth == 0 and src.skel[i - 2] not in "=!<>" and src.skel[i] not in "=>":
                    break
                i -= 1
            if kt and not re.search(r"\bif\s*$", src.skel[max(0, i - 11):max(0, i - 1)]):
                continue
            w = revealing(src.code[i:m.start()])
            if w and not AMBIGUOUS_WORD.match(w):
                self.add_at("profile-text", src, m.start(), f"a condition on the profile ('{w}') chooses between two texts")

    def _scan_call(self, src: Source, name: str, qual: str, chain: str, full: str, start: int, a: int, b: int,
                   args: str) -> bool:
        """Applies the rule a call belongs to; True if one does."""
        # The clipboard first: React Native's `Clipboard.setString` looks like a settings call.
        if self._is_clipboard(src, name, chain):
            if name == "newPlainText" and len(spans := self._args(src.skel, a, b)) > 1:
                a = spans[1][0]  # the first argument is a label for the system
            self._judge_clipboard(src, start, a, b, f"{full}(…)")
            return True
        if shared := self._shared(src, name, chain, a, b):
            for x, y in shared:
                self._judge_share(src, start, x, y, full)
            return True
        # settings / key-value storage
        plain = bool(self.STORAGE_CALLS.match(name)) or self._is_store_call(src, name, chain, start, args)
        storage = plain or (
            name in self.SECURE_STORAGE_CALLS and re.search(r"(?<!\w)key\s*:", args) is not None
        ) or (src.lang in ("swift", "objc") and re.search(r"forKey\s*:", args) is not None) or (
            src.lang == "objc" and name.startswith("setObject")
        )
        if src.lang == "swift" and name in ("AppStorage", "SceneStorage") and not src.text[max(0, start - 1)] == "@":
            storage = False
        if name in ("ColumnInfo", "Entity") and (src.lang not in ("kt", "java") or src.text[max(0, start - 1)] != "@"):
            storage = False
        # Android string resources (`context.getString(R.string.x)`) are UI text, not stored settings.
        if name == "getString" and re.match(r"\s*(?:android\.)?R\.string\.", args):
            storage = False
        if storage:
            w, sev = self._revealing_name(src, a, b)
            secure = self._secure_value(src, name, chain, start, a, b)
            if w := self._unless_secret(src, w, *(secure or (a, b))):
                self.add_at("storage-key", src, start, f"{full}(…) stores something that names a profile ('{w}')"
                            + self._ident_note(sev), severity=sev)
            elif PROFILE_INTERP.search(args):
                self.add_at("per-profile-name", src, start, f"{full}(…) uses a settings key built from a profile")
            elif hit := self._wrapped_secret(src, name, args, b):
                self.add_at("storage-key", src, start, f"@{name} keeps '{hit[0]}', which holds {hit[1]}, in a plain file")
            elif secure is not None:
                if secure and not self._judge_secure(src, start, *secure, f"{full}(…)"):
                    self._judge_key(src, name, start, a, b, full)
            elif (plain or "forKey" in args) and (hit := self._secret_hit(
                    src, a, b, plain=not re.search(r"(?i)secure|keychain|keystore|encrypted", chain))):
                # Secure storage is where a device secret belongs; preferences and defaults are not.
                self.add_at("storage-key", src, start, f"{full}(…) stores '{hit[0]}', which holds {hit[1]}",
                            severity=hit[2])
            elif plain or "forKey" in args:
                self._judge_key(src, name, start, a, b, full)
            return True
        self._check_file_write(src, name, qual, chain, full, start, a, b)
        in_file = self.FILE_CHAINS.get(name)
        if name in self.FILE_CALLS or (name == "URL" and "fileURLWithPath" in args) or (
                in_file is not None and in_file.search(chain)) or (
                name == "appending" and src.lang == "swift" and re.match(r"\s*(?:path|component)s?\s*:", args)):
            if name in ("join", "resolve", "Path") and not re.search(r"['\"`]", args):
                return False
            w, sev = self._revealing_name(src, a, b)
            flow = None if (w and not sev) or PROFILE_INTERP.search(args) else self._flow_hit(src, a, b, "file")
            if flow:
                self._add_flow(src, start, full, flow)
            elif w:
                self.add_at("file-name", src, start, f"{full}(…) uses a file name that names a profile ('{w}')"
                            + self._ident_note(sev), severity=sev)
            elif PROFILE_INTERP.search(args):
                self.add_at("per-profile-name", src, start, f"{full}(…) builds a file name from a profile")
            return True
        if name in self.KEYSTORE_CALLS or (name == "Builder" and (
                re.search(r"(?:KeyGenParameterSpec|MasterKey)\.$", qual) or "KeyProperties" in args)) or (
                name == "Keychain" and src.lang == "swift" and "service" in args):
            w, sev = self._revealing_name(src, a, b)
            if w:
                self.add_at("keystore-alias", src, start, f"{full}(…) uses a key alias that names a profile ('{w}')"
                            + self._ident_note(sev), severity=sev)
            elif PROFILE_INTERP.search(args):
                self.add_at("per-profile-name", src, start, f"{full}(…) uses a key alias built from a profile")
            # react-native-keychain: the password is the value, the other arguments name the entry.
            at = self.KEYCHAIN_PASSWORD.get(name)
            if src.lang == "js" and at is not None and len(spans := self._args(src.skel, a, b)) > at:
                self._judge_secure(src, start, *spans[at], f"{full}(…)")
            return True
        if self._is_log(src, name, chain):
            self._judge_log(src, start, a, b, full)
            return True
        if name == "VaultConfig":
            self._check_vault_config(src, start, a, b)
            return True
        if name in ("copy", "copyWith", "replace"):
            return self._check_copy(src, start, a, b, full)
        if name == "KdfConfig":
            self._check_kdf_config(src, start, a, b, name)
            return True
        if name in ("withStorage", "with_storage", "withStorageAndLockFile", "with_storage_and_lock_file") and (
                not qual or qual.endswith("Vault.")):
            self.add_at("app-storage", src, start, f"{full}(…) keeps the vault in storage the app implements")
            return True
        if name in self.TEXT_FIELDS and src.lang == "dart":
            self._check_dart_field(src, name, start, args)
        elif name in self.COMPOSE_FIELDS and src.lang == "kt":
            self._check_compose_field(src, name, start, args)
        elif name == "UITextField" and src.lang == "swift":
            self._check_uikit_field(src, start, b)
        elif name in ("TextField", "TextEditor") and src.lang == "swift":
            self._check_swiftui_field(src, start, args, b)
        else:
            return False
        return True

    # ---- secure storage: where the device secret belongs and a copy of the PIN or the seed does not
    KEYCHAIN_PASSWORD = {"setGenericPassword": 1, "setInternetCredentials": 2}
    SECURE_JS = re.compile(r"(?<!\w)(?:SecureStore|EncryptedStorage)\s*\.\s*$")
    SECURE_JS_ALIAS = re.compile(r"\bimport\s+\*\s+as\s+(\w+)\s+from\s+['\"]expo-secure-store['\"]")
    ENCRYPTED_PREFS = re.compile(r"\bEncryptedSharedPreferences\s*\.\s*create\s*\(")
    # `prefs.edit { putString(…) }`, `with(prefs.edit()) {`. Every optional part starts with its own character.
    PREFS_BLOCK = re.compile(r"(?<!\w)(\w+)\s*\.\s*edit\b\s*(?:\([^()\n]{0,80}\)\s*)?(?:\)\s*)?"
                             r"(?:\.\s*(?:apply|also|run|let)\b\s*)?\{[^{}]*$")

    def _secure_value(self, src: Source, name: str, chain: str, start: int, a: int, b: int) -> tuple | None:
        """The span of the value a call puts into secure storage, () when it puts none there (a read, a delete) and
        None when the call is not made on a secure store."""
        if src.lang == "dart" and name == "write":  # FlutterSecureStorage.write(key: …, value: …)
            labels = {m.group(1): span for span in self._args(src.skel, a, b)
                      if (m := re.compile(r"\s*(key|value)\s*:").match(src.skel, *span))}
            return labels["value"] if len(labels) == 2 else None
        if src.lang == "js":
            if not hasattr(src, "_secure_names"):
                src._secure_names = set(self.SECURE_JS_ALIAS.findall(src.code))
            receiver = re.search(r"(\w+)\s*[?!]?\.\s*$", chain)
            if not (self.SECURE_JS.search(chain) or receiver and receiver.group(1) in src._secure_names
                    or not chain and name.endswith("ItemAsync") and "expo-secure-store" in src.code):
                return None
            spans = self._args(src.skel, a, b)
            return spans[1] if name.startswith("set") and len(spans) > 1 else ()
        if src.lang in ("kt", "java") and name.startswith(("put", "get")) and self._encrypted_prefs(src, chain, start):
            spans = self._args(src.skel, a, b)
            return spans[1] if name.startswith("put") and len(spans) > 1 else ()
        return None

    def _encrypted_prefs(self, src: Source, chain: str, start: int) -> bool:
        """Whether a preferences call is made on EncryptedSharedPreferences, as far as this file shows."""
        if not hasattr(src, "_encrypted"):
            src._encrypted = self._encrypted_names(src)
        if not src._encrypted:
            return False
        if self.ENCRYPTED_PREFS.search(chain):
            return True
        root = re.match(r"(?:this\s*\.\s*)?(\w+)", chain)
        if root:
            return root.group(1) in src._encrypted
        block = self.PREFS_BLOCK.search(src.skel[max(0, start - 600):start])
        return block is not None and block.group(1) in src._encrypted

    def _encrypted_names(self, src: Source) -> set[str]:
        """Variables, properties and functions that give EncryptedSharedPreferences, and editors of those. An empty
        name stands for a store used where it is created."""
        if src.lang not in ("kt", "java"):
            return set()
        names: set[str] = set()
        typed = r"(?<![\w.])(\w+)\s*(?::\s*[\w.]+\??\s*)?"
        for i, m in enumerate(self.ENCRYPTED_PREFS.finditer(src.skel)):
            if i == 50:
                break
            names.add("")
            before = src.skel[max(0, m.start() - 800):m.start()].rstrip(
                "._abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")  # a qualified class name
            if d := re.search(typed + r"=\s*$", before):
                names.add(d.group(1))
                continue
            owners = list(re.finditer(r"\bfun\s+(\w+)|" + typed + r"by\s+lazy\b", before))
            if owners:
                names.add(owners[-1].group(1) or owners[-1].group(2))
        if not names:
            return names
        for m in re.finditer(typed + r"=\s*(\w+)\s*(?:\([^()\n]{0,80}\)\s*)?(?:\.\s*edit\s*\(|(?<=\))|$)",
                             src.skel, re.M):
            if m.group(2) in names:
                names.add(m.group(1))
        # A name that also stands for plain preferences in this file is not trusted.
        return names - set(re.findall(typed + r"=\s*(?:[\w.]{0,80}\.\s*)?get(?:Default)?(?:Shared)?Preferences\b",
                                      src.skel))

    # Calls that write text or bytes under a key; numbers and flags are not a PIN or a seed.
    KEYED_WRITES = re.compile(r"(?:set|put)(?:String(?:List|Set)?|Item(?:Async|Sync)?)?|write")
    KEY_LABEL = re.compile(r"\s*(?:key|forKey|name)\s*[:=](?![=:])\s*")
    ARG_LABEL = re.compile(r"\s*[A-Za-z_]\w*\s*[:=](?![=:])\s*")
    KEY_LITERAL = re.compile(r"(['\"`])([\w.:/ -]{1,80})\1")
    # `mnemonic_backed_up`, `seed_type`, `encrypted_seed`: about the secret, or not readable.
    KEY_NOT_SECRET = (SHOWN_NOT_SEED - {"phrase"}) | SEED_STATE | {
        "id", "ids", "hash", "hashed", "salt", "iv", "nonce", "cipher", "ciphertext", "encrypted", "wrapped", "sealed",
        "enc", "tag", "alias", "name", "language", "lang", "wordlist", "timestamp", "reminder", "shown", "seen",
        "skipped", "done", "enabled", "setup", "flag", "state", "index", "attempts", "timeout", "retry", "version"}
    NOT_STORED = re.compile(r"\s*(?:null|nil|undefined|true|false|[\d._]+|(['\"`])[^$\\]*?\1)\s*")

    def _judge_key(self, src: Source, call: str, pos: int, a: int, b: int, full: str) -> None:
        """`prefs.setString('mnemonic', value)`: the key says what a neutrally named value is. A warning, since the
        value may be encrypted under a name that does not say so."""
        if not self.KEYED_WRITES.fullmatch(call):
            return
        spans = self._args(src.skel, a, b)
        labelled = [n for n, (x, _y) in enumerate(spans) if self.KEY_LABEL.match(src.skel, x)]
        at = labelled[0] if labelled else 0
        if len(spans) < 2 or not labelled and src.lang in ("swift", "objc"):
            return
        key = src.code[spans[at][0]:spans[at][1]]
        key = key[m.end():] if (m := self.KEY_LABEL.match(key)) else key
        if name := re.fullmatch(r"\s*(?:\w+\s*\.\s*){0,3}([A-Za-z_]\w*)\s*", key):
            known = set(self._constants().get(name.group(1), []))
            key = known.pop() if len(known) == 1 else ""
            key = key if key[:1] in "'\"`" else f"'{key}'"
        literal = self.KEY_LITERAL.fullmatch(key.strip())
        if not literal or set(words(literal.group(2))) & (self.KEY_NOT_SECRET | self.OTHER_OWNERS):
            return
        kind = self._secret_kind(re.sub(r"\W+", "_", literal.group(2)))
        if not kind or kind[1] or kind[0] == "the device secret":
            return
        value = src.code[slice(*spans[1 - at if at < 2 else 0])]
        value = value[m.end():] if (m := self.ARG_LABEL.match(value)) else value
        used = value + "".join(self._definition_at(src, n, pos) or "" for n in
                               re.findall(r"(?<![\w.])([A-Za-z_]\w*)(?!\w|\s*[(.])", self.ANY_STRING.sub(" ", value))[:5])
        if self.NOT_STORED.fullmatch(value) or self.BARE_PROTECTED.search(used) or "blob" in words(value):
            return
        self.add_at("storage-key", src, pos, f"{full}(…) stores a value under the key '{literal.group(2)}', which says it "
                    f"is {kind[0]}", severity="warning")

    # ---- the system share sheet
    ANDROID_SHARED = re.compile(r"\bEXTRA_(?:TEXT|HTML_TEXT|SUBJECT)\b")

    def _shared(self, src: Source, name: str, chain: str, a: int, b: int) -> list[tuple[int, int]]:
        """The spans of what a call hands to the system share sheet; empty if it is no such call."""
        spans = self._args(src.skel, a, b)
        if src.lang == "dart":
            # share_plus: `Share.share(text)`, `SharePlus.instance.share(ShareParams(text: …))`
            found = name == "ShareParams" or name in ("share", "shareWithResult") and re.search(r"(?<!\w)Share\s*\.\s*$", chain)
        elif src.lang == "js":
            found = name in ("share", "open") and re.search(r"(?<!\w)Share\s*\.\s*$", chain)
        elif src.lang == "swift":
            found = name in ("UIActivityViewController", "ShareLink")
        elif src.lang in ("kt", "java"):
            if name == "putExtra" and len(spans) == 2 and self.ANDROID_SHARED.search(src.code[slice(*spans[0])]):
                return [spans[1]]
            found = name in ("setText", "setHtmlText") and re.search(r"\bIntentBuilder\b", chain)
        else:
            found = False
        return spans if found else []

    def _judge_share(self, src: Source, pos: int, a: int, b: int, full: str) -> None:
        # Without plain text: `Share.share('Never share your seed phrase')` names it and gives nothing away.
        args = re.sub(r"(?<!\\)(['\"`])(?:(?!\1)[^\\$\n]|\\[^(])*\1", " ", src.code[a:b])
        if w := self._clipboard_secret(src, args, pos, SHARE_SECRET_WORDS):
            self.add_at("share-seed", src, pos, f"{full}(…) shares a {w}")
        elif hit := self._secret_hit(src, a, b, clipboard=True):
            self.add_at("share-seed", src, pos, f"{full}(…) shares '{hit[0]}', which holds {hit[1]}")

    def _judge_secure(self, src: Source, pos: int, a: int, b: int, what: str) -> bool:
        """A PIN or a seed as the value put into secure storage. A warning: a wallet that migrates may still read its
        old entry. True if there is one."""
        if hit := self._secret_hit(src, a, b, skip_device=True):
            self.add_at("storage-key", src, pos, f"{what} keeps '{hit[0]}', which holds {hit[1]}, in secure storage: a "
                        "copy outside the vault defeats it; delete it once the wallet is migrated", severity="warning")
        return bool(hit)

    # ---- a seed shown as text that can be selected, and so copied
    TEXT_SELECTION = re.compile(r"\.\s*textSelection\s*\(\s*\.\s*enabled\s*\)")
    SELECTION_BLOCK = re.compile(r"(?<![\w.])(SelectionContainer|DisableSelection)\b\s*(?:\([^()\n]{0,200}\)\s*)?\{")
    TEXT_SELECTABLE_CODE = re.compile(r"(?<!\w)(?:setTextIsSelectable\s*\(\s*true\s*\)|isTextSelectable\s*=\s*true\b)")
    JSX_TEXT = re.compile(r"<Text\b|</Text\s*>")

    def _shown(self, src: Source, a: int, b: int) -> str | None:
        """The seed that the expression src[a:b] shows, also through string interpolation."""
        b = min(b, a + SHOWN_ARG_LIMIT)
        if hit := shown_seed(src.skel[a:b]):
            return hit
        for m in self.FLOW_INTERP.finditer(src.code[a:b]):
            if hit := shown_seed(" ".join(g or "" for g in m.groups())):
                return hit
        return None

    DART_NAMED = re.compile(r"\s*[A-Za-z_]\w*\s*:")

    def _shown_arg(self, src: Source, a: int, b: int) -> str | None:
        """The same for the text a `Text(…)` call shows: its `text =` argument, else the first one. In Dart it is the
        first positional argument: named ones (`key: …`) may come before it."""
        dart = src.lang == "dart"
        spans = self._args(src.skel, a, min(b, a + (4 if dart else 1) * SHOWN_ARG_LIMIT))
        if dart:  # `flag ? a : b` and `{k: v}` do not start with `name:`
            spans = [s for s in spans if not self.DART_NAMED.match(src.skel, *s)]
        if not spans:
            return None
        named = re.compile(r"\s*text\s*=(?!=)")
        return self._shown(src, *next((s for s in spans if named.match(src.skel, *s)), spans[0]))

    def _add_selectable(self, src: Source, pos: int, what: str, name: str) -> None:
        self.add_at("clipboard-seed", src, pos, f"{what} shows '{name}' as selectable text, so the seed phrase can be "
                    "copied to the clipboard", severity="warning")

    def _scan_selectable(self, src: Source) -> None:
        if src.lang == "dart":
            for name, qual, start, a, b in src.calls():
                if (name == "SelectableText" or name == "rich" and qual.endswith("SelectableText.")) and (
                        hit := self._shown_arg(src, a, b)):
                    self._add_selectable(src, start, "SelectableText", hit)
            calls = src.calls()
            self._scan_selected_texts(
                src, [(start, b, "SelectionArea") for name, _, start, _, b in calls if name == "SelectionArea"],
                [(start, b, "") for name, qual, start, _, b in calls
                 if name == "disabled" and qual.endswith("SelectionContainer.")])
        elif src.lang == "js":
            self._scan_selectable_jsx(src)
        elif src.lang in ("kt", "swift"):
            ranges, off = [], []
            if src.lang == "kt":
                for m in self.SELECTION_BLOCK.finditer(src.skel):
                    span = (m.end() - 1, src.group_end(m.end() - 1))
                    (ranges if m.group(1) == "SelectionContainer" else off).append((*span, "SelectionContainer"))
            else:
                ranges = [(self._view_start(src, m.start()), m.start(), ".textSelection(.enabled)")
                          for m in self.TEXT_SELECTION.finditer(src.skel)]
            self._scan_selected_texts(src, ranges, off)
        if src.lang == "swift":
            self._scan_text_views(src)
        if src.lang in ("kt", "java"):
            for m in self.TEXT_SELECTABLE_CODE.finditer(src.skel):
                names = re.findall(r"[A-Za-z_]\w*", src.chain(m.start())[-SHOWN_ARG_LIMIT:])
                if _seed_chain(names):
                    self._add_selectable(src, m.start(), "textIsSelectable", ".".join(names))

    TEXT_VIEW = re.compile(r"(\b(?:let|var)\s+)?(?<!\w)(\w+)\s*(?::\s*UITextView\b[?!]?(?:\s*=\s*(\{))?|=\s*UITextView\s*\()")
    TEXT_VIEW_OFF = re.compile(r"(?:(?<!\w)(\w+)\s*[?!]?\s*\.\s*)?(?:isSelectable|isUserInteractionEnabled)\s*=\s*false\b")
    TEXT_VIEW_SET = re.compile(r"(?<!\w)(\w+)\s*[?!]?\s*\.\s*(?:text|attributedText)\s*=(?!=)\s*")

    def _text_views(self, src: Source) -> tuple[dict[str, list[int]], set[str], set[str]]:
        """The UITextViews declared in a file (name -> positions), those of them that are not reported, and every name
        whose selection the file turns off."""
        if not hasattr(src, "_text_view_names"):
            views: dict[str, list[int]] = {}
            off = {m.group(1) for m in self.TEXT_VIEW_OFF.finditer(src.skel)}
            at = sorted(m.start() for m in self.TEXT_VIEW_OFF.finditer(src.skel))
            quiet = set(off)
            for m in self.TEXT_VIEW.finditer(src.skel) if "UITextView" in src.skel else ():
                views.setdefault(m.group(2), []).append(m.start(2))
                if m.group(3):  # `let box: UITextView = { … }()` configures the view under another name
                    k = bisect.bisect_left(at, m.end())
                    if k < len(at) and at[k] < src.group_end(m.end() - 1):
                        quiet.add(m.group(2))
                elif not m.group(1) and at:
                    quiet.add(m.group(2))  # a parameter: the view was made, and may have been configured, elsewhere
            src._text_view_names = views, quiet, off
        return src._text_view_names

    def _shared_text_views(self) -> dict[str, list[tuple[str, bool]]]:
        """name -> (type, reported) of the UITextView properties that code in other files can use."""
        if not hasattr(self, "_shared_views"):
            self._shared_views: dict[str, list[tuple[str, bool]]] = {}
            for src in self.sources:
                if src.lang != "swift":
                    continue
                views, quiet, _ = self._text_views(src)
                for name, places in views.items():
                    for pos in places:
                        if (body := self._member_body(src, pos)) and src.type_scope(pos) and \
                                not self.HIDDEN_DECL.search(src.line_before(pos)):
                            self._shared_views.setdefault(name, []).append((body[2], name not in quiet))
        return self._shared_views

    def _view_elsewhere(self, src: Source, pos: int, name: str) -> bool:
        """Whether `name` at pos is a property that this type has from another file (an extension or a superclass) and
        that is a UITextView whose selection stays on."""
        if not (known := self._shared_text_views().get(name)):
            return False
        if owner := self._member_owner(src, pos):
            types = self._hierarchy("swift", kind) if (kind := self._view_type(src, owner)) else None
            fits = [reported for holder, reported in known if holder in (types or ())]
            return bool(fits) and all(fits)
        if owner is None:
            return False
        own = src.__dict__.setdefault("_own_names", {})  # whether this file has something of its own under the name
        if name not in own:
            own[name] = re.search(r"(?<![\w.])" + name + r"\s*:(?!:)|\b(?:let|var)\s+" + name + r"\b", src.skel)
        if own[name]:
            return False
        if not (body := self._member_body(src, pos)) or not (types := self._hierarchy("swift", body[2])):
            return False
        fits = [reported for owner, reported in known if owner in types]
        return bool(fits) and all(fits)

    MEMBER_OWNER = re.compile(r"(?<![\w.)\]?!])(?:self\s*[?!]?\s*\.\s*)?([A-Za-z_]\w*)\s*"
                              r"(\[[^\[\]\n]{1,60}\])?\s*[?!]?\s*\.$")

    def _member_owner(self, src: Source, pos: int) -> str | None:
        """What the name at pos is a member of: "" for this object, a variable (`cell`, `self.cell`), `cells[]` for an
        element of one, None for anything longer."""
        before = src.skel[max(0, pos - 120):pos].rstrip()
        if not before.endswith("."):
            return ""
        m = self.MEMBER_OWNER.search(before)
        if not m or m.group(1) == "self" and m.group(2):
            return None
        return "" if m.group(1) == "self" else m.group(1) + ("[]" if m.group(2) else "")

    def _view_type(self, src: Source, owner: str) -> str | None:
        """The type of a variable, also from a cast: `let cell = table.dequeue(…) as! WordCell`."""
        cache = src.__dict__.setdefault("_cast_types", {})
        if owner not in cache and owner.endswith("[]"):
            name = re.escape(owner[:-2])
            kinds = {a or b or c for a, b, c in re.findall(
                rf"(?<![\w.]){name}\s*(?::\s*(?:\[\s*(?:\w+\s*:\s*)?([A-Z]\w*)\s*\]|Array\s*<\s*([A-Z]\w*)\s*>)"
                rf"|=\s*\[\s*(?:\w+\s*:\s*)?([A-Z]\w*)\s*\]\s*\()", src.skel)}
            cache[owner] = kinds.pop() if len(kinds) == 1 else None
        if owner not in cache:
            casts = set(re.findall(rf"(?<![\w.]){re.escape(owner)}\s*=[^=;\n{{}}]{{1,300}}\bas\s*[?!]\s*([A-Z]\w*)", src.skel))
            cache[owner] = casts.pop() if len(casts) == 1 else None if casts else self._type_of(src, owner)
        return cache[owner]

    def _outlets(self) -> dict[tuple[str, str], list[ET.Element]]:
        """(class, outlet) -> the views that storyboards and .xib files connect to it."""
        if not hasattr(self, "_outlet_cache"):
            self._outlet_cache: dict[tuple[str, str], list[ET.Element]] = {}
            for path in self.storyboards:
                if (root := self._ios_scene(path)) is None:
                    continue
                views = {el.get("id"): el for el in root.iter() if el.get("id")}
                for el in root.iter():
                    for outlet in el.iterfind("connections/outlet") if el.get("customClass") else ():
                        if (view := views.get(outlet.get("destination"))) is not None:
                            self._outlet_cache.setdefault((el.get("customClass"), outlet.get("property")), []).append(view)
        return self._outlet_cache

    def _ios_scene(self, path: str) -> ET.Element | None:
        """The root of a storyboard or .xib file, None for one of a Mac app."""
        root = self._xml_root(path)
        return None if root is None or root.get("targetRuntime", "").startswith("MacOSX") else root

    def _scene_off(self, src: Source, pos: int, name: str) -> bool:
        """Whether the text view `name` at pos is an outlet whose selection every storyboard turns off."""
        if not self.storyboards or (owner := self._member_owner(src, pos)) is None:
            return False
        if owner:
            kind = self._view_type(src, owner)
        else:
            kind = body[2] if (body := self._member_body(src, pos)) else None
        types = kind and (self._hierarchy("swift", kind) or {kind})
        views = [v for t in types or () for v in self._outlets().get((t, name), ())]
        return bool(views) and all("NO" in (v.get("selectable"), v.get("userInteractionEnabled")) for v in views)

    def _scan_text_views(self, src: Source) -> None:
        """`textView.text = mnemonic`: a UITextView can be selected and copied from unless the app turns that off."""
        views, quiet, _ = self._text_views(src)
        for m in self.TEXT_VIEW_SET.finditer(src.skel):
            name = m.group(1)
            if name in quiet or not (hit := self._shown(src, m.end(), self._expr_end(src, m.end()))):
                continue
            if (name in views or self._view_elsewhere(src, m.start(1), name)) and \
                    not self._scene_off(src, m.start(1), name):
                self._add_selectable(src, m.start(), "UITextView", hit)

    def _scan_selected_texts(self, src: Source, ranges: list, off: list) -> None:
        """The `Text(…)` calls inside selectable ranges, each judged once."""
        if not ranges:
            return
        texts = [c for c in src.calls() if c[0] in ("Text", "BasicText") or c[0] == "rich" and c[1].endswith("Text.")
                 and not c[1].endswith("SelectableText.")]
        starts = [c[2] for c in texts]
        off_starts, off_ends = [], []  # the outermost DisableSelection blocks, in order
        for a, b, _ in sorted(off):
            if not off_ends or a >= off_ends[-1]:
                off_starts.append(a)
                off_ends.append(b)
        judged = 0
        for a, b, what in sorted(ranges):
            i = max(judged, bisect.bisect_left(starts, a))
            while i < len(texts) and starts[i] < b:
                _, _, start, x, y = texts[i]
                i += 1
                k = bisect.bisect_right(off_starts, start)
                if (not k or start >= off_ends[k - 1]) and (hit := self._shown_arg(src, x, y)):
                    self._add_selectable(src, start, what, hit)
            judged = max(judged, i)

    @staticmethod
    def _view_start(src: Source, pos: int) -> int:
        """Where the SwiftUI view that the modifier at pos belongs to starts."""
        skel, k, low = src.skel, pos, max(0, pos - 4000)

        def back(k: int) -> int:
            while k > low and skel[k - 1].isspace():
                k -= 1
            return k

        for _ in range(60):
            k = back(k)
            if k <= low:
                break
            if skel[k - 1] in ")]}":
                if k - 1 not in src._opens:
                    break
                k = src._opens[k - 1]
                continue
            j = k
            while j > low and (skel[j - 1].isalnum() or skel[j - 1] == "_"):
                j -= 1
            if j == k:
                break
            k = back(j)
            if k <= low or skel[k - 1] != ".":
                return j
            k -= 1
        return k

    def _scan_selectable_jsx(self, src: Source) -> None:
        """`<Text selectable>{mnemonic}</Text>`."""
        judged = 0
        for m in re.finditer(r"<Text\b", src.skel):
            if m.start() < judged:
                continue
            i, limit = m.end(), min(len(src.skel), m.end() + CALL_SCAN_LIMIT)
            while i < limit and src.skel[i] != ">":
                i = src.group_end(i) if src.skel[i] == "{" else i + 1
            if i >= limit or src.skel[i - 1] == "/" or not re.search(
                    r"\sselectable(?:\s*=\s*\{\s*true\s*\}|(?=[\s/]|$)(?!\s*=))", src.skel[m.end():i]):
                continue
            end, depth = min(len(src.skel), i + 4000), 1
            for tag in self.JSX_TEXT.finditer(src.skel, i + 1, end):
                depth += -1 if tag.group(0).startswith("</") else 1
                if not depth:
                    end = tag.start()
                    break
            judged, k = end, src.skel.find("{", i + 1, end)
            while k >= 0:
                close = src.group_end(k)
                if hit := self._shown(src, k + 1, min(close - 1, end)):
                    self._add_selectable(src, m.start(), "<Text selectable>", hit)
                    break
                k = src.skel.find("{", min(close, k + SHOWN_ARG_LIMIT), end)

    WRAPPED_VAR = re.compile(r"\)\s*(?:(?:private|fileprivate|internal|package|public)(?:\(set\))?\s+)*var\s+(\w+)")

    def _wrapped_secret(self, src: Source, name: str, args: str, b: int) -> tuple[str, str] | None:
        """(name, what it holds) if the key or the property of `@AppStorage("pin") var pin` is the PIN or a seed."""
        if name not in ("AppStorage", "SceneStorage"):
            return None
        key, var = self.KEY_LITERAL.match(args.strip()), self.WRAPPED_VAR.match(src.skel, b)
        for n in (var.group(1) if var else "", re.sub(r"\W+", "_", key.group(2)) if key else ""):
            kind = self._secret_kind(n)
            if kind and not kind[1] and not set(words(n)) & self.KEY_NOT_SECRET:
                return n, kind[0]
        return None

    def _unless_secret(self, src: Source, w: str | None, a: int, b: int) -> str | None:
        """An ambiguous word must not turn the error for a stored or logged PIN (`emergencyPin`) into a warning."""
        if w and AMBIGUOUS_WORD.fullmatch(w) and (hit := self._secret_hit(src, a, b)) and not hit[2]:
            return None
        return w

    # A stream or file handle: `file.outputStream().use { it.write(seed) }`, `final sink = file.openWrite()`.
    WRITER = r"\b(?:openFileOutput|outputStream|bufferedWriter|openWrite|startWrite)\s*\("

    def _check_file_write(self, src: Source, name: str, qual: str, chain: str, full: str, start: int, a: int,
                          b: int) -> None:
        """The PIN, the seed or the device secret written to a plain file."""
        args, names = src.skel[a:b], None
        receiver = None
        if name == "write" and src.lang == "swift" and re.match(r"\s*(?:to|toFile)\s*:", args):
            names = [n for n in re.findall(r"[A-Za-z_]\w*", qual) if n not in ("self", "this")][:1]
            receiver = qual
        elif name == "write" and src.lang in ("dart", "kt", "java") and chain:
            var = re.fullmatch(r"(\w+)[?!]?\.\s*", chain)
            if not var or not (re.search(self.WRITER + r"[^{}]*\)\s*\.\s*use\s*\{[^{}]*$", src.line_before(start))
                               if var.group(1) == "it" else
                               re.search(r"\b" + var.group(1) + r"\s*=[^;\n]*" + self.WRITER, src.skel)):
                return
        elif src.lang == "js" and name not in self.FLOW_WRITES:
            if name != "writeAsStringAsync" and not (
                    name in ("writeFile", "appendFile") and self.FILE_CHAINS[name].search(chain)):
                return
        elif name not in self.FLOW_WRITES and not (src.lang == "swift" and (
                name == "createFile" and "contents" in args or name == "write" and "contentsOf" in args)):
            return
        hit = self._secret_hit(src, a, b, names=names, plain=True)
        if not hit and receiver and (n := self._bare_secret(src, a, b, [receiver])):
            hit = n, "what may be a wallet secret (only its name says so)", "warning"
        if hit:
            self.add_at("storage-key", src, start, f"{full}(…) writes '{hit[0]}', which holds {hit[1]}, to a plain file",
                        severity=hit[2])

    CONST_RE = re.compile(r"\b(?:const\s+val|val|const|final|let|static\s+(?:const|final)\s+\w*|var)\s+"
                          r"([A-Za-z_]\w*)\s*(?::\s*[\w?]+\s*)?=\s*(['\"])((?:(?!\2)[^\\\n$]|\\.)*)\2")

    JS_KEY = re.compile(r"(?<!\w)([A-Z][A-Z0-9_]+)\s*:\s*(['\"`])([^'\"`\n]*)\2")

    def _constants(self) -> dict[str, list[str]]:
        """String constants defined anywhere in the sources (`const val REAL_DIR = "r"`), by name."""
        if not hasattr(self, "_const_cache"):
            consts: dict[str, list[str]] = {}
            for src in self.sources:
                for m in self.CONST_RE.finditer(src.code):
                    consts.setdefault(m.group(1), []).append(m.group(3))
                # `const KEYS = { MODE: 'duress_enabled' }`
                for m in self.JS_KEY.finditer(src.code) if src.lang == "js" else ():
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
    # Names looked at for one call, call sites kept per function name and calls per file inspected for declarations.
    # Reaching one of these is a `not-scanned` warning.
    FLOW_VISITS = 2000
    FLOW_SITES = 2000
    FLOW_DECLS = 50000
    # An escaped quote opens nothing; without the lookbehind a long run of `\"` takes quadratic time.
    STRING_LIT = re.compile(r"""(?<!\\)(['"`])((?:(?!\1)[^\\\n]|\\.)*)\1""")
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
                self._limit(src, f"More than {self.FLOW_DECLS} calls", start)
                break
            if name in self.CONTROL:
                continue
            prefix = src.line_before(start)[-160:].replace(", ", ",")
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
                body = (m.start(1), src.group_end(m.start(1)))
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
        """The innermost function or constructor whose body holds pos."""
        if not hasattr(src, "_body_cache"):
            bodies = sorted((d["body"][0], d["body"][1], i) for i, d in enumerate(self._decls(src)) if d["body"])
            # For each body the one around it, found with a stack of the bodies still open.
            parents, stack = [], []
            for k, (start, _end, _i) in enumerate(bodies):
                while stack and bodies[stack[-1]][1] <= start:
                    stack.pop()
                parents.append(stack[-1] if stack else -1)
                stack.append(k)
            src._body_cache = bodies, parents
        bodies, parents = src._body_cache
        k = bisect.bisect_right(bodies, (pos, len(src.skel) + 1, 0)) - 1
        while k >= 0:
            if pos < bodies[k][1]:
                return self._decls(src)[bodies[k][2]]
            k = parents[k]
        return None

    def _ctor_scope(self, src: Source, d: dict) -> tuple[int, int, str] | None:
        """(start, end, class name) of the class a constructor belongs to."""
        if src.lang == "kt":
            m = re.match(r"\)[^{};]*\{", src.skel[d["close"]:d["close"] + 400])
            end = src.group_end(d["close"] + m.end() - 1) if m else d["close"]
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
                    if start in skip:
                        continue
                    sites = index.setdefault(n, [])
                    if len(sites) <= self.FLOW_SITES:
                        sites.append((s, a, b))
            self._site_index = index
        family = self.FAMILIES.get(lang)
        if len(found := self._site_index.get(name, [])) > self.FLOW_SITES:
            self._limit(found[-1][0], f"More than {self.FLOW_SITES} calls of {name}()")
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

    @staticmethod
    def _around(src: Source, name: str, pattern: str):
        """Matches of a pattern that hold the word `name`, looked for only around the places where it stands."""
        rx, done = re.compile(pattern), 0
        for pos in src.positions(name):
            if pos < done:
                continue
            for m in rx.finditer(src.skel, max(done, pos - 300), pos + len(name) + 400):
                if m.start() <= pos < m.end():
                    done = m.end()
                    yield m
                    break
                if m.start() > pos:
                    break

    @staticmethod
    def _lines_with(src: Source, name: str, pattern: str):
        """Matches of a pattern that starts at a line start, tried only on lines that hold the word `name`."""
        rx, last = re.compile(pattern), -1
        for pos in src.positions(name):
            start = src.skel.rfind("\n", 0, pos) + 1
            if start != last and (m := rx.match(src.skel, start)):
                yield m
            last = start

    def _flow_local(self, src: Source, name: str, body: tuple[int, int, str] | None) -> list:
        """What the name stands for in this file: its variable or function, or the assignments to a field of the
        class `body`."""
        out: list[tuple[Source, str, int, int]] = []
        n = re.escape(name)
        if not src.positions(name):
            return out
        declared = sum(1 for _ in self._around(src, name, self.VAR_DEF + n + r"\b(?!\s*\()")) + sum(
            1 for d in self._decls(src) if d["kind"] == "fn" and d["name"] == name)
        if declared <= 1 and (value := self._definition(src, name)) and value.strip():
            out.append((src, value, max(src.code.find(value), 0), 0))
        # A field is declared directly in the class body around the use; its assignments are in that body too.
        lo, hi = (body[0], body[1]) if body else (0, len(src.skel))
        if any(lo <= m.start() < hi and src.type_scope(m.start())
               for m in self._lines_with(src, name, self.FIELD_DECL % n)):
            for m in self._around(src, name, rf"(?:\b(?:this|self)\s*\.\s*|(?<![\w.])){n}\s*(?:\?\?)?=(?![=>])\s*"):
                text = src.code[m.end():self._expr_end(src, m.end())]
                if lo <= m.start() < hi and text.strip() and all(text != o[1] for o in out) and len(out) < 8:
                    out.append((src, text, m.end(), 0))
        return out

    HIDDEN_DECL = re.compile(r"\b(?:private|fileprivate)\b")

    def _flow_elsewhere(self, src: Source, name: str, owner: str | None,
                        pos: int = 0) -> list[tuple[Source, str, int, int]]:
        """The one definition of `name` that another file of the same language family offers here: a top-level one for
        a bare name, a member of the type `owner` names or has in this file otherwise. Nothing if two would fit."""
        if src.lang == "js":
            return self._flow_import(src, name, owner)
        family = self.FAMILIES.get(src.lang)
        if family is None or name in self.MEMBER_SKIP or owner == "" or self._definition(src, name) is not None:
            return []
        if (family, name) not in self._flow_shared:
            found: list[tuple[Source, str, int, str | None]] = []
            for other in self.sources:
                if self.FAMILIES.get(other.lang) != family or not (value := self._definition(other, name, members=True)):
                    continue
                for p in other.positions(name):
                    at = other.code.find(value, p + len(name))
                    if at < 0 or at - p > 400 or not other.type_scope(p):
                        continue
                    if not self.HIDDEN_DECL.search(other.line_before(p)) and not (other.lang == "dart" and name[0] == "_"):
                        body = self._type_body(other, p)
                        # Overloads: the scan cannot tell which one is called.
                        same = sum(1 for d in self._decls(other) if d["kind"] == "fn" and d["name"] == name
                                   and self._type_body(other, d["start"]) == body)
                        if same <= 1:
                            found.append((other, value, at, body[2] if body else None))
                    break
            self._flow_shared[family, name] = found
        found = [f for f in self._flow_shared[family, name] if f[0] is not src]
        if owner is None:
            body = self._member_body(src, pos)
            inherited = self._hierarchy_members(src, body[2], name) if body else []
            fits = [f for f in found if f[3] is None]
            if not fits and not inherited or self._bound_here(src, name):
                return []
            if inherited:  # a member the class inherits, or an extension of it, comes before a top-level name
                top = [f for f in fits if not self._member_body(f[0], f[2])]
                return self._follow_member(inherited) if not top else []
        else:
            fits = [f for f in found if f[3] and (f[3] == owner or self._has_type(src, owner, f[3]))]
            if not fits and (kind := self._type_of(src, owner)):
                return self._follow_member(self._hierarchy_members(src, kind, name))
        return [(s, value, at, 0) for s, value, at, _ in fits] if len(fits) == 1 else []

    @staticmethod
    def _follow_member(found: list) -> list[tuple[Source, str, int, int]]:
        """The only declaration that fits, if it has a value; several (an override, overloads) are not followed."""
        return [(found[0][0], found[0][1], found[0][2], 0)] if len(found) == 1 and found[0][1] else []

    # ---- the types of the sources: what a class inherits and which type an extension adds to
    TYPE_KEYWORD = re.compile(r"(?<![\w.:$])(class|interface|object|protocol|mixin|enum|struct|actor|extension)\b")
    NOT_A_TYPE = {"class", "func", "var", "let", "fun", "val", "mixin", "extends", "implements", "with", "where"}
    TYPE_HEADER = 400   # characters of a type's header that are read
    TYPES_FOLLOWED = 24  # types of one hierarchy

    def _header(self, src: Source, i: int) -> tuple[str, int | None]:
        """The type header from i up to its body (its `{`, or None for a type without one), without the brackets."""
        skel, out, depth = src.skel, [], 0
        for j in range(i, min(len(skel), i + self.TYPE_HEADER)):
            c = skel[j]
            if c in "(<":
                depth += 1
            elif c in ")>" and depth:
                depth -= 1
            elif depth:
                continue
            elif c == "{":
                return "".join(out), j
            elif c in ";}=":
                break
            elif c == "\n" and "".join(out[-40:]).rstrip()[-1:] not in (",", ":") and \
                    not re.match(r"\s{0,40}(?:[:,{]|(?:extends|implements|with|where)\b)", skel[j + 1:j + 60]):
                break
            else:
                out.append(c)
        return "".join(out), None

    def _file_types(self, src: Source) -> list[tuple[str, str, list[str], int | None]]:
        """(keyword, type, supertypes, body) of the type declarations in a file. For an extension the type is the one
        it extends."""
        if not hasattr(src, "_types"):
            out = []
            for m in self.TYPE_KEYWORD.finditer(src.skel):
                named = re.compile(r"[ \t]+([A-Za-z_]\w*)").match(src.skel, m.end())
                if not named or named.group(1) in self.NOT_A_TYPE:
                    continue
                keyword, name = m.group(1), named.group(1)
                head, brace = self._header(src, named.end())
                supers: list[str] = []
                if keyword == "extension" and src.lang == "dart":
                    target = re.search(r"(?:^|\s)on\s+([A-Za-z_]\w*)", " on" + head if name == "on" else head)
                    if not target:
                        continue
                    name = target.group(1)
                elif src.lang in ("kt", "swift"):
                    after = head.partition(":")[2].split(" where ")[0]
                    supers = [w.group(1) for part in after.split(",")
                              if (w := re.match(r"\s*(?:[A-Za-z_]\w*\s*\.\s*)*([A-Za-z_]\w*)", part))]
                elif clause := re.search(r"(?<!\w)(?:extends|implements|with|on)(?!\w)", head):
                    supers = [w for w in re.findall(r"[A-Za-z_]\w*", head[clause.end():]) if w not in self.NOT_A_TYPE
                              and w != "on"]
                out.append((keyword, name, supers, brace))
            src._types = out
        return src._types

    def _member_body(self, src: Source, pos: int) -> tuple[int, int, str] | None:
        """(open, end, type) of the innermost type body around pos: the type whose members stand there."""
        if not hasattr(src, "_member_bodies"):
            bodies = sorted((brace, src.group_end(brace), name)
                            for _k, name, _s, brace in self._file_types(src) if brace is not None)
            parents, stack = [], []
            for k, (start, _end, _n) in enumerate(bodies):
                while stack and bodies[stack[-1]][1] <= start:
                    stack.pop()
                parents.append(stack[-1] if stack else -1)
                stack.append(k)
            src._member_bodies = bodies, parents
        bodies, parents = src._member_bodies
        k = bisect.bisect_right(bodies, (pos, len(src.skel) + 1, "")) - 1
        while k >= 0 and pos >= bodies[k][1]:
            k = parents[k]
        return bodies[k] if k >= 0 else None

    def _types_of(self, family: str) -> dict[str, list]:
        """name -> [declarations of the type, supertypes], over the files of a language family."""
        if not hasattr(self, "_type_index"):
            self._type_index: dict[str, dict[str, list]] = {}
        if family not in self._type_index:
            index: dict[str, list] = {}
            for src in self.sources:
                if self.FAMILIES.get(src.lang) == family:
                    for keyword, name, supers, _brace in self._file_types(src):
                        entry = index.setdefault(name, [0, set()])
                        entry[0] += keyword != "extension"
                        entry[1].update(supers)
            self._type_index[family] = index
        return self._type_index[family]

    def _hierarchy(self, family: str, name: str) -> set[str] | None:
        """The type and everything it inherits from. None if the sources do not declare it exactly once, or one of
        its supertypes more than once; a supertype from a library has no members to search."""
        types = self._types_of(family)
        if types.get(name, (0,))[0] != 1:
            return None
        seen, queue = {name}, [name]
        while queue:
            count, supers = types.get(queue.pop(), (0, ()))
            if count > 1:
                return None
            for s in supers:
                if s not in seen:
                    if len(seen) >= self.TYPES_FOLLOWED:
                        return None
                    seen.add(s)
                    queue.append(s)
        return seen

    def _declaration(self, src: Source, pos: int, name: str) -> tuple[bool, str | None]:
        """(whether the name at pos is declared there, the receiver if that is a Kotlin extension)."""
        before = src.line_before(pos)
        if src.lang == "kt" and (m := re.search(r"\b(?:fun\s+(?:<[^<>]*>\s*)?|va[lr]\s+)([A-Za-z_]\w*)"
                                                r"(?:<[^<>]*>)?\??\.$", before)):
            return True, m.group(1)
        # A keyword or a type stands before a declared name.
        word = re.search(r"(?<![\w>\]?])([\w>\]?]+)\s+$", before[-80:])
        return bool(word) and not word.group(1).endswith(("=>", "->")) and word.group(1) not in self.DECL_NOT_TYPE, None

    def _declared_value(self, src: Source, pos: int, name: str) -> str | None:
        """What the declaration at pos gives: the value of a variable or property, or what a function returns."""
        i = pos + len(name)
        rest = src.skel[i:i + 300]
        if m := re.match(r"\s*(?:<[^<>]*>\s*)?\(", rest):
            close = src.group_end(i + m.end() - 1)
            m = re.match(r"\s*(?:async\s*)?(?:throws\s*)?(?:(?::|->)\s*[\w<>?.]+\s*)?(?:throws\s*)?(?:async\s*)?"
                         r"(=>|=(?![=])|\{)\s*", src.skel[close:close + 300])
            base = close
        else:
            m = re.match(r"\s*(?::\s*[\w<>?.\[\]]+\s*)?(?:get\s*\(\s*\)\s*)?(=>|=(?![=])|\{)\s*", rest)
            base = i
        if not m:
            return None
        if m.group(1) == "{":
            value = self._body_value(src, base + m.start(1))
        else:
            value = src.code[base + m.end():self._expr_end(src, base + m.end())]
        return value if value and value.strip() else None

    def _hierarchy_members(self, src: Source, kind: str, name: str) -> list[tuple[Source, str | None, int]]:
        """Every declaration of `name` that the type `kind` has: its own, inherited ones and extensions, as seen
        from src. Empty if the type cannot be resolved."""
        family = self.FAMILIES[src.lang]
        if name in self.MEMBER_SKIP or not (types := self._hierarchy(family, kind)):
            return []
        if not hasattr(self, "_member_decls"):
            self._member_decls: dict[tuple[str, str], list] = {}
        if (family, name) not in self._member_decls:
            found = []
            for other in self.sources:
                if self.FAMILIES.get(other.lang) != family:
                    continue
                for p in other.positions(name):
                    declared, receiver = self._declaration(other, p, name)
                    if not declared:
                        continue
                    if receiver is None:
                        body = self._member_body(other, p)
                        if not body or not other.type_scope(p):
                            continue
                        receiver = body[2]
                    hidden = self.HIDDEN_DECL.search(other.line_before(p)) is not None \
                        or other.lang == "dart" and name[0] == "_"
                    found.append((other, p, receiver, hidden))
            self._member_decls[family, name] = found
        fits = [(s, p) for s, p, receiver, hidden in self._member_decls[family, name]
                if receiver in types and (s is src or not hidden)]
        if len(fits) != 1:  # only the one that may be followed is read
            return [(s, None, p) for s, p in fits]
        return [(fits[0][0], self._declared_value(*fits[0], name), fits[0][1])]

    def _type_of(self, src: Source, owner: str) -> str | None:
        """The type of `owner`: the one this file declares it with or makes it with, or `owner` itself when it is a
        type. None if there are several."""
        if not owner:
            return None
        cache = src.__dict__.setdefault("_kinds", {})
        if owner not in cache:
            cache[owner] = self._find_type(src, owner)
        return cache[owner]

    def _find_type(self, src: Source, owner: str) -> str | None:
        n = re.escape(owner)
        kinds = set()
        for m in self._around(src, owner, rf"(?<![\w.]){n}\s*:\s*([A-Z]\w*)|(?<![\w.]){n}\s*(?::[^=\n]{{0,60}})?=\s*"
                                          rf"(?:new\s+|const\s+)?([A-Z]\w*)\s*\(|\b([A-Z]\w*)\??\s+{n}\b"):
            kinds.add(m.group(1) or m.group(2) or m.group(3))
        if not kinds and owner in self._types_of(self.FAMILIES[src.lang]):
            return owner
        return kinds.pop() if len(kinds) == 1 else None

    # ---- a JS/TS helper in another file: an exported top-level definition that this file imports by name
    JS_IMPORT = re.compile(r"""(?m)^[ \t]*import\s+(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^{}]*)\}\s*from\s*(['"])(\.[^'"\n]*)\2""")
    JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

    def _imports(self, src: Source) -> dict[str, list[tuple[str, str]]]:
        """Local name -> [(exported name, relative module)] of the named imports of a file."""
        if not hasattr(src, "_imported"):
            out: dict[str, list[tuple[str, str]]] = {}
            for m in self.JS_IMPORT.finditer(src.code):
                if not src.skel[m.start():m.start(1)].lstrip().startswith("import"):
                    continue
                for item in m.group(1).split(","):
                    if got := re.fullmatch(r"\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*", item):
                        out.setdefault(got.group(2) or got.group(1), []).append((got.group(1), m.group(3)))
            src._imported = out
        return src._imported

    def _module(self, src: Source, spec: str) -> Source | None:
        """The one scanned file a relative import names."""
        if not hasattr(self, "_by_path"):
            self._by_path = {os.path.normpath(s.path): s for s in self.sources if s.lang == "js"}
        base = os.path.normpath(os.path.join(os.path.dirname(src.path), spec))
        stem = base[:-3] if base.endswith(".js") else base  # TypeScript imports `./x.js` for x.ts
        names = [base, *(stem + e for e in self.JS_SUFFIXES),
                 *(os.path.join(base, "index" + e) for e in self.JS_SUFFIXES)]
        found = {p: self._by_path[p] for p in names if p in self._by_path}
        return next(iter(found.values())) if len(found) == 1 else None

    def _exported(self, src: Source, name: str) -> tuple[str, int] | None:
        """(value, position) of the only top-level definition of `name` that a module exports."""
        n = re.escape(name)
        listed = any(re.search(rf"(?<![\w$])(?<!\bas ){n}(?![\w$])(?!\s+as\b)", m.group(1))
                     for m in re.finditer(r"(?m)^[ \t]*export\s*\{([^{}]*)\}(?!\s*from\b)", src.skel))
        found = []
        for p in src.positions(name)[:self.SECRET_USES]:
            head = re.search(r"(?:^|[;}])[ \t]*(export[ \t]+(?:default[ \t]+)?)?(?:(?:async[ \t]+)?function\b(?:[ \t]*\*)?|"
                             r"const|let|var)[ \t]*$", src.line_before(p))
            if head and src.type_scope(p) and not self._member_body(src, p):
                found.append((p, head.group(1) is not None or listed, "function" in head.group(0)))
        if len(found) != 1 or not found[0][1] or self._varies(src, name, members=True):
            return None
        p, _exported, function = found[0]
        i = p + len(name)
        if function:
            m = re.compile(r"\s*(?:<[^<>()]*>\s*)?\(").match(src.skel, i)
            if not m:
                return None
            close = src.group_end(m.end() - 1)
            m = re.compile(r"\s*(?::\s*[\w<>\[\] |.]+?)?\s*\{").match(src.skel, close, close + 200)
            value = self._body_value(src, m.end() - 1) if m else None
            return (value, src.code.find(value, close)) if value else None
        m = re.compile(r"\s*(?::[^=\n]{0,80})?=(?![=>])\s*").match(src.skel, i)
        if not m:
            return None
        start, end = m.end(), self._expr_end(src, m.end())
        if arrow := re.compile(r"(?:async\s+)?(?:\([^()]*\)|[A-Za-z_]\w*)\s*(?::\s*[\w<>\[\] |.]{1,80}?)?\s*=>\s*") \
                .match(src.skel, start, end):
            start = arrow.end()
            if src.skel[start:start + 1] == "{":  # only what it returns, not every word of its body
                value = self._body_value(src, start)
                return (value, src.code.find(value, start)) if value else None
        value = src.code[start:end]
        return (value, start) if value.strip() else None

    def _shadowed(self, src: Source, name: str) -> bool:
        """Whether this JS file may bind `name` itself: a declaration, or a parameter of a function."""
        n = re.escape(name)
        if len(src.positions(name)) > self.SECRET_USES or any(self._around(
                src, name, rf"\b(?:const|let|var|function|class|catch)\b[^=;\n(]{{0,80}}(?<![\w$]){n}(?![\w$])|"
                           rf"\b(?:const|let|var)\s+[\[{{][^=;]{{0,200}}(?<![\w$]){n}(?![\w$])|"
                           rf"(?<![\w$.]){n}\s*=>|\bcatch\s*\(\s*{n}\b")):
            return True
        for p in src.positions(name):
            # The `(` this place is an argument or parameter of, looked for a little way back.
            depth = 0
            for i in range(p - 1, max(-1, p - 300), -1):
                c = src.skel[i]
                if c == ")":
                    depth += 1
                elif c == "(":
                    if depth == 0:
                        tail = src.skel[src.group_end(i):src.group_end(i) + 100]
                        if re.match(r"\s*(?::\s*[\w<>\[\] |.]+?)?\s*(?:=>|\{)", tail):
                            return True
                        break
                    depth -= 1
        return False

    def _flow_import(self, src: Source, name: str, owner: str | None) -> list[tuple[Source, str, int, int]]:
        """The exported definition behind a bare name that a JS/TS file imports from another file of the app."""
        cache = src.__dict__.setdefault("_followed_imports", {})
        if owner is None and name not in cache:
            cache[name] = self._find_import(src, name)
        return cache[name] if owner is None else []

    def _find_import(self, src: Source, name: str) -> list[tuple[Source, str, int, int]]:
        imports = self._imports(src).get(name, [])
        if len(imports) != 1 or self._shadowed(src, name):
            return []
        exported, spec = imports[0]
        other = self._module(src, spec)
        if other is None or other is src or not (got := self._exported(other, exported)):
            return []
        return [(other, got[0], max(got[1], 0), 0)]

    def _bound_here(self, src: Source, name: str) -> bool:
        """A name bound in this file in a way _definition does not read: a loop, closure or pattern variable."""
        cache = src.__dict__.setdefault("_bound", {})
        if name not in cache:
            n = re.escape(name)
            bound = rf"(?<![\w.]){n}\s*(?:->|,[^()\n]{{0,80}}->|:|in\b)|\b(?:final|va[lr]|let|const|catch|for)\b[^=;\n]{{0,80}}\b{n}\b"
            cache[name] = any(self._around(src, name, bound))
        return cache[name]

    def _has_type(self, src: Source, name: str, type_name: str) -> bool:
        """Whether this file declares `name` with that type or makes it with that constructor."""
        n, t = re.escape(name), re.escape(type_name)
        return any(self._around(src, name, rf"(?<![\w.]){n}\s*(?::\s*{t}\b|(?::[^=\n]{{0,60}})?=\s*(?:new\s+|const\s+)?{t}\s*[(.])"
                                           rf"|\b{t}\??\s+{n}\b"))

    def _flow_resolve(self, src: Source, name: str, pos: int, phops: int,
                      owner: str | None = None) -> list[tuple[Source, str, int, int]]:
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
            src._flow_left -= 1 + len(src.positions(name)) // 10
            self._flow_cache[key] = self._flow_local(src, name, body) if src._flow_left > 0 else []
        out = list(self._flow_cache[key])
        if not hasattr(src, "_ctor_params"):
            src._ctor_params = {}
            for d in self._decls(src):
                for p in d["params"] if d["kind"] == "ctor" else ():
                    src._ctor_params.setdefault(p[1], []).append((d, self._ctor_scope(src, d)))
        for d, scope in src._ctor_params.get(name, ()):
            if scope and scope[0] <= pos < scope[1]:
                out += [(s, t, p, 1) for s, t, p in self._site_values(src, d, name, scope[2])]
        return out or self._flow_elsewhere(src, name, owner, pos)

    # `${names.file()}` in a string: the whole chain, next to the first name that INTERP takes from it.
    INTERP_CHAIN = re.compile(r"(?:\$\{|\\\()\s*([A-Za-z_][\w?!]*(?:\([\w, ]*\))?(?:\.[A-Za-z_]\w*(?:\([\w, ]*\))?)+)\s*[})]")
    FLOW_OWNER = re.compile(r"([A-Za-z_]\w*)\s*(?:\([^()]*\)\s*)?[?!]?\.\s*$")

    @classmethod
    def _flow_names(cls, text: str) -> list[tuple[str, str | None]]:
        """Names a value uses, including those interpolated into its strings, each with the name it is a member of
        (`paths` in `paths.file()`; "" if that is some other expression), or None for a bare name."""
        def interpolated(m: re.Match) -> str:
            inner = m.group(2)
            return " " + " ; ".join([a or b for a, b in cls.INTERP.findall(inner)] + cls.INTERP_CHAIN.findall(inner)) + " "

        text = cls.STRING_LIT.sub(interpolated, text)
        # Where each `(` closes, in one pass: looking for it again at every name takes cubic time on nested calls.
        closes: dict[int, int] = {}
        opens: list[int] = []
        for m in re.finditer(r"[()]", text):
            if m.group(0) == "(":
                opens.append(m.start())
            elif opens:
                closes[opens.pop()] = m.end()
        names = []
        for m in re.finditer(r"[A-Za-z_]\w*", text):
            end = m.end()
            if m.group(0) in cls.FLOW_SKIP:
                continue
            call = re.compile(r"\s*\(").match(text, end)
            if call:
                end = closes.get(call.end() - 1, len(text))
            # A name used as a receiver (`helper().name(x)`) is not the value: the member's result is.
            if re.compile(r"\s*[?!]?\.\s*[A-Za-z_]").match(text, end):
                continue
            before = text[max(0, m.start() - 120):m.start()]
            owner = None
            if before.rstrip().endswith("."):
                owner = r.group(1) if (r := cls.FLOW_OWNER.search(before)) else ""
            names.append((m.group(0), None if owner in ("this", "self") else owner))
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
        queue = [(src, n, o, a, 0, 0, n) for n, o in self._flow_names(src.code[a:b])]
        seen: set[tuple[int, str, str | None, int]] = set()
        i = 0
        while i < len(queue) and i < self.FLOW_VISITS and src._flow_left > 0:
            s, name, owner, pos, hops, phops, via = queue[i]
            i += 1
            src._flow_left -= 1
            if (id(s), name, owner, pos) in seen:
                continue
            seen.add((id(s), name, owner, pos))
            for s2, text, pos2, ph in self._flow_resolve(s, name, pos, phops, owner):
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
                    queue += [(s2, n, o, pos2, hops + 1, phops + ph, via) for n, o in self._flow_names(text)]
        if i < len(queue) or (queue and src._flow_left <= 0):
            self._limit(src, "Too many values to follow for a file name or log message", a)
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
                    "dots", "keyboard", "policy", "is", "has", "enabled", "valid", "required", "changed", "mode",
                    # Certificate pinning (`certificatePin`, `spkiPin`) and hardware pins.
                    "certificate", "cert", "spki", "tls", "ssl", "gpio"}
    FLOW_DERIVED = re.compile(r"==|!=|<=|>=|&&|\|\||\.\s*(?:length|size|count|isEmpty|isNotEmpty|isBlank|hashCode)\b")
    FLOW_MEASURE = re.compile(r"\.\s*(?:length|size|count|isEmpty|isNotEmpty|hashCode)\s*(?:\(\s*\))?\s*$")
    FLOW_INTERP = re.compile(r"\$\{([^}\n]*)\}|\$([A-Za-z_]\w*)|\\\(([^)\n]*)\)")
    FLOW_WRITES = {"writeAsString", "writeAsBytes", "writeAsStringSync", "writeAsBytesSync", "writeText", "writeBytes", "appendText", "appendBytes"}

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

    # A call that hands the value out: `getPin()`, `vault.readPin()`. `clearPin()` or `getPin(id)` says less.
    FLOW_GETTER = re.compile(r"(?:get|read|load|fetch|current)(?:_|(?=[A-Z]))")
    FLOW_NO_ARGS = re.compile(r"\s*\(\s*\)")
    FLOW_COMPARE = re.compile(r"[=!]==?|<=|>=")

    # `[pin length]`, `[pin isEqualToString:other]` and `[other isEqualToString:pin]` say less than the PIN.
    FLOW_OBJC_TEST = re.compile(r"\s+(?:length|count|hash|isEqual\w*|hasPrefix|hasSuffix)\b")
    FLOW_OBJC_EQUAL = re.compile(r"\bisEqual\w*\s*:\s*$")

    def _sink_sees(self, name: str, text: str, end: int) -> bool:
        """Whether a sink gets the value of `name`, which ends at `end` in text: not its length, and a call only when
        the name says that it returns the value."""
        rest = text[end:end + 40]
        if self.FLOW_OBJC_TEST.match(rest) or self.FLOW_OBJC_EQUAL.search(text[max(0, end - len(name) - 40):end - len(name)]):
            return False
        if rest.lstrip().startswith("("):
            call = self.FLOW_NO_ARGS.match(rest)
            if not call or not self.FLOW_GETTER.match(name):
                return False
            rest = rest[call.end():]
        return not self.FLOW_PROPERTY.match(rest)

    FLOW_PROPERTY = re.compile(r"\s*[?!]?\s*\.\s*(?:length|size|count|isEmpty|isNotEmpty|isBlank|hashCode)\b")

    def _flow_idents(self, src: Source, a: int, b: int, passing: bool, sink: bool = False) -> list[str]:
        """Names used in src[a:b], with those in string interpolations. `passing`: only names whose value can still
        be the secret, that is outside calls except the conversions in FLOW_PASS."""
        out: list[str] = []
        if sink:
            # A comparison is a boolean, so the names in it are not what the sink gets. It covers its own operand
            # (up to a comma, a `? :` or `&&`) with everything inside that operand's brackets, and nothing else.
            parent, compared, current, open_at = [-1], [False], 0, []
            seen: list[tuple[str, int]] = []
            for m in re.finditer(r"[A-Za-z_]\w*|=>|[=!]==?|<=|>=|\?\?|\?\.|\?:|&&|\|\||[(\[{)\]},;?:]", src.skel[a:b]):
                t = m.group(0)
                if t[0].isalpha() or t[0] == "_":
                    if self._sink_sees(t, src.skel, a + m.end()):
                        seen.append((t, current))
                elif self.FLOW_COMPARE.fullmatch(t):
                    compared[current] = True
                elif t in ")]}":
                    if open_at:
                        current = open_at.pop()
                elif t in "([{" or t in (",", ";", "?", ":", "&&", "||", "=>"):
                    if t in "([{":
                        open_at.append(current)
                    parent.append(current if t in "([{" else parent[current])
                    compared.append(False)
                    current = len(parent) - 1
            for i, up in enumerate(parent):  # a parent always comes before its children
                compared[i] = compared[i] or (up >= 0 and compared[up])
            out = [name for name, at in seen if not compared[at]]
        else:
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
                    out.append(t)
                prev = t
        for m in self.FLOW_INTERP.finditer(src.code[a:b]):
            inner = " ".join(g or "" for g in m.groups())
            if sink and (test := self.FLOW_COMPARE.search(inner)):
                inner = inner[test.end():].partition(" ? ")[2]  # `${a == b ? pin : ''}` still gives the PIN
            out += [n.group(0) for n in re.finditer(r"[A-Za-z_]\w*", inner)
                    if not sink or self._sink_sees(n.group(0), inner, n.end())]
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
                                              self._secret_kind(name) is None, pos,
                                              self.FLOW_MEASURE.search(src.skel[a:b]) is not None])
        # The PIN passed to unlock or openAdmin.
        pin_uses = []
        for m in self.FLOW_PIN_CALLS.finditer(src.skel):
            close = min(src.group_end(m.end() - 1), m.end() + CALL_SCAN_LIMIT)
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

    def _secret_hit(self, src: Source, a: int, b: int, names: list[str] | None = None, clipboard: bool = False,
                    skip_device: bool = False, plain: bool = False):
        """(name, what it holds, severity) for the first secret variable among the names in src[a:b], or None.
        `plain`: the sink is a plain file or preferences, where a value only called `secret` is a warning."""
        defs = self._flow(src)  # empty for languages without data flow: there the name itself decides
        found = self._flow_idents(src, a, b, passing=False, sink=True) if names is None else names
        for n in dict.fromkeys(found):
            d = self._flow_def(defs, n, a)
            kind = d[2] if d is not None and d[2] and d[4] else self._secret_kind(n)  # an alias, or the secret itself
            if d is not None and d[6]:
                continue  # `final seed = address.hashCode`
            if kind and not (clipboard and kind[1]) and not (skip_device and kind[0] == "the device secret"):
                return n, kind[0], kind[1]
        if plain and (n := self._bare_secret(src, a, b, names)):
            return n, "what may be a wallet secret (only its name says so)", "warning"
        return None

    # `secret`, `secretBytes`, `walletSecret`, `profile.secret`: in this library `Profile.secret` is the wallet's seed or
    # key material. Other words in the name (`clientSecret`, `secretName`, `isSecret`, `secretsCount`,
    # `encryptedSecret`) say it is something else.
    BARE_OWNERS = {"wallet", "profile", "vault", "account", "master"}
    BARE_SHAPES = {"bytes", "data", "hex", "base64"}
    # `client.secret`, `config.secret`: somebody else's secret.
    OTHER_OWNERS = {"client", "api", "app", "oauth", "auth", "jwt", "webhook", "config", "env", "totp", "otp"}
    # Members and calls that give the same value in another form.
    BARE_SAME = {"toList", "toString", "toByteArray", "toCharArray", "toHex", "toHexString", "toBase64", "join",
                 "copyOf", "encodeToByteArray", "base64EncodedString", "hexString", "value", "bytes", "utf8", "trim"}
    BARE_PASS = FLOW_PASS | BARE_SAME | {"base64UrlEncode", "jsonEncode", "encodeToString"}
    BARE_TOKEN = re.compile(r"[A-Za-z_]\w*|[(\[{)\]}]")
    BARE_MEMBER = re.compile(r"\s*[?!]{0,2}\s*\.\s*([A-Za-z_]\w*)(?:\s*\([^()\n]{0,40}\))?")
    BARE_PROTECTED = re.compile(r"(?i)encrypt|seal|wrap|cipher|hmac|hash|derive")

    def _bare_secret(self, src: Source, a: int, b: int, names: list[str] | None) -> str | None:
        """A name that is just `secret` whose value reaches the sink at src[a:b]: passed as it is or through
        conversions, not measured, compared, used as a label or handed to another call."""
        b = min(b, a + CALL_SCAN_LIMIT)
        if "secret" not in (src.code[a:b] if names is None else " ".join(names)).lower():
            return None
        if names is None:
            texts = [src.skel[a:b]]
            texts += [" ".join(g or "" for g in m.groups()) for m in self.FLOW_INTERP.finditer(src.code[a:b])]
        else:
            texts = [" ".join(names)]
        for text in texts:
            stack, prev = [], ""
            for m in self.BARE_TOKEN.finditer(text):
                t = m.group(0)
                if t in "([{":
                    stack.append(t == "(" and prev in self.BARE_PASS)
                elif t in ")]}":
                    if stack:
                        stack.pop()
                elif all(stack) and self._bare_use(src, text, m, a):
                    return t
                prev = t
        return None

    def _bare_use(self, src: Source, text: str, m: re.Match, pos: int) -> bool:
        if "secret" not in m.group(0).lower():
            return False
        ws = words(m.group(0))
        if ws and ws[-1] in self.BARE_SHAPES:
            ws = ws[:-1]
        if ws and ws[0] in self.BARE_OWNERS:
            ws = ws[1:]
        if ws != ["secret"]:
            return False
        before, end = text[max(0, m.start() - 80):m.start()], m.end()
        owner = re.search(r"([A-Za-z_]\w*)\s*[?!]{0,2}\.\s*$", before)
        if owner and set(words(owner.group(1))) & self.OTHER_OWNERS:
            return False
        for _ in range(4):
            member = self.BARE_MEMBER.match(text, end)
            if not member:
                break
            if member.group(1) not in self.BARE_SAME:
                return False  # `secret.length`, `secret.id`
            end = member.end()
        rest = text[end:end + 40].lstrip()
        if rest.startswith("(") or rest.startswith(("==", "!=")) or before.rstrip().endswith(("==", "!=")):
            return False
        if re.match(r"[:=](?![=:])", rest) and not re.search(r"\?[^,:?]*$", before):
            return False  # a label or a named argument, not the middle of `a ? secret : b`
        d = self._flow_def(self._flow(src), m.group(0), pos)
        if d is None:
            return True
        # `final secret = address.hashCode` is a measure, `final secret = seal(…)` is protected.
        return not d[6] and not (d[3] and self.BARE_PROTECTED.search(src.skel[d[3][0]:min(d[3][1], d[3][0] + 300)]))

    # A value that is one name, at most turned into text: `words.join(' ')`, `wallet.words.joinToString(" ")`.
    CLIP_SAME = re.compile(r"(?:await\s+)?(?:[A-Za-z_]\w*\s*(?:[?!]{1,2}\s*)?\.\s*){0,4}?([A-Za-z_]\w*)"
                           r"(?:\s*(?:[?!]{1,2}\s*)?\.\s*(?:join|joinToString|joined|toString|trim|trimmed|toList|toUpperCase|"
                           r"toLowerCase|uppercase|lowercase)\b\s*(?:\([^()]*\))?){0,6}[\s;?!]*")

    def _clipboard_source(self, src: Source, name: str, pos: int, secret: set[str], depth: int = 0) -> str | None:
        """The secret word in the name that the variable `name`, as it is at `pos`, got its text from."""
        value = self._definition_at(src, name, pos)
        m = self.CLIP_SAME.fullmatch(value.strip()) if value and len(value) < 400 else None
        if not m or m.group(1) == name:
            return None
        if set(words(re.sub(self.ANY_STRING, " ", value))) & CLIP_PUBLIC_WORDS:
            return None
        hit = sorted(set(words(m.group(1))) & secret)
        if hit:
            return hit[0]
        return self._clipboard_source(src, m.group(1), pos, secret, depth + 1) if depth < 2 else None

    def _clipboard_secret(self, src: Source, args: str, pos: int, secret: set[str] = CLIP_SECRET_WORDS) -> str | None:
        args = re.sub(r"\b(newPlainText\s*\()[^,()]*,", r"\1", args)  # its first argument is a label
        w = seed_like(args)
        if w:
            return w
        # Only what is evaluated: string interpolation counts, the text of plain literals does not.
        evaluated = re.sub(r"(?<!\\)(['\"`])(?:(?!\1)[^\\$\n]|\\.)*\1", " ", args)
        for name in re.findall(r"[A-Za-z_]\w*", args):
            if name in self._tainted(src):
                return f"{self._tainted(src)[name]} (via '{name}')"
        ws = set(words(evaluated))
        if ws & CLIP_PUBLIC_WORDS:
            return None
        hit = sorted(ws & secret)
        if hit:
            return f"secret ('{hit[0]}')"
        # A variable, not a member, a call or the name of an argument.
        # Each name once, and not many: looking up a variable reads every place its name stands in.
        named = re.findall(r"(?<![\w.])([A-Za-z_]\w*)(?!\w|\s*(?:\(|:(?!:)|=(?!=)))", evaluated)
        for name in list(dict.fromkeys(named))[:50]:
            if w := self._clipboard_source(src, name, pos, secret):
                return f"secret ('{w}', via '{name}')"
        return None

    def _check_dart_field(self, src: Source, name: str, start: int, args: str) -> None:
        obscure = self._named(args, "obscureText")
        sensitive = (obscure is not None and obscure != "false") or sensitive_input(args)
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
        if self.LENGTH_TEST.search(handler):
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
            end = src.group_end(pos)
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
        # A property of a class is usually set up in a method of its own (`viewDidLoad`).
        owner = self._type_body(src, start) if src.type_scope(start) else None
        if owner and re.search(r"(?<![\w.])(?:self\s*\.\s*)?" + re.escape(field) +
                               r"\s*\.\s*isSecureTextEntry\s*=\s*true\b", src.skel[owner[0]:owner[1]]):
            return
        # Otherwise only credit assignments to this instance in the same straight-line setup.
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
        for m in re.finditer(r"<(?:BottomSheet)?TextInput\b", src.skel):
            # Skip JSX expressions, including arrows and nested objects, before looking for the tag end.
            i = m.end()
            limit = min(len(src.skel), i + 10 * CALL_SCAN_LIMIT)
            while i < limit and src.skel[i] != ">":
                i = src.group_end(i) if src.skel[i] == "{" else i + 1
            if i >= limit:
                self._limit(src, "The end of this <TextInput> tag was not found", m.start())
                continue
            props = src.skel[m.end():i]
            ws = set(words(src.code[m.end():i]))
            if not sensitive_input(src.code[m.end():i]):
                continue
            # `secureTextEntry={!visible}` is a show/hide button.
            if re.search(r"\ssecureTextEntry(?:\s*=\s*\{\s*(?:true|!\s*\w+)\s*\}|(?=[\s/]|$)(?!\s*=))", props):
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
        if not password and not sensitive_input(args):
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
        if not sensitive_input(args):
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
            self.add_at("pin-keyboard", src, start, f"{src.text[start:src.text.index('(', start)].strip()} for a PIN/seed: {'; '.join(problems)}",
                        severity="warning")

    # The value of a Keychain item: `query[kSecValueData as String] = v`, `[kSecValueData as String: v]` and the
    # Objective-C forms. Bounded, so that a long line stays linear.
    KEYCHAIN_VALUE = tuple(re.compile(p) for p in (
        r"kSecValueData\b(?:\s+as\s+(?:CF)?String)?\s*\]\s*=(?!=)\s*([^\n;]{1,300})",
        r"kSecValueData\b[^:\n,\]]{0,60}:\s*([^,\]\n]{1,300})",
        r"CFDictionarySetValue\s*\(\s*[^,\n]{1,80},\s*kSecValueData\s*,\s*([^\n;]{1,300}?)\)\s*;",
        r"setObject\s*:\s*([^\n;]{1,300}?)\sforKey\s*:\s*(?:\([^)\n]{0,40}\)\s*)?kSecValueData\b",
    ))

    def _scan_keychain(self, src: Source) -> None:
        if src.lang not in ("swift", "objc"):
            return
        for form in self.KEYCHAIN_VALUE:
            for m in form.finditer(src.skel):
                self._judge_secure(src, m.start(), m.start(1), m.end(1), "The Keychain value (kSecValueData)")
        attr = r"kSecAttr(?:Service|Account|Label|ApplicationTag|ApplicationLabel|Generic)\b"
        ident = r"(?:\s+as\s+String|\s+as\s+CFString)?"
        forms = (
            # `query[kSecAttrAccount as String] = value`, `query[(__bridge id)kSecAttrAccount] = value`
            re.compile(attr + ident + r"\s*\]\s*=(?!=)\s*([^\n;]+)"),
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
            if not w and (name := re.fullmatch(r"@?(?:\w+\s*\.\s*)*([A-Za-z_]\w*)(?:\s+as\s+\w+)?", value)):
                own = [m.group(3) for m in self.CONST_RE.finditer(src.code) if m.group(1) == name.group(1)]
                w = revealing(" ".join(own or set(self._constants().get(name.group(1), []))))
            if w:
                self.add_at("keystore-alias", src, start, f"Keychain item name names a profile ('{w}')")
            elif PROFILE_INTERP.search(value) or re.search(r"\w*[pP]rofile\w*", value):
                self.add_at("per-profile-name", src, start, "Keychain item name is built from a profile")

    FILE_LITERAL = re.compile(r"['\"]([\w./ -]*\.(?:db|sqlite|sqlite3|realm|isar|hive|json|dat|bin|keys|wallet|"
                              r"txt|log|plist|xml|cache|wal|lock))['\"]")

    FILE_TAIL = re.compile(r"([\w. -]*\.(?:db|sqlite|sqlite3|realm|isar|hive|json|dat|bin|keys|wallet))$")
    # A path built by interpolation: `${dir.path}/decoy_wallet`.
    PATH_TAIL = re.compile(r"^(?:\$\{?|\\\()[\w.]*(?:[pP]ath|[dD]ir|[dD]irectory|[dD]ocs|[dD]ocuments)\w*[})]?/([\w./ -]+)$")
    # Wrappers of these kinds report that a request, an animation or a video ended.
    NOT_INPUT = {"animation", "lottie", "video", "player", "mutation", "query", "subscription", "stream", "tutorial",
                 "confetti", "audio", "download", "upload"}

    def _scan_misc(self, src: Source) -> None:
        # file-name-looking literals anywhere
        for m in self.FILE_LITERAL.finditer(src.code):
            w = revealing(m.group(1))
            if w and not self._already(src, m.start(), "file-name"):
                self.add_at("file-name", src, m.start(), f"File name '{m.group(1)}' names a profile ('{w}')")
        for k, (a, b) in enumerate(src.strings):
            text = src.text[a:b] if b - a <= 20000 else ""
            m = self.FILE_TAIL.search(text[-200:]) if any(c in text for c in "$\\") else None
            m = m or self.PATH_TAIL.match(text)
            if m and (w := revealing(m.group(1))) and not self._already(src, a, "file-name"):
                self.add_at("file-name", src, a, f"File name '{m.group(1).strip()}' names a profile ('{w}')")
            elif self.SQL.match(text) and (w := revealing(text)) and not self._already(src, a, "storage-key"):
                self.add_at("storage-key", src, a, f"SQL statement names a profile ('{w}')")
            if not m:
                self._scan_sql_string(src, k, text)
        if src.lang == "kt":
            for m in re.finditer(r"/\s*\"([^\"\n$]+)\"", src.code):  # okio: `dir / "name"`
                if src.skel[m.start()] == "/" and (w := revealing(m.group(1))) and not self._already(
                        src, m.start(), "file-name"):
                    self.add_at("file-name", src, m.start(), f"Path component '{m.group(1)}' names a profile ('{w}')")
        if src.lang == "objc" and "NSUserDefaults" in src.skel:
            for m in re.finditer(r"\bforKey\s*:\s*@\"([^\"\n]*)\"", src.code):
                if (w := revealing(m.group(1))) and not self._already(src, m.start(), "storage-key"):
                    self.add_at("storage-key", src, m.start(), f"NSUserDefaults key names a profile ('{w}')")
        if src.lang == "js":
            for m in re.finditer(r"(?<!\w)key\s*:\s*(['\"`])([^'\"`\n]*)\1[^{}]{0,200}?(?<!\w)storage\s*[:,}]", src.code):
                if w := revealing(m.group(2)):  # redux-persist writes the state under this key
                    self.add_at("storage-key", src, m.start(), f"Persisted state key names a profile ('{w}')")
        if src.lang == "dart":
            for m in re.finditer(r"\bonCompleted\s*:", src.skel):
                before = src.skel[max(0, m.start() - 2000):m.start()]
                open_i = self._open_paren(before)
                owner = re.search(r"(\w+)\s*(?:<[^<>()]*>\s*)?$", before[:open_i]) if open_i is not None else None
                if owner and set(words(owner.group(1))) & self.NOT_INPUT:
                    continue
                self.add_at("pin-auto-submit", src, m.start(),
                            "onCompleted fires when the N-th digit is typed; make sure it does not check the PIN")

    SQL_TABLE = re.compile(r"(?i)\s*create\s+(?:temp\s+|temporary\s+)?table\s+(?:if\s+not\s+exists\s+)?"
                           r"(?:\$\{[^{}]{0,80}\}|[^\s(]{1,120})\s*\(")
    SQL_ADD = re.compile(r"(?i)\s*alter\s+table\s+(?:\$\{[^{}]{0,80}\}|\S{1,120})\s+add\s+(?:column\s+)?")
    SQL_START = re.compile(r"(?i)\s*(?:create|alter)\s")
    # The name of a column, also as `$COL_PIN`, `${Cols.PIN}` or `\(Cols.pin)`.
    SQL_COLUMN = re.compile(r"(?:--[^\n]*\n|\s)*[\\\"'`\[]{0,2}(?:\$\{?|\()?(?:\w+\.){0,5}([A-Za-z_]\w*)")
    SQL_EDGE = re.compile(r"--[^\n]*|[(),]")
    SQL_ESCAPE = re.compile(r"\\[nrt]")
    # What stands between two strings of one statement, with single spaces: `" + "`, `" + COL_PIN + "`,
    # `").append(COL_PIN).append("`, `"); sb.append("`, `"; sql += "`, and `", COL_PIN, "` in a list that is joined.
    SQL_NAME = r"[\w$]+(?: ?\. ?[\w$]+){0,5}"
    SQL_CALL = r"(?:append|appendLine|appendln|write|writeln)"
    SQL_GLUE = (r"(?: ?\+(?!=) ?| ?\)(?: ?;)?(?: ?[\w$]+)?(?: ?\.| ) ?" + SQL_CALL + r" ?\( ?"
                r"| ?;? ?[\w$]+ ?\+= ?| ?;? ?[\w$]+ ?= ?[\w$]+ ?\+ ?)")
    SQL_JOIN = re.compile(rf"[\"'`]{{1,3}}{SQL_GLUE}(?:{SQL_NAME}{SQL_GLUE}){{0,3}}[@rR]?[\"'`]{{1,3}}")
    SQL_ADJACENT = re.compile(r"[\"'`]{1,3} ?[@rR]?[\"'`]{1,3}")
    SQL_LISTED = re.compile(rf"[\"'`]{{1,3}} ?, ?(?:{SQL_NAME} ?, ?){{0,3}}[@rR]?[\"'`]{{1,3}}")
    SQL_JOIN_NAME = re.compile(r"(?<![\w.$@\"'`])(?:[A-Za-z_$][\w$]*\s*\.\s*){0,5}([A-Za-z_$][\w$]*)\s*(?=\+(?!=)|[),])")
    # The variable that a gap goes on with, and the one that the first string goes to.
    SQL_GROWS = re.compile(rf"([\w$]+) ?(?:\. ?{SQL_CALL} ?\(|\+=|=)")
    SQL_TARGET = re.compile(rf"([\w$]+) ?(?:\. ?{SQL_CALL} ?\(|(?:: ?\w+[?!]? ?)?\+?= ?(?:(?:new )?"
                            r"(?:java\.lang\.)?(?:StringBuilder|StringBuffer|NSMutableString) ?\( ?(?:string: ?)?)?)"
                            r" ?[@rR]?[\"'`]{0,3}$")
    SQL_LIST = re.compile(r"(?:(\[)|\b(?:listOf|arrayOf|mutableListOf|arrayListOf|List\.of|Arrays\.asList)(\()) *@?[\"'`]{1,3}$")
    SQL_LIST_JOIN = re.compile(r"\s*[?!]?\.\s*(join|joinToString|joined)\s*\(\s*(?:separator\s*[:=]\s*)?"
                               r"(?:([\"'`])([^\"'`\n]{0,20})\2)?")
    SQL_JAVA_JOIN = re.compile(r"\bString\s*\.\s*join\s*\(\s*\"([^\"\n]{0,20})\"\s*,\s*\"{1,3}$")
    SQL_OPEN = re.compile(r"(?i)\s*create\s+(?:temp\s+|temporary\s+)?table\b")
    SQL_IMPLICIT = re.compile(rf"(?<![\w.$)]) ?{SQL_CALL} ?\( ?[\"'`]{{1,3}}$")
    SQL_CHAIN = re.compile(rf"[\"'`]{{0,3}}\s*\)?\s*\.\s*{SQL_CALL}\s*\(")
    SQL_JUMPS, SQL_REACH = 60, 2000  # pieces found behind other code, and how far apart they may be
    SQL_JOIN_LIMIT = 20000  # characters of one joined statement that are looked at
    SQL_HEAD_LIMIT = 400  # characters within which `CREATE TABLE name (` must be complete

    def _sql_parts(self, text: str) -> list[tuple[int, int]]:
        """Spans of the column definitions of the `CREATE TABLE` or `ALTER TABLE … ADD` that the text starts with."""
        if m := self.SQL_ADD.match(text):
            return [(m.end(), len(text))]
        if not (m := self.SQL_TABLE.match(text)):
            return []
        spans, at, depth = [], m.end(), 0
        for edge in self.SQL_EDGE.finditer(text, m.end()):
            c = edge.group(0)
            if c == "(":
                depth += 1
            elif c == ")" and depth:
                depth -= 1
            elif c in ",)" and not depth:
                spans.append((at, edge.start()))
                at = edge.end()
                if c == ")":
                    return spans
        spans.append((at, len(text)))  # the statement goes on where the scan cannot follow
        return spans

    def _scan_sql_columns(self, src: Source, text: str, at) -> None:
        """`CREATE TABLE w (pin TEXT, …)` and `ALTER TABLE w ADD COLUMN seed TEXT`; at(i) is the place of text[i]."""
        text = self.SQL_ESCAPE.sub("  ", text)
        for a, b in self._sql_parts(text):
            if column := self.SQL_COLUMN.match(text, a, b):
                self._judge_column(src, at(column.start(1)), column.group(1), text[column.end():b], "The SQL column")

    def _sql_list(self, src: Source, start: int) -> str | None:
        """What a list is joined with, when the string at `start` is its first element: `["…", "…"].join(" ")`."""
        low = max(0, start - 80)
        if m := self.SQL_JAVA_JOIN.search(src.code[low:start]):
            return m.group(1)
        before = src.skel[low:start]
        if not (m := self.SQL_LIST.search(re.sub(r"\s", " ", before))):
            return None
        end = src.group_end(low + (m.start(1) if m.group(1) else m.start(2)))
        if not (m := self.SQL_LIST_JOIN.match(src.code, end, end + 120)):
            return None
        if m.group(2):
            return m.group(3)
        return "," if src.lang == "js" else ", " if m.group(1) == "joinToString" else ""

    def _sql_goes_on(self, src: Source, target: str | None, end: int, limit: int) -> tuple[int, int] | None:
        """The span of what is next added to the variable `target` (None: to the string that `buildString` makes) after
        other code, such as `if (backup)` or the head of a loop."""
        if not (m := self.SQL_CHAIN.match(src.skel, end, limit)):
            name = "" if target is None else re.escape(target) + r"\s*"
            grows = rf"\.\s*{self.SQL_CALL}\s*\(|\+=" if name else rf"{self.SQL_CALL}\s*\("
            stop = min(limit, end + self.SQL_REACH)
            if not (m := re.compile(rf"(?<![\w.$]){name}(?:{grows})").search(src.skel, end, stop)):
                return None
            if name and re.compile(rf"(?<![\w.$]){name}=(?!=)").search(src.skel, end, m.start()):
                return None  # a new value
        if m.group(0).endswith("("):
            return m.end(), src.group_end(m.end() - 1)
        line = src.skel.find("\n", m.end())
        return m.end(), line if line >= 0 else len(src.skel)

    def _scan_sql_string(self, src: Source, k: int, text: str) -> None:
        """The statement that starts in the k-th string of a file, with the strings and constants joined to it."""
        if not self.SQL_START.match(text) or src.strings[k][0] < src.__dict__.get("_sql_done", 0):
            return
        judged = False  # whether the text is known to start a statement
        pieces, starts, places, size = [text], [0], [(src.strings[k][0], True)], len(text)
        first = src.strings[k][0]
        between = self._sql_list(src, first)
        target = self.SQL_TARGET.search(re.sub(r"\s+", " ", src.skel[max(0, first - 120):first]))
        target = target.group(1) if target else None
        grows = target is not None or src.lang == "kt" and self.SQL_IMPLICIT.search(
            re.sub(r"\s+", " ", src.skel[max(0, first - 40):first]))
        jumps = self.SQL_JUMPS if grows else 0

        def add(piece: str, pos: int, literal: bool) -> None:
            nonlocal size
            pieces.append(piece)
            starts.append(size)
            places.append((pos, literal))
            size += len(piece)

        def add_names(x: int, y: int) -> None:
            for m in self.SQL_JOIN_NAME.finditer(src.skel, x, y):
                if m.group(1) == target:  # `sql = sql + "…"`
                    continue
                name, values = m.group(1), self._constants().get(m.group(1), [])
                # The name of the constant may say more than its value, or the other way round.
                known = len(values) == 1 and re.fullmatch(r"\w+", values[0])
                add(values[0] if known and not self._row_secret(name) else name, m.start(1), False)
                if between is not None:
                    add(between, m.start(1), False)

        end, limit = src.strings[k][1], None
        while size < self.SQL_JOIN_LIMIT:
            if size > self.SQL_HEAD_LIMIT and not judged:
                if not self._sql_parts("".join(pieces)):
                    return
                judged = True
            a, b = src.strings[k + 1] if k + 1 < len(src.strings) else (end + 301, end + 301)
            flat = re.sub(r"\s+", " ", src.skel[end:a] if a - end <= 300 else "")
            listed = between is not None and self.SQL_LISTED.fullmatch(flat)
            if b - a <= self.SQL_JOIN_LIMIT and (listed or self.SQL_JOIN.fullmatch(flat) or src.lang in (
                    "dart", "objc") and self.SQL_ADJACENT.fullmatch(flat)) and all(
                    m.group(1) == target for m in self.SQL_GROWS.finditer(flat)):
                if listed:
                    add(between, end, False)
                add_names(end, a)
            else:
                # Other code stands here: the statement goes on if it is not complete and its variable grows further on.
                joined = "".join(pieces) if jumps else ""
                if not self.SQL_OPEN.match(joined) or (parts := self._sql_parts(joined)) and parts[-1][1] < len(joined):
                    break
                if limit is None:
                    src.in_block(first)
                    start = src._innermost(first)[1]
                    limit = src.group_end(start - 1) if start else len(src.skel)
                if not (span := self._sql_goes_on(src, target, end, limit)):
                    break
                jumps -= 1
                n = bisect.bisect_left(src.strings, (span[0], 0))
                a, b = src.strings[n] if n < len(src.strings) else (span[1], span[1])
                if a >= span[1]:  # `sb.append(COL_PIN)`
                    add_names(*span)
                    end = span[1]
                    k = n - 1
                    continue
                if b - a > self.SQL_JOIN_LIMIT:
                    break
                add_names(span[0], a)
                k = n - 1
            add(src.text[a:b], a, True)
            end = b
            k += 1
        joined = "".join(pieces)
        if not (parts := self._sql_parts(joined)):
            return
        # The strings this statement goes through start no other one.
        src._sql_done = places[bisect.bisect_right(starts, parts[-1][1]) - 1][0]
        if len(pieces) > 1:
            for piece, (pos, literal) in zip(pieces[1:], places[1:]):  # the first string is judged by the caller
                if literal and (w := revealing(piece)) and not self._already(src, pos, "storage-key"):
                    self.add_at("storage-key", src, pos, f"SQL statement names a profile ('{w}')")

        def at(i: int) -> int:
            n = bisect.bisect_right(starts, i) - 1
            pos, literal = places[n]
            return pos + (i - starts[n] if literal else 0)

        self._scan_sql_columns(src, joined, at)

    SQL_STATEMENT = re.compile(r"(?i)(?<![\w.])(?:create|alter)\s[^;]*")

    def _scan_sql_file(self, src: SqlFile) -> None:
        """The tables of a SQLDelight file. Its query labels are names in the code and are not stored."""
        for m in self.SQL_STATEMENT.finditer(src.code):
            text, start = m.group(0), m.start()
            if not (parts := self._sql_parts(text)):
                continue
            for a, b in [(0, parts[0][0]), *parts]:
                a += len(text[a:b]) - len(text[a:b].lstrip())
                if (w := revealing(text[a:b])) and not self._already(src, start + a, "storage-key"):
                    self.add_at("storage-key", src, start + a, f"SQL statement names a profile ('{w}')")
            self._scan_sql_columns(src, text, lambda i: start + i)

    PROTO_EDGE = re.compile(r"\bmessage\s+(\w+)\s*\{|[{}]")
    PROTO_IMPORT = re.compile(r"\bimport\s+(?:public\s+|weak\s+)?[\"']([^\"'\n]+)[\"']")
    PROTO_FIELD = re.compile(r"(?<=[;{}])\s*(?:(?:optional|required|repeated)\s+)?(map\s*<[^<>;{}]{1,80}>|[\w.]+)\s+"
                             r"(\w+)\s*=\s*\d")
    DATASTORE_TYPE = re.compile(r"\bSerializer\s*<\s*(?:\w+\s*\.\s*)*(\w+)\s*>")

    def _proto_messages(self, src: SqlFile) -> dict[str, list[tuple[int, int]]]:
        """name -> the bodies of the messages of a schema, nested ones too."""
        if not hasattr(src, "_messages"):
            src._messages, stack = {}, []
            for m in self.PROTO_EDGE.finditer(src.code):
                if m.group(0) != "}":
                    stack.append((m.group(1), m.end()))
                elif stack and (top := stack.pop())[0]:
                    src._messages.setdefault(top[0], []).append((top[1], m.start()))
        return src._messages

    def _scan_protos(self) -> None:
        """The messages that the app keeps in a Proto DataStore, with the messages their fields hold, also from imported
        files; other schemas are mostly network formats."""
        files = [s for s in self.sql_files if isinstance(s, ProtoFile)]
        stored = {m.group(1) for s in self.sources if "androidx.datastore" in s.skel
                  for m in self.DATASTORE_TYPE.finditer(s.skel)} if files else ()
        todo = [(s, name) for s in files for name in self._proto_messages(s) if name in stored]
        seen = set()
        imports: dict[str, list[SqlFile]] = {}
        while todo:
            src, name = todo.pop()
            if (src.path, name) in seen:
                continue
            seen.add((src.path, name))
            if src.path not in imports:
                paths = [f"/{m.group(1)}" for m in self.PROTO_IMPORT.finditer(src.code)]
                imports[src.path] = [src] + [s for s in files if s is not src and any(
                    ("/" + s.rel.replace(os.sep, "/")).endswith(p) for p in paths)]
            for a, b in self._proto_messages(src).get(name, ()):
                for m in self.PROTO_FIELD.finditer(src.code, a, b):
                    self._judge_persisted(src, m.start(2), m.group(2), "The DataStore field")
                    self._judge_column(src, m.start(2), m.group(2), m.group(1), "The DataStore field")
                    for kind in {k.rpartition(".")[2] for k in re.findall(r"[\w.]+", m.group(1))}:
                        todo += [(s, kind) for s in imports[src.path] if kind in self._proto_messages(s)]

    MODEL_TAG = re.compile(r"<(entity|attribute)\b([^<>]*)>")
    MODEL_VALUE = re.compile(r"(?<![\w:])(\w+)\s*=\s*\"([^\"]*)\"")

    def _scan_core_data(self, src: SqlFile) -> None:
        """The entities and attributes of a Core Data model, transient attributes aside: those are not stored."""
        for m in self.MODEL_TAG.finditer(src.code):
            values = dict(self.MODEL_VALUE.findall(m.group(2)))
            name = values.get("name", "")
            if values.get("transient") == "YES":
                continue
            self._judge_persisted(src, m.start(), name, f"The Core Data {m.group(1)}")
            if m.group(1) == "attribute":
                self._judge_column(src, m.start(), name, values.get("attributeType", ""), "The Core Data attribute")

    @staticmethod
    def _open_paren(before: str) -> int | None:
        """Index of the last `(` that is still open at the end of the text."""
        depth = 0
        for i in range(len(before) - 1, -1, -1):
            if before[i] == ")":
                depth += 1
            elif before[i] == "(":
                if not depth:
                    return i
                depth -= 1
        return None

    # ---- a PIN checked as soon as it has N digits
    LENGTH_TEST = re.compile(r"\b(?:length|count|size)\s*(?:\(\s*\))?\s*(?:===?|>=|<)\s*(?!0\b|1\b)\w+"
                             r"|\w+\s*(?:===?|<=|>)\s*(?:\w+\s*[?!]?\.\s*)+(?:length|count|size)\b")
    # Code that runs on every change of the text.
    ON_CHANGE = re.compile(
        r"\b(?:LaunchedEffect\s*\(|useEffect\s*\(|(?:doAfterTextChanged|doOnTextChanged|addTextChangedListener)\b|"
        r"(?:fun|void)\s+(?:afterTextChanged|onTextChanged)\b|onValueChange\s*=|onChangeText\s*=|addListener\s*\()|"
        r"\.onChange\s*\(\s*of\b")
    PIN_CHECK = re.compile(r"(?i)\b_?(?:pin|passcode|unlock)|pin\b|passcode|unlock")
    # `if (entered.length == 6) unlock(entered)`, wherever it stands, unless a button is what runs it.
    FULL_UNLOCK = re.compile(r"\b(?:length|count|size)\s*(?:\(\s*\))?\s*===?\s*(?!0\b|1\b)[\w.]+\s*\)?\s*\{?\s*"
                             r"(?:await\s+|return\s+)?(?:\w+\s*\.\s*)*_?[uU]nlock\w*\s*\(")
    BUTTON = re.compile(r"onPressed|onPress\b|onTap\b|onClick|OnClick|[cC]onfirm|[sS]ubmit|onOk\b|\bButton|\baction\b")

    def _scan_auto_submit(self, src: Source) -> None:
        found = []
        for m in self.ON_CHANGE.finditer(src.skel):
            brace = src.skel.find("{", m.end(), m.end() + 200)
            if brace < 0:
                continue
            body = src.skel[m.start():min(src.group_end(brace), brace + 800)]
            if self.LENGTH_TEST.search(body) and self.PIN_CHECK.search(body):
                found.append((m.start(), "The input length is compared on every change of a PIN"))
        for m in self.FULL_UNLOCK.finditer(src.skel):
            if not self.BUTTON.search(src.skel[max(0, m.start() - 300):m.start()]):
                found.append((m.start(), "The PIN is checked as soon as it has a fixed length"))
        for m in re.finditer(r"\bonCodeFilled\s*=", src.skel) if src.lang == "js" else ():
            found.append((m.start(), "onCodeFilled fires when the last digit is typed; make sure it does not check the PIN"))
        for pos, message in found:
            line = src.line_of(pos)
            if not any(f.rule == "pin-auto-submit" and f.path == src.rel and f.line is not None
                       and abs(f.line - line) <= 8 for f in self.findings):
                self.add_at("pin-auto-submit", src, pos, message)

    def _already(self, src: Source, pos: int, rule: str) -> bool:
        for f in self.findings[self._reported_upto:]:
            self._reported.add((f.rule, f.path, f.line))
        self._reported_upto = len(self.findings)
        line = src.line_of(pos)
        return any((r, src.rel, line) in self._reported for r in (rule, "per-profile-name"))

    # ---- Android
    ANDROID = "{http://schemas.android.com/apk/res/android}"

    def _variant(self, manifest: str) -> str:
        """The source set of a manifest (`src/<name>/AndroidManifest.xml`), "" for one that is not below `src/`."""
        parts = os.path.dirname(self.rel(manifest)).split(os.sep)
        return parts[-1] if len(parts) >= 2 and parts[-2] == "src" else ""

    def app_manifests(self) -> list[str]:
        """Manifests of the app itself: with a launcher activity, not of a debug, profile or test source set."""
        if not hasattr(self, "_app_manifests"):
            self._app_manifests = [p for p in self.manifests if self._variant(p) not in (
                "debug", "profile", "androidTest", "test") and self._launches(p)]
        return self._app_manifests

    def _launches(self, manifest: str) -> bool:
        text = self._read_text(manifest) or ""
        try:
            app = ET.fromstring(self._read_bytes(manifest) or b"").find("application")
        except XML_ERRORS:
            return "<application" in text and "android.intent.category.LAUNCHER" in text  # scan_android reports the parse error
        return app is not None and any(c.get(self.ANDROID + "name") == "android.intent.category.LAUNCHER"
                                       for c in app.iter("category"))

    GRADLE_DEBUG = re.compile(r"(?:(?<![\w.])debug|\b(?:getByName|named|create|maybeCreate)\s*\(\s*[\"']debug[\"']\s*\))\s*\{")
    GRADLE_FIELD = re.compile(r"\b(buildConfigField|resValue)\s*\(?\s*(?:type\s*=\s*)?[\"']([\w.\[\]]+)[\"']\s*,\s*"
                              r"(?:name\s*=\s*)?[\"'](\w+)[\"']\s*,\s*(?:value\s*=\s*)?([^\n]*)")

    def _gradle_code(self, src: Source) -> str:
        """The code of a build file with its debug build type blanked."""
        if not hasattr(src, "_no_debug"):
            code, at = src.code, 0
            out = []
            for m in self.GRADLE_DEBUG.finditer(code):
                if m.start() < at:
                    continue
                depth, end = 0, len(code)
                for edge in re.compile(r"[{}]").finditer(code, m.end() - 1):
                    depth += 1 if edge.group(0) == "{" else -1
                    if not depth:
                        end = edge.end()
                        break
                out += [code[at:m.start()], re.sub(r"[^\n]", " ", code[m.start():end])]
                at = end
            src._no_debug = "".join(out) + code[at:]
        return src._no_debug

    def _gradle_files(self) -> list[Source]:
        return [s for s in self.sql_files if isinstance(s, GradleFile)] + \
            [s for s in self.sources if os.path.basename(s.path) == "build.gradle.kts"]

    def _scan_gradle(self) -> None:
        """Secrets that the build writes into the app: the same in every copy of it, and readable without the phone."""
        for src in self._gradle_files():
            for m in self.GRADLE_FIELD.finditer(self._gradle_code(src)):
                call, kind, name, value = m.groups()
                if kind.lower() not in ("string", "byte[]") or not re.search(r"\w", value):
                    continue
                if "device secret" in " ".join(words(name)):
                    self.add_at("device-secret", src, m.start(), f"{call} '{name}' puts the device secret into the app: it is "
                                "the same on every phone and can be read from the APK")
                elif (secret := self._row_secret(name)) and not self._already(src, m.start(), "storage-key"):
                    self.add_at("storage-key", src, m.start(), f"{call} '{name}' by its name puts {secret} into the app, where "
                                "anyone can read it from the APK", severity="warning")

    def _placeholder(self, manifest: str, value: str) -> str:
        """`${name}` as `manifestPlaceholders` in the module's build file sets it: "false" only if every value outside the
        debug build type is."""
        if not (m := re.fullmatch(r"\$\{(\w+)\}", value)):
            return value
        module = os.path.dirname(os.path.dirname(os.path.dirname(manifest)))
        entry = re.compile(rf"(?<!\w){m.group(1)}[\"']?\s*(?:\]\s*=|:|,|\bto\b)\s*[\"']?([\w$@./]+)")
        found = {v.group(1) for s in self._gradle_files() if os.path.dirname(s.path) == module
                 for code in [self._gradle_code(s)] if "anifestPlaceholders" in code for v in entry.finditer(code)}
        return "false" if found == {"false"} else value

    def _bool_resource(self, manifest: str, value: str) -> str:
        """`@bool/name` as the app's resources define it: "false" only if every definition says so."""
        value = self._placeholder(manifest, value)
        if not value.startswith("@bool/"):
            return value
        res, found = os.path.join(os.path.dirname(manifest), "res"), []
        try:
            folders = sorted(d for d in os.listdir(res) if d.startswith("values"))
            files = [os.path.join(res, d, f) for d in folders for f in sorted(os.listdir(os.path.join(res, d)))
                     if f.endswith(".xml")]
        except OSError:
            return value
        for path in files:
            if f'name="{value[6:]}"' in (self._read_text(path) or "") and (root := self._xml_root(path)) is not None:
                found += [(el.text or "").strip() for el in root.iter("bool") if el.get("name") == value[6:]]
        return "false" if found and set(found) == {"false"} else value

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
        # App-specific external storage is a domain of its own.
        "getExternalFilesDir": ("<external files>",),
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
    BACKUP_DOMAINS = {"root": (), "file": ("files",), "database": ("databases",), "sharedpref": ("shared_prefs",),
                      "external": ("<external files>",)}
    # Words in a path expression that add nothing to the path.
    PATH_NOISE = {
        "File", "Directory", "Path", "Paths", "URL", "get", "of", "new", "await", "async", "apply", "also", "let",
        "run", "it", "this", "mkdirs", "mkdir", "createSync", "create", "existsSync", "absolutePath",
        "canonicalPath", "toString", "context", "ctx", "applicationContext", "requireContext", "getApplicationContext",
        "openDatabase", "deleteDatabase", "openReadOnlyDatabase", "sqlite3", "databaseFactory",
        "join", "p", "resolve", "toFile", "toPath", "recursive", "true", "false", "return", "null",
        # Swift
        "try", "nil", "as", "self", "FileManager", "default", "urls", "first", "userDomainMask", "for", "in",
        "appendingPathComponent", "appending", "component", "standardizedFileURL", "resolvingSymlinksInPath",
    }
    VAR_DEF = r"(?:(?:val|var|let|final|const)\s+(?:[\w<>?.]+\s+)?|\b(?:String|File|Directory|Path)\s+)"

    EXPR_EDGE = re.compile(r"[()\[\]{};\n]")

    def _expr_end(self, src: Source, i: int) -> int:
        """End of the expression that starts at i: `;` or a line break outside brackets (a line break followed by
        `.` continues a call chain)."""
        while m := self.EXPR_EDGE.search(src.skel, i):
            c, i = m.group(0), m.start()
            if c in "([{":
                i = src.group_end(i)
            elif c in ")]};" or not re.match(r"\n\s*\??\.", src.skel[i:i + 80]):
                return i
            else:
                i += 1
        return len(src.skel)

    def _definition(self, src: Source, name: str, members: bool = False) -> str | None:
        """The value of a variable or the returned expression of a function named `name` in the same file. With
        `members` a variable or property only counts where a class or the file declares it, not a local one: that is
        what another file can see."""
        if not src.positions(name):
            return None
        cache = src.__dict__.setdefault("_definitions", {})
        if (name, members) not in cache:
            cache[name, members] = self._find_definition(src, name, members)
        return cache[name, members]

    def _definition_at(self, src: Source, name: str, pos: int) -> str | None:
        """Like `_definition`, but of several variables with this name the one that is visible at `pos`: the innermost,
        and there the last one before it."""
        best, seen = None, False
        for m in self._around(src, name, self.VAR_DEF + re.escape(name) + r"\s*(?::\s*[\w?<>.]+\s*)?=(?![=>])\s*"):
            seen = True
            block = src.in_block(m.start())
            lo = src._innermost(m.start())[1] if block else 0
            hi = src.group_end(lo - 1) if lo else len(src.skel)
            if lo <= pos < hi and (m.start() < pos or src.type_scope(m.start())):
                best = max(best or (-1, -1, -1), (lo, m.start(), m.end()))
        if not seen:
            return self._definition(src, name)
        fn = self._func_at(src, pos)
        if best is None or fn and best[1] < fn["body"][0] and name in [p[1] for p in fn["params"]]:
            return None  # a variable of another function, or hidden by a parameter
        return src.code[best[2]:self._expr_end(src, best[2])]

    def _find_definition(self, src: Source, name: str, members: bool) -> str | None:
        def declared(m: re.Match) -> bool:
            return not members or src.type_scope(m.start())

        for m in self._around(src, name, self.VAR_DEF + re.escape(name) + r"\s*(?::\s*[\w?<>.]+\s*)?=(?![=>])\s*"):
            if declared(m):
                return src.code[m.end():self._expr_end(src, m.end())]
        # A Swift computed property: `var name: URL { … }`.
        for m in self._around(src, name, r"\b(?:var|let)\s+" + re.escape(name) + r"\s*:\s*[\w?<>.]+\s*\{"):
            if declared(m) and (value := self._body_value(src, m.end() - 1)) is not None:
                return value
        # A Kotlin property with a getter: `val name: File get() = …`; a Dart getter: `File get name => …`.
        for m in self._around(src, name, r"\b(?:va[lr]\s+" + re.escape(name) + r"\s*(?::\s*[\w?<>.]+\s*)?\bget\s*\(\s*\)|"
                             r"get\s+" + re.escape(name) + r")\s*(=>|=|\{)\s*"):
            if not declared(m):
                continue
            if m.group(1) != "{":
                return src.code[m.end():self._expr_end(src, m.end())]
            if (value := self._body_value(src, m.end(1) - 1)) is not None:
                return value
        for m in self._around(src, name, r"(?<![\w.])" + re.escape(name) + r"\s*\("):
            line = src.line_before(m.start())
            if not re.search(r"\b(?:fun|func|def)\s+$|^\s*(?:static\s+)?[\w<>?, ]+\s+$", line) or \
                    re.search(r"\b(?:return|await|new|throw)\s+$|[=(,]\s*$", line):
                continue
            close = src.group_end(m.end() - 1)
            rest = re.match(r"\s*(?:async\s*)?(?:throws\s*)?(?:(?::|->)\s*[\w<>?.]+\s*)?(?:throws\s*)?(?:async\s*)?"
                            r"(=>|=|\{)\s*", src.skel[close:close + 400])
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
        end = src.group_end(brace)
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

    def vault_paths(self, langs: tuple[str, ...], dirs: dict,
                    bare: bool = False) -> list[tuple[Source, int, tuple[str, ...] | None, bool]]:
        """(file, position, path under the platform's app directory or None if the platform never backs it up, sure)
        for every `Vault.withFile` path that starts in a directory of `dirs`. With `bare` a parameter in front of such
        a directory (`context.filesDir`) does not make the path unsure."""
        out = []
        for src in self.sources:
            if src.lang not in langs:
                continue
            for name, qual, start, a, b in src.calls():
                if name not in ("withFile", "with_file") or (qual and not qual.endswith("Vault.")):
                    continue
                unsure: list[str] = []
                expr = self._first_arg(src, a, b)
                base, names = self._resolve(src, self._bare_dirs(expr, dirs) if bare else expr, dirs, unsure)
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
        start = src.statement_start(pos)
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

    def sdk_paths(self, langs: tuple[str, ...], dirs: dict,
                  unknown: list[int] | None = None) -> list[tuple[Source, int, tuple[str, ...], bool]]:
        """(file, position, path under the platform's app directory, sure) for the wallet SDK files the app opens:
        a statement that names a file with `blobName(...)` or a database/wallet file literal, and starts in a
        directory of `dirs` that the platform may back up. The vault's own path is left to `vault_paths`. `unknown`
        gets the position of every name whose directory the scan cannot follow."""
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
                if unknown is not None and (base is False or base and not names or base is None and ".." in unsure):
                    unknown.append(hit)
                if base is False or base is None or not names:
                    continue  # nowhere the scan knows, or a directory the platform never backs up
                path = base + tuple(names)
                if path in vaults:
                    continue
                out.append((src, hit, path, not unsure))
        return out

    def _vaults_never_backed_up(self, vaults: list[tuple[Source, int, tuple[str, ...] | None, bool]]) -> bool:
        """True if the scan followed the path of every vault the app opens on Android, and each one is in a directory
        the system leaves out of backups (`noBackupFilesDir`, a cache). One it cannot follow could be anywhere."""
        opened = 0
        for src in self.sources:
            if src.lang not in ("kt", "java", "dart"):
                continue
            for name, qual, _start, _a, _b in src.calls():
                if qual and not qual.endswith("Vault."):
                    continue
                if name in ("withStorage", "withStorageAndLockFile"):
                    return False  # storage of the app's own: its location is not in the call
                opened += name in ("withFile", "with_file")
        return 0 < opened == len(vaults) and all(path is None and sure for _s, _p, path, sure in vaults)

    def android_vault_paths(self) -> list[tuple[Source, int, tuple[str, ...] | None, bool]]:
        return self.vault_paths(("kt", "java", "dart"), self.ANDROID_DIRS)

    # ---- what an iOS app excludes from backup, to check it against the vault's path
    _params: frozenset = frozenset()
    EXCLUDE_CALL = re.compile(r"(?i)(?:set)?exclude[ds]?\w*FromBackup")
    SWIFT_EXCLUDE = re.compile(r"isExcludedFromBackup\s*=(?!=)\s*(\w+)|"
                               r"setResourceValue\s*\(\s*(\w+)\s*,\s*forKey:\s*[\w.]*ExcludedFromBackupKey")
    # The URL a resource value is set on: `url.`, `dir.url!.`, `(url as NSURL).`
    # One way to match each space: with `\s*[?!]?\s*` a chain written one member per line takes exponential time.
    RECEIVER = r"((?:\([^()]*\)|(?<!\w)[A-Za-z_]\w*)(?:\s*(?:[?!]\s*)?\.\s*[A-Za-z_]\w*)*)\s*(?:[?!]\s*)?\.\s*"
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
            close = src.group_end(m.end() - 1)
            brace = src.skel.find("{", close)
            if brace < 0 or brace > pos or src.group_end(brace) <= pos:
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
                    args = self._args(src.skel, open_i + 1, src.group_end(open_i) - 1)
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
            return t is not None and path[:len(t)] == t and (t != () or path[0] != "<external files>")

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

    @staticmethod
    def _secures(code: str) -> bool:
        """Whether the code turns on FLAG_SECURE or turns off the recents screenshot; an import does not, and
        `clearFlags(…FLAG_SECURE)` turns it off."""
        for m in re.finditer(r"FLAG_SECURE|setRecentsScreenshotEnabled\s*\(\s*false", code):
            line = code[code.rfind("\n", 0, m.start()) + 1:m.start()]
            if not re.match(r"\s*import\b", line) and "clearFlags" not in line and not re.search(
                    r"\bclearFlags\s*\([^()]*$", code[max(0, m.start() - 300):m.start()]):
                return True
        return False

    def scan_android(self) -> None:
        A = self.ANDROID
        vaults = self.android_vault_paths() if self.app_manifests() else []
        unknown: list[int] = []
        sdk = self.sdk_paths(("kt", "java", "dart"), self.ANDROID_DIRS, unknown) if self.app_manifests() else []
        nothing_backed_up = not sdk and not unknown and self._vaults_never_backed_up(vaults)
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
            allow = self._bool_resource(mf, app.get(A + "allowBackup", "true"))
            if allow == "false":
                self._check_flavours(mf)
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
            if nothing_backed_up:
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
            evidence = self._secures
            if not any(evidence(s.code) for s in self.sources if s.lang in ("kt", "java", "dart", "js")) \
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

            def named_pin(el):
                """A field that only its id or hint calls a PIN or a seed (no password input type)."""
                return el.tag.split(".")[-1].endswith(("EditText", "AutoCompleteTextView")) and sensitive_input(
                    el.get(A + "id", "").rsplit("/", 1)[-1] + " " + el.get(A + "hint", ""))
            only_field = sum(is_pin(e) for e in root.iter()) == 1
            for el in root.iter():
                if el.get(A + "textIsSelectable") == "true":  # only the id says what the text will be
                    shown = el.get(A + "id", "").rsplit("/", 1)[-1]
                    if _seed_chain([shown]):
                        pos = text.find(el.get(A + "id", ""))
                        self.add("clipboard-seed", lp, text[:pos].count("\n") + 1 if pos >= 0 else None,
                                 f"textIsSelectable shows '{shown}' as selectable text, so the seed phrase can be "
                                 "copied to the clipboard", severity="warning")
                tag = el.tag.split(".")[-1]
                by_type = is_pin(el)
                if not by_type and not named_pin(el):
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
                         f"{tag} {ident} ({itype or 'no inputType'}) without imeOptions flagNoPersonalizedLearning (code that sets "
                         f"IME_FLAG_NO_PERSONALIZED_LEARNING counts only where the same file refers to this field)"
                         .replace("  ", " "), severity=None if by_type else "warning")

    def _check_flavours(self, manifest: str) -> None:
        """A manifest of another source set of the same module that turns the backup on again."""
        module = os.path.dirname(os.path.dirname(manifest))
        for p in self.manifests:
            if p == manifest or not self._variant(p) or os.path.dirname(os.path.dirname(p)) != module or \
                    self._variant(p) in ("debug", "profile", "androidTest", "test") or p in self._app_manifests:
                continue
            root = self._xml_root(p)
            app = root.find("application") if root is not None else None
            if app is not None and self._bool_resource(p, app.get(self.ANDROID + "allowBackup", "false")) != "false":
                text = self._read_text(p) or ""
                self.add("android-backup", p, text[:text.find("<application")].count("\n") + 1,
                         f"The {self._variant(p)} build turns backup on again (allowBackup), over the "
                         "allowBackup=\"false\" of the main manifest", "<application …>")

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

    CLASS_HEADER = 4000  # characters from `class` to its body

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
                while k < min(len(s.skel), m.end() + self.CLASS_HEADER):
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
                body = s.code[brace:s.group_end(brace)] if brace is not None else ""
                classes[pkg + m.group(1)] = (bool(evidence(body)), parents)
        return classes

    def _judge_activities_recents(self, evidence) -> None:
        """Several Activities, and only some of them (or their superclasses) turn on the recents protection: the
        others still show their content in the app switcher. Only Activities declared in the manifest and found in
        the sources are judged (library Activities and aliases are not)."""
        if any(re.search(r"registerActivityLifecycleCallbacks", s.code) and evidence(s.code)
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

    # ---- background lock
    # Code that runs when the app leaves the screen. Finding one proves nothing (it may only cover the screen), so only an
    # app without any is reported.
    SHARED_HOOK = re.compile(r"\bAppLifecycleListener\b|\bAppLifecycleState\b|\bdidChangeAppLifecycleState\b|"
                             r"\bAppState\s*\.|\buseAppState\b")
    ANDROID_HOOK = re.compile(r"\bon(?:Stop|Pause|UserLeaveHint|TrimMemory|StopOrDispose|PauseOrDispose)\b|\bON_(?:STOP|PAUSE)\b|"
                              r"\bonActivity(?:Stopped|Paused)\b")
    IOS_HOOK = re.compile(r"\b(?:scene|application)(?:WillResignActive|DidEnterBackground)|\bscenePhase\b|"
                          r"(?:[wW]illResignActive|[dD]idEnterBackground|[wW]illDeactivate)Notification")
    LOCK_PACKAGES = ("flutter_app_lock", "secure_application", "local_session_timeout")

    def scan_background(self) -> None:
        android, ios = self.app_manifests(), self.ios_apps()
        if any(self.SHARED_HOOK.search(s.skel) for s in self.sources if s.lang in ("dart", "js")) or \
                self._dep(self.LOCK_PACKAGES):
            return
        for name, apps, hook, langs in (("Android", android, self.ANDROID_HOOK, ("kt", "java")),
                                        ("iOS", ios, self.IOS_HOOK, ("swift", "objc"))):
            # Without any source of its own to look at, the platform says nothing.
            seen = [s for s in self.sources if s.lang in langs or s.lang in ("dart", "js")]
            if apps and seen and not any(hook.search(s.skel) for s in seen):
                self.add("background-lock", apps[0], None, f"No code reacts when the {name} app goes to the background, so "
                                                           "an open profile stays open")

    # ---- iOS
    IOS_PROJECT = re.compile(r"iphoneos|IPHONEOS_DEPLOYMENT_TARGET")

    def ios_apps(self) -> list[str]:
        """Xcode projects that build for iOS; the build settings may also be in an .xcconfig file next to them."""
        if not hasattr(self, "_ios_apps"):
            self._ios_apps = []
            missing = []
            for p in self.xcodeprojs:
                pbx = os.path.join(p, "project.pbxproj")
                if not os.path.lexists(pbx):
                    missing.append(p)
                    continue
                text = self._read_text(pbx)
                if text is None:
                    continue  # reported as not scanned
                near = os.path.join(os.path.dirname(p), "")
                if self.IOS_PROJECT.search(text) or ("SDKROOT" not in text and any(
                        self.IOS_PROJECT.search(self._read_text(c) or "") for c in self.xcconfigs
                        if c.startswith(near))):
                    self._ios_apps.append(p)
            for p in missing if not self._ios_apps else ():
                self._not_scanned(p, "Xcode project without a project.pbxproj; the iOS rules were not checked "
                                     "(generate the project first)")
        return self._ios_apps

    SECURE_ENTRY = r"(?:\.\s*(?:isSecureTextEntry|secureTextEntry)\s*=\s*(?:true|YES)\b|\s+setSecureTextEntry\s*:\s*YES\b)"

    def _scan_storyboards(self) -> None:
        """PIN and seed fields of a storyboard, known by their outlet or placeholder."""
        native = [s for s in self.sources if s.lang in ("swift", "objc")]
        for path in self.storyboards:
            if (root := self._ios_scene(path)) is None:
                continue
            text = decode_text(self._read_bytes(path) or b"") or ""
            outlets: dict[str, list[str]] = {}
            for outlet in root.iter("outlet"):
                outlets.setdefault(outlet.get("destination", ""), []).append(outlet.get("property", ""))
            for field in root.iter("textField"):
                ident = field.get("id", "")
                # `delegate` and the like connect other objects; an outlet to the field carries its name.
                names = outlets.get(ident, []) if ident else []
                label = " ".join([*names, field.get("placeholder", "")])
                if not sensitive_input(label):
                    continue
                traits = field.find("textInputTraits")
                traits = {} if traits is None else traits.attrib
                if traits.get("secureTextEntry") == "YES":
                    continue
                if set(words(label)) & {"pin", "password", "passcode"}:
                    kind = field.get("customClass")
                    if any(re.search(r"(?<!\w)_?" + re.escape(n) + r"\s*[?!]?\s*" + self.SECURE_ENTRY, s.skel)
                           for n in names for s in native) or kind and any(
                            re.search(r"(?<!\w)(?:isSecureTextEntry|secureTextEntry)\s*=\s*(?:true|YES)\b", s.skel)
                            for s in native if any(t[1] == kind for t in self._file_types(s))):
                        continue
                    problem = "turn on Secure Text Entry"
                elif traits.get("autocorrectionType") == "no" or any(
                        re.search(r"(?<!\w)_?" + re.escape(n) + r"\s*[?!]?\s*\.\s*autocorrectionType\s*=\s*"
                                  r"(?:\.no\b|UITextAutocorrectionTypeNo\b)", s.skel) for n in names for s in native):
                    continue
                else:
                    problem = "set Correction to No"
                pos = text.find(f'id="{ident}"') if ident else -1
                self.add("pin-keyboard", path, text[:pos].count("\n") + 1 if pos >= 0 else None,
                         f"Text field {next(iter(names), '') or repr(field.get('placeholder', ''))} in a storyboard: {problem}",
                         severity="warning")

    def scan_ios(self) -> None:
        self._scan_storyboards()
        apps = self.ios_apps()
        if not apps:
            return
        self._scan_file_sharing(apps)
        self._scan_file_protection()
        backup = re.compile(r"isExcludedFromBackup|NSURLIsExcludedFromBackupKey|[eE]xclude[ds]?FromBackup")
        # A line that turns the exclusion off is not evidence: `isExcludedFromBackup = false`, `@NO forKey:…`.
        off = re.compile(r"=\s*false\b|:\s*false\b|@NO\b|@\(NO\)|\bNO\s*forKey")
        # Neither is reading it: `resourceValues(forKeys: [.isExcludedFromBackupKey])`, `values.isExcludedFromBackup ??`.
        read = re.compile(r"resourceValues\s*\(\s*forKeys\s*:[^)]*$")

        def excludes(code: str, swift: bool) -> bool:
            for m in backup.finditer(code):
                a, b = code.rfind("\n", 0, m.start()) + 1, code.find("\n", m.end())
                if off.search(code[a:b if b >= 0 else len(code)]) or read.search(code[a:m.start()]):
                    continue
                if swift and m.group(0) == "isExcludedFromBackup" and not re.match(
                        r"Key\b|\s*=(?!=)|\s*\(", code[m.end():m.end() + 20]):
                    continue
                return True
            return False

        if not any(excludes(s.code, s.lang == "swift") for s in self.sources):
            self.add("ios-backup", apps[0], None,
                     "Nothing in the code excludes files from iCloud/iTunes backup (isExcludedFromBackup)")
        else:
            self._judge_ios_exclusions()
        # A lifecycle hook alone changes nothing on screen: a drawing construct must sit next to it. Names such as
        # onBlur, "Privacy Policy", placeholder or Overlay.of are everywhere and prove nothing.
        hook = re.compile(r"AppLifecycleState\.inactive|AppState\.addEventListener")
        cover = re.compile(r"BackdropFilter|ImageFilter\.blur|ImageFiltered|UIBlurEffect|UIVisualEffectView|"
                           r"\bblurRadius\b|\bBlurView\b|\w*(?:PrivacyScreen|PrivacyCover|PrivacyShield|CoverScreen|"
                           r"CoverWidget|CoverView)\w*")
        # The same in Swift and Objective-C. A blur in a file without a hook counts if the app has a hook elsewhere (the
        # cover is often a view class of its own); without any hook it is decoration.
        native_hook = re.compile(r"\b(?:scene|application)WillResignActive|\b(?:scene|application)DidEnterBackground|"
                                 r"[wW]illResignActiveNotification|[dD]idEnterBackgroundNotification|"
                                 r"[wW]illDeactivateNotification|\bscenePhase\b")
        blur = re.compile(r"UIVisualEffectView|UIBlurEffect|ignoreSnapshotOnNextApplicationLaunch|"
                          r"\.privacySensitive\(")
        native_cover = re.compile(r"\.overlay\b|\.blur\s*\(|\.addSubview\s*\(|\baddSubview\s*:|\.redacted\s*\(|"
                                  r"\.opacity\s*\(|\bZStack\b|\.isHidden\s*=\s*false")

        def near(code: str, hooks: re.Pattern, covers: re.Pattern) -> bool:
            return any(covers.search(code[max(0, h.start() - COVER_NEAR):h.end() + COVER_NEAR])
                       for h in hooks.finditer(code))

        native = [s for s in self.sources if s.lang in ("swift", "objc")]
        others = [s for s in self.sources if s.lang not in ("swift", "objc")]
        hooked = any(native_hook.search(s.skel) for s in native)
        if not any("ignoreSnapshotOnNextApplicationLaunch" in s.skel or (hooked and blur.search(s.skel))
                   or near(s.skel, native_hook, native_cover) for s in native) \
                and not any(near(s.code, hook, cover) for s in others) \
                and not self._dep(
            ("screen_protector", "secure_application", "privacy_screen", "flutter_privacy_screen",
             "react-native-privacy-snapshot")
        ):
            self.add("ios-snapshot", apps[0], None, "No blur or cover for the app-switcher snapshot found")

    SHARED_KEYS = ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace")

    def _scan_file_sharing(self, apps: list[str]) -> None:
        """Documents opened to the Files app and to a computer while the vault is, or may be, in it."""
        paths = [v[2] for v in self.vault_paths(("swift", "dart"), self.IOS_DIRS)]
        if paths and all(p is not None and p[:1] != ("Documents",) for p in paths):
            return
        where = "the vault is in it" if any(paths) else "keep the vault out of it"
        for path in self.info_plists:
            if (data := self._read_bytes(path)) is None:
                continue
            if (info := parse_plist(data)) is None:
                self._not_scanned(path, "Could not parse the property list; it was not checked")
                continue
            for key in self.SHARED_KEYS:
                if info.get(key) is True:
                    at = data.find(key.encode())
                    line = data.count(b"\n", 0, at) + 1 if at >= 0 and not data.startswith(b"bplist") else None
                    self._add_sharing(path, line, key, where)
                    break
        for app in apps:
            pbx = os.path.join(app, "project.pbxproj")
            text = self._read_text(pbx) or ""
            if m := re.search(rf"\bINFOPLIST_KEY_({'|'.join(self.SHARED_KEYS)})\s*=\s*YES\b", text):
                self._add_sharing(pbx, text.count("\n", 0, m.start()) + 1, m.group(1), where)

    PROTECTION_KEY = "com.apple.developer.default-data-protection"
    NO_PROTECTION = re.compile(r"\bFileProtectionType\s*\.\s*none\b|\bNSFileProtectionNone\b|\.\s*noFileProtection\b|"
                               r"\bNSDataWritingFileProtectionNone\b|\bprotectionKey\s*:\s*\.\s*none\b")

    def _scan_file_protection(self) -> None:
        for path in self.entitlements:
            if (data := self._read_bytes(path)) is None:
                continue
            if (info := parse_plist(data)) is None:
                self._not_scanned(path, "Could not parse the property list; it was not checked")
            elif info.get(self.PROTECTION_KEY) == "NSFileProtectionNone":
                at = data.find(self.PROTECTION_KEY.encode())
                self.add("ios-protection", path, data.count(b"\n", 0, at) + 1 if at >= 0 else None,
                         "The entitlement turns file protection off for every file of the app")
        for src in self.sources:
            if src.lang in ("swift", "objc"):
                for m in self.NO_PROTECTION.finditer(src.skel):
                    if not re.search(r"[=!]=\s*$|\bcase\s*$", src.line_before(m.start())):
                        self.add_at("ios-protection", src, m.start(), "File protection is turned off here; keep the vault and "
                                    "the SDK files out of it")

    def _add_sharing(self, path: str, line: int | None, key: str, where: str) -> None:
        self.add("ios-backup", path, line, f"{key} opens the Documents folder to the Files app or a computer: {where}; "
                 "Application Support is not shared", severity="warning")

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
            if any(re.search(r"^[ \t]+" + re.escape(n) + r"[ \t]*:", t, re.M) for n in names):
                return True
        for dirpath in {os.path.dirname(s.path) for s in self.sources} | {self.root}:
            pj = os.path.join(dirpath, "package.json")
            if os.path.lexists(pj):
                t = self._read_text(pj) or ""
                if any(f'"{n}"' in t for n in names):
                    return True
        return False

    # ---- suppression
    IGNORE = re.compile(r"duress-check:\s*ignore")
    IGNORE_LIST = re.compile(r"\[([\w,\s-]*)\](?![\w\[])")

    def _ignores(self, text: str, spans: list[tuple[int, int]]) -> dict[int, list[tuple[set[str] | None, bool]]]:
        """Line number -> (rules ignored there, None for all of them; valid) for the ignore comments in `spans`.
        A trailing comment covers its own line; a comment on lines of its own covers the next line."""
        out: dict[int, list] = {}
        for a, b in spans:
            comment = text[a:b]
            if "duress-check:" not in comment:
                continue
            before = text[text.rfind("\n", 0, a) + 1:a].strip()
            stop = text.find("\n", b)
            alone = before in ("", "{") and text[b:stop if stop >= 0 else len(text)].strip() in ("", "}")
            first = text.count("\n", 0, a) + 1
            last = first + comment.count("\n")
            for m in self.IGNORE.finditer(comment):
                eol = comment.find("\n", m.end())
                rest = comment[m.end():eol if eol >= 0 else len(comment)]
                rest = rest.removesuffix("*/").removesuffix("-->").strip()
                rules, valid = None, not rest
                if listed := self.IGNORE_LIST.match(rest):
                    rules = {r.strip() for r in listed.group(1).split(",")}
                    valid = rules <= RULES.keys()
                line = first + comment.count("\n", 0, m.start())
                for covered in ({line, last + 1} if alone else {line}):
                    out.setdefault(covered, []).append((rules, valid))
        return out

    def suppress(self, ignore: set[str], inline: bool = True) -> None:
        kept: list[Finding] = []
        sources = {s.path: s for s in self.sources + self.sql_files}
        cache: dict[str, dict] = {}
        invalid: set[tuple[str, int]] = set()
        for f in self.findings:
            if f.rule in ignore:
                self.ignored["options"][f.rule] += 1
                continue
            path = os.path.join(self.root, f.path)
            if inline and f.line and path not in cache:
                if path in sources:
                    cache[path] = self._ignores(sources[path].text, sources[path].comments)
                else:
                    text = decode_text(self._read_bytes(path) or b"") or ""
                    cache[path] = self._ignores(text, [m.span() for m in re.finditer(r"<!--.*?-->", text, re.S)])
            near = cache[path].get(f.line, []) if inline and f.line else []
            if any(valid and (rules is None or f.rule in rules) for rules, valid in near):
                self.ignored["comments"][f.rule] += 1
                continue
            kept.append(f)
            if any(not valid for _, valid in near) and (path, f.line) not in invalid:
                invalid.add((path, f.line))
                if "ignore-comment" in ignore:
                    self.ignored["options"]["ignore-comment"] += 1
                else:
                    kept.append(Finding("ignore-comment", "warning", f.path, f.line, "The ignore comment here names no "
                                        "rule the tool knows or is written differently, so it ignores nothing"))
        self.findings = kept

    def run(self, ignore: set[str] | None = None, inline_ignores: bool = True) -> list[Finding]:
        self.discover()
        self.check_platforms()
        self.scan_sources()
        self.scan_android()
        self.scan_ios()
        self.scan_background()
        self.suppress(ignore or set(), inline_ignores)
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
    notes: list[str] | None = None  # what the check ignored or did not compare; never changes the verdict
    run_id: str = ""
    no_state: bool | None = None  # a PIN scenario run without persistentState
    missing_outcomes: list[str] | None = None  # timing outcomes of TIMING_OUTCOMES the report did not measure


# Bounds for the notes of a report: the library writes at most four, each on one line.
MAX_NOTES = 20
MAX_NOTE = 4000
# The library's own notes, for the formats that show no text from the app (a note can name the app's settings).
KNOWN_NOTES = ("no restart", "no baseline", "no baselineState", "no prepare")
HIDDEN_KEYS = re.compile(r"ignoreStateKeys .* hid (\d{1,9}) state keys", re.S)


def _notes(r: dict, where: str) -> list[str]:
    notes = r.get("notes", [])
    if not isinstance(notes, list) or len(notes) > MAX_NOTES or not all(
            isinstance(n, str) and n.strip() and len(n) <= MAX_NOTE for n in notes):
        raise ReportError(f"{where}: \"notes\" must be a list of at most {MAX_NOTES} non-empty strings of up to "
                          f"{MAX_NOTE} characters")
    return notes


def note_label(note: str) -> str:
    """A note in fixed words, without anything the app wrote."""
    if m := HIDDEN_KEYS.match(note):
        return f"ignoreStateKeys hid {m.group(1)} state keys"
    head = note.split(":", 1)[0]
    return head if head in KNOWN_NOTES else "other note"


def _num(x) -> bool:
    """A finite JSON number (NaN or an infinity would slip past every comparison with the threshold)."""
    try:
        return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
    except OverflowError:  # an integer beyond the range of a float
        return False


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    """A JSON object whose keys are all different: with a repeated key, readers disagree on which value counts."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key appears twice")
    return out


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
    # Welch's t needs two samples, and an unlock takes time.
    if not all(2 <= o["n"] <= 10 ** 9 and 0 < o["median_ms"] <= 10 ** 9 for o in outcomes.values()):
        raise ReportError(f"{where}: unlock-timing report with impossible numbers: every outcome needs n >= 2 and a "
                          "median_ms above 0")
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
    fastest = min(o["median_ms"] for o in outcomes.values())
    if fastest < MIN_UNLOCK_MS:
        warnings.append(f"a median of {fastest:.0f} ms is below the default minimum unlock time of {MIN_UNLOCK_MS} ms: "
                        "the build that was measured had the padding off or lowered")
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
        r = json.loads(payload, parse_constant=_reject_constant, object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as e:
        raise ReportError(f"{where}: not valid JSON ({e.msg}); was the line cut by the log?") from None
    except ValueError as e:
        raise ReportError(f"{where}: not valid JSON ({e})") from None
    except RecursionError:
        raise ReportError(f"{where}: not a report (nested too deeply)") from None
    if not isinstance(r, dict):
        raise ReportError(f"{where}: a report must be a JSON object")
    if type(r.get("format")) is not int or r["format"] != REPORT_FORMAT:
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
    part.notes = _notes(r, where)
    return part


# A report line whose prefix was cut or changed on the way: it must not count as a line without a report.
DAMAGED_REPORT = re.compile(r"duress-check-report\s*:?\s*(?:\{|$)|"
                            r"\"check\"\s*:\s*\"(?:pin-scenario|unlock-timing)\"")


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
            elif DAMAGED_REPORT.search(line):
                raise ReportError(f"{name}:{i}: a report line without its \"{REPORT_PREFIX}\" prefix; was the line cut "
                                  "or changed by the log?")
    return parts


def combine(static: Part, device: list[Part], require_all: bool, strict: bool,
            run_id: str | None = None) -> tuple[list[Part], bool]:
    """All parts, one per run, with a `missing` entry for each part a device never ran; and whether the whole fails.

    Every device must run both device parts: one that ran on the iPhone says nothing about the Android build. A report
    without a device label belongs to the only device that has one. Reports from different runs in one call fail,
    since one of them is older than the other.

    With `require_all`, a PIN scenario without persistentState fails: the profile-revealing state outside the vault
    is the one thing the other checks cannot see; so does a timing report that did not measure every outcome (real,
    duress, panic and wrong): the pairs that matter are duress and panic against real. With `run_id`, a report from
    any other run fails, so an old log cannot stand in for this run."""
    runs = sorted({p.run_id for p in device})
    for p in device:
        if run_id is not None and p.run_id != run_id:
            p.result = "fail"
            p.failures = (p.failures or []) + [
                f"report is from run {p.run_id!r}, not {run_id!r}" if p.run_id else
                f"report has no run_id (expected {run_id!r}); pass --dart-define=DURESS_CHECK_RUN_ID={run_id} "
                "to flutter test"]
        elif run_id is None and len(runs) > 1:
            p.result = "fail"
            p.failures = (p.failures or []) + [
                f"the reports come from different runs ({', '.join(repr(r) if r else 'no run_id' for r in runs)}); "
                "pass the logs of one run"]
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
    names = list(dict.fromkeys(p.device for p in device))
    if len(names) == 2 and "" in names:
        names.remove("")
        for p in device:
            p.device = names[0]
    for name in names or [""]:
        for check in ("pin-scenario", "unlock-timing"):
            if not any(p.check == check and p.device == name for p in device):
                on = f" of {name or 'the device without a name'}" if len(names) > 1 else ""
                parts.append(Part(check, "missing", f"no report line for it in the device reports{on}", device=name))
    failed = any(p.result == "fail" or (require_all and p.result == "missing")
                 for p in parts)
    return parts, failed


def result_label(part: Part) -> str:
    return "NOT RUN" if part.result == "missing" else part.result.upper()


def report_parts_text(parts: list[Part], failed: bool, require_all: bool, out) -> None:
    print("\nIntegration checker: all parts", file=out)
    for p in parts:
        label = result_label(p)
        where = ", ".join(clean(x) for x in (p.device, p.source) if x)
        print(f"  {PARTS[p.check]:14} {label:9}{clean(p.summary)}{f' ({where})' if where else ''}", file=out)
        for f in p.failures or []:
            print(f"  {'':14} {'':9}FAIL: {clean(f)}", file=out)
        for w in p.warnings or []:
            print(f"  {'':14} {'':9}WARNING: {clean(w)}", file=out)
        for n in p.notes or []:
            print(f"  {'':14} {'':9}NOTE: {clean(n)}", file=out)
    bad = sum(p.result == "fail" for p in parts)
    missing = [PARTS[p.check] + (f" on {clean(p.device)}" if p.device else "") for p in parts if p.result == "missing"]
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


def left_out(sc: Scanner) -> str:
    """What the person who ran the scan or wrote the code left out, as counts: findings ignored by comments and
    options, and the number of --exclude globs. "" if nothing was."""
    out = []
    for how, label in (("comments", "comments"), ("options", "--ignore")):
        if sc.ignored[how]:
            rules = ", ".join(f"{r} x{n}" for r, n in sorted(sc.ignored[how].items()))
            out.append(f"{sum(sc.ignored[how].values())} finding(s) ignored by {label} ({rules})")
    if sc.excludes:
        out.append(f"{len(sc.excludes)} --exclude pattern(s)")
    return "Left out: " + "; ".join(out) if out else ""


def platforms(sc: Scanner) -> str:
    return f"Android app: {'yes' if sc.app_manifests() else 'no'}, iOS app: {'yes' if sc.ios_apps() else 'no'}"


def device_numbers(parts: list[Part]) -> dict[str, str]:
    """` (device 1)`… per device label when several devices reported: the label itself can hold app data."""
    names = list(dict.fromkeys(p.device for p in parts[1:]))
    return {n: f" (device {i})" if len(names) > 1 else "" for i, n in enumerate(names, 1)}


def report_text(sc: Scanner, findings: list[Finding], failed: bool, out, combined: bool = False) -> None:
    android = [sc.rel(p) for p in sc.app_manifests()]
    ios = [sc.rel(p) for p in sc.ios_apps()]
    flutter = any(s.lang == "dart" for s in sc.sources)
    print(f"duress-check {VERSION}: {clean(sc.root)}", file=out)
    print(f"  Android app: {clean(', '.join(android)) or 'none'}; iOS app: {clean(', '.join(ios)) or 'none'}; "
          f"Dart sources: {'yes' if flutter else 'no'}; {sc.files_scanned} files scanned", file=out)
    if sc.skipped_tests:
        print(f"  Test files skipped by name: {sc.skipped_tests} (--include-tests)", file=out)
    if note := left_out(sc):
        print(f"  {note}", file=out)
    print(file=out)
    seen_rules = []
    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        print(f"{f.severity.upper():7} {f.rule:17} {clean(loc)}", file=out)
        print(f"        {clean(f.message)}", file=out)
        if f.snippet:
            print(f"        > {clean(f.snippet)}", file=out)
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


def report_summary(sc: Scanner, findings: list[Finding], parts: list[Part], failed: bool) -> None:
    # Use only fixed labels and counts. Device messages and source paths can include app data.
    print(f"{'FAIL' if failed else 'PASS'} | {sc.files_scanned} files | {parts[0].summary} | {platforms(sc)}")
    counts = Counter((f.severity, f.rule) for f in findings)
    for (severity, rule), count in sorted(counts.items()):
        print(f"  {severity.upper()} {rule} x{count} — {RULES[rule][1]}")
    if note := left_out(sc):
        print(f"  {note}")
    numbers = device_numbers(parts)
    for part in parts[1:]:
        label = result_label(part)
        print(f"  {PARTS[part.check]}{numbers[part.device]} {label} ({len(part.warnings or [])} warnings)")
        for n in part.notes or []:
            print(f"    note: {note_label(n)}")


def report_markdown(sc: Scanner, findings: list[Finding], parts: list[Part], failed: bool, strict: bool) -> None:
    # Keep all app-controlled strings out of pull request Markdown, including device labels.
    print(f"## duress-check — {'FAIL' if failed else 'PASS'}\n")
    print(f"{sc.files_scanned} files scanned · {parts[0].summary} · strict mode {'on' if strict else 'off'} · "
          f"{platforms(sc)}\n")
    if note := left_out(sc):
        print(f"{note}\n")
    numbers = device_numbers(parts)
    print("| Check | Result | Warnings |\n| --- | --- | ---: |")
    for part in parts:
        label = result_label(part)
        warnings = (sum(f.severity == "warning" for f in findings)
                    if part.check == "static-scan" else len(part.warnings or []))
        print(f"| {PARTS[part.check]}{numbers.get(part.device, '') if part.check != 'static-scan' else ''} | {label} | {warnings} |")
    notes = [f"- {PARTS[p.check]}{numbers.get(p.device, '')}: {note_label(n)}" for p in parts[1:] for n in p.notes or []]
    if notes:
        print("\nNot compared or ignored:\n\n" + "\n".join(notes))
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
    ap.add_argument("--no-inline-ignore", action="store_true",
                    help="do not let `duress-check: ignore` comments hide findings (for release checks)")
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
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a console that cannot show a character must not stop the report
            stream.reconfigure(errors="backslashreplace")
    if a.list_rules:
        for r, (sev, title, fix, sec) in RULES.items():
            print(f"{r:17} {sev:7} {title} ({sec})")
        return 0
    unknown = [r for r in a.ignore if r not in RULES]
    if unknown:
        print(f"duress-check: unknown rule(s): {clean(', '.join(unknown))} (see --list-rules)", file=sys.stderr)
        return 2
    if a.run_id is not None and not a.run_id.strip():
        print("duress-check: --run-id is empty (is the variable holding it set?)", file=sys.stderr)
        return 2
    if a.run_id is not None and not (a.all or a.device_report):
        print("duress-check: --run-id checks device reports: pass them with --device-report", file=sys.stderr)
        return 2
    if not os.path.isdir(a.path):
        print(f"duress-check: {clean(a.path)} is not a directory", file=sys.stderr)
        return 2
    try:
        device = read_device_reports(a.device_report)
    except ReportError as e:
        print(f"duress-check: {clean(e)}", file=sys.stderr)
        return 2
    combined = a.all or bool(a.device_report)
    sc = Scanner(a.path, include_tests=a.include_tests, excludes=a.exclude)
    findings = sc.run(set(a.ignore), inline_ignores=not a.no_inline_ignore)
    if sc.nothing_found():
        print(f"duress-check: no app source code, manifest or Xcode project found in {clean(sc.root)}; nothing was "
              "checked (is the path right, and is the code not under --exclude or a skipped directory?)",
              file=sys.stderr)
        return 2
    static_failed = any(f.severity == "error" or a.strict for f in findings)
    errors = sum(f.severity == "error" for f in findings)
    static = Part("static-scan", "fail" if static_failed else "pass",
                  f"{errors} error(s), {len(findings) - errors} warning(s)")
    parts, failed = combine(static, device, a.all, a.strict, a.run_id) if combined else ([static], static_failed)
    if a.summary:
        report_summary(sc, findings, parts, failed)
    elif a.format == "markdown":
        report_markdown(sc, findings, parts, failed, a.strict)
    elif a.json or a.format == "json":
        out = {
            "tool": "duress-check", "version": VERSION, "root": sc.root, "result": "fail" if failed else "pass",
            "files_scanned": sc.files_scanned, "test_files_skipped": sc.skipped_tests,
            "ignored": {how: dict(sorted(c.items())) for how, c in sc.ignored.items()},
            "options": {"ignore": sorted(set(a.ignore)), "exclude": a.exclude, "include_tests": a.include_tests,
                        "inline_ignores": not a.no_inline_ignore, "strict": a.strict},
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
