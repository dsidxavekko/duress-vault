"""Tests for the integration checker (tools/duress-check). Run: python3 tests/python/test_duress_check.py

Each test writes a small app tree into a temporary directory: a clean integration must pass with no findings, and
every planted leak must be reported by the right rule at the right line."""
import io
import json
import os
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "tools", "duress-check"))
import duress_check as dc  # noqa: E402

GOOD_MANIFEST = """\
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:allowBackup="false" android:dataExtractionRules="@xml/extraction">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
"""
GOOD_RULES = """\
<data-extraction-rules>
    <cloud-backup><exclude domain="file" path="."/></cloud-backup>
    <device-transfer><exclude domain="file" path="."/></device-transfer>
</data-extraction-rules>
"""
GOOD_KOTLIN = """\
class MainActivity : FlutterActivity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
object DeviceSecret {
    private const val ALIAS = "c7"
    fun get(): ByteArray {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).build()
        Log.i("Wallet", "device secret ready")
        return ks.getKey(ALIAS, null).encoded
    }
}
"""
GOOD_SWIFT = """\
import UIKit
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
  var cover: UIVisualEffectView?
  func sceneWillResignActive(_ scene: UIScene) {
    cover = UIVisualEffectView(effect: UIBlurEffect(style: .regular))
  }
}
func protect(_ url: URL) throws {
  var u = url
  var values = URLResourceValues()
  values.isExcludedFromBackup = true
  try u.setResourceValues(values)
  let q: [String: Any] = [kSecAttrService as String: "c7", kSecAttrAccount as String: "se"]
  _ = q
}
"""
GOOD_DART = """\
import 'package:duress/duress.dart';

// A comment may say decoy, duress or panic: comments are not shipped.
Future<String> vaultPath() async => '${(await getApplicationSupportDirectory()).path}/c7';

Future<void> open(String pin, Uint8List secret) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('currency', 'EUR');
  try {
    final s = Vault.withFile(path: await vaultPath(), config: VaultConfig(deviceSecret: secret))
        .unlock(pin: utf8.encode(pin));
    final db = File('${dir.path}/${s.blobName("bdk.sqlite")}');
    debugPrint('wallet opened');
  } on InvalidPinDuressException catch (e) {
    debugPrint('unlock failed: $e');
  }
  Clipboard.setData(ClipboardData(text: address));
  Clipboard.setData(ClipboardData(text: 'Copied: the key is safe'));
}

Widget pinField(TextEditingController c) => TextField(
  controller: c,
  obscureText: true,
  enableSuggestions: false,
  autocorrect: false,
  enableIMEPersonalizedLearning: false,
);

Widget nameField(TextEditingController c) => TextField(controller: c);
"""
PBXPROJ = "// !$*UTF8*$!\n{ buildSettings = { SDKROOT = iphoneos; }; }\n"


def write(root, files):
    for rel, content in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(content) if content.startswith("\n") else content)


def good_app():
    return {
        "pubspec.yaml": "name: w\ndependencies:\n  flutter:\n    sdk: flutter\n  duress:\n",
        "lib/main.dart": GOOD_DART,
        "android/app/src/main/AndroidManifest.xml": GOOD_MANIFEST,
        "android/app/src/main/res/xml/extraction.xml": GOOD_RULES,
        "android/app/src/main/kotlin/w/MainActivity.kt": GOOD_KOTLIN,
        "ios/Runner.xcodeproj/project.pbxproj": PBXPROJ,
        "ios/Runner/SceneDelegate.swift": GOOD_SWIFT,
    }


def scan(files, **kw):
    with tempfile.TemporaryDirectory() as d:
        write(d, files)
        ignore = kw.pop("ignore", set())
        return dc.Scanner(d, **kw).run(ignore)


def rules(findings):
    return sorted((f.rule, os.path.basename(f.path), f.line) for f in findings)


class CleanApp(unittest.TestCase):
    def test_clean_integration_passes(self):
        self.assertEqual(rules(scan(good_app())), [])

    def test_long_qualifier_chain_scans_fast(self):
        # Spaces around `.` in a long chain made the qualifier regex backtrack exponentially (hours on 120 chars).
        files = good_app()
        files["lib/chain.dart"] = "void f() { " + "a  ." * 40 + "a  ! b(); }\n"
        start = time.monotonic()
        scan(files)
        self.assertLess(time.monotonic() - start, 5)

    def test_long_chain_in_an_sdk_path_scans_fast(self):
        # The `receiver.blobName(` token backtracked exponentially on `A .A .A …(` (CodeQL).
        files = good_app()
        files["lib/sdk.dart"] = ("Future<void> f() async { final db = File('${(await getApplicationSupportDirectory())"
                                 ".path}/' + A" + " .A" * 40 + "(x) + s.blobName('bdk.sqlite')); }\n")
        start = time.monotonic()
        scan(files)
        self.assertLess(time.monotonic() - start, 5)

    def test_name_declarations_and_uses_scan_fast(self):
        # The declaration words, `name ( ) =` and `blobName(` patterns must not backtrack on long runs.
        files = good_app()
        files["lib/names.dart"] = (
            "class N { static const walletDb = 'wallet.db'; }\n"
            "void a() { val " + "a?.b " * 20000 + "; }\n"
            "void b() { " + "x ( " * 1000 + "; }\n"
            "void c() { get " + "a " * 20000 + "; }\n"
            "void d() { s.blobName(" + " " * 50000 + "); }\n"
            "void e() { final p = (await getApplicationSupportDirectory()).path + walletDb;" + " " * 50000 + "}\n"
            "void f() { final x = " + "walletDb ( ) " * 100 + "; }\n")
        start = time.monotonic()
        scan(files)
        # About 2 s locally and grows linearly with the input; the bound catches backtracking, not slow runners.
        self.assertLess(time.monotonic() - start, 20)

    def test_member_chain_root_is_linear(self):
        # A regex for the receiver of a member backtracked exponentially on `A.A .A .A …(` (CodeQL).
        start = time.monotonic()
        for chain in ("A.A" + " .A" * 100000 + "(", "A.A" + " .A" * 100000):
            dc.Scanner._chain_root(chain)
        self.assertLess(time.monotonic() - start, 5)
        for before, root in (("paths", True), ("x = Store", True), ("a ?. b", True), ("this.dir", True),
                             ("File(x)", False), ("ctx.getFilesDir()", False), (".x1", True), ("1x1", True),
                             ("context", False)):
            self.assertEqual(dc.Scanner._chain_root(before), root, before)


class Words(unittest.TestCase):
    def test_revealing_words(self):
        for s in ["isDuressEnabled", "decoy_wallet.db", "PANIC_PIN", "activeProfileId", "realPin", "profile_count",
                  "hasHiddenWallet", "pinCount", "wipe_real"]:
            self.assertIsNotNone(dc.revealing(s), s)

    def test_neutral_words(self):
        for s in ["profile_name", "currency", "real time", "c7", "InvalidPinDuressException",
                  "package:duress/duress.dart", "duress/v1/device-secret", "wallet opened", "wipe cache"]:
            self.assertIsNone(dc.revealing(s), s)


class DartLeaks(unittest.TestCase):
    def test_dart_leaks(self):
        app = good_app()
        app["lib/leaks.dart"] = """\
Future<void> leaks(SharedPreferences prefs, int profileId, String mnemonic) async {
  await prefs.setBool('isDecoyEnabled', true);
  await prefs.setInt(
    'pin_count',
    3,
  );
  final a = File('${dir.path}/decoy.sqlite');
  final b = File('${dir.path}/wallet_$profileId.db');
  debugPrint('opened decoy profile');
  Clipboard.setData(ClipboardData(text: mnemonic));
  final v = Vault.withFile(path: p, config: VaultConfig(minUnlockMs: 750));
  await storage.write(key: 'duress_pin_set', value: 'yes');
  const name = 'hidden_wallet.json';
}

Widget pin() => TextField(obscureText: true);
Widget seed() => TextField(key: Key('seedPhrase'), enableIMEPersonalizedLearning: false);
Widget auto(TextEditingController c) => TextField(
  obscureText: true,
  enableSuggestions: false,
  autocorrect: false,
  enableIMEPersonalizedLearning: false,
  onChanged: (v) { if (v.length == 6) submit(v); },
);
Widget pinput() => Pinput(length: 6, onCompleted: (pin) => unlock(pin));
"""
        self.assertEqual(rules(scan(app)), [
            ("clipboard-seed", "leaks.dart", 10),
            ("device-secret", "leaks.dart", 11),
            ("file-name", "leaks.dart", 7),
            ("file-name", "leaks.dart", 13),
            ("log-leak", "leaks.dart", 9),
            ("per-profile-name", "leaks.dart", 8),
            ("pin-auto-submit", "leaks.dart", 18),
            ("pin-auto-submit", "leaks.dart", 25),
            ("pin-keyboard", "leaks.dart", 16),
            ("pin-keyboard", "leaks.dart", 17),
            ("storage-key", "leaks.dart", 2),
            ("storage-key", "leaks.dart", 3),
            ("storage-key", "leaks.dart", 12),
        ])

    def test_clipboard_and_log_forms(self):
        app = good_app()
        app["lib/more.dart"] = """\
void f(Wallet wallet, Uint8List keyBytes, List<String> words) {
  Clipboard.setData(ClipboardData(text: '${stringify(secret)}'));
  Clipboard.setData(ClipboardData(text: keyBytes));
  Clipboard.setData(ClipboardData(text: words.join(' ')));
  final m = wallet.mnemonic;
  final copy = m;
  Clipboard.setData(ClipboardData(text: copy));
  Clipboard.setData(ClipboardData(text: wallet.receiveAddress));
  debugPrintSynchronously('decoy opened');
  log?.call('panic used');
  onLog?.call('decoy opened');
}
"""
        app["android/app/src/main/kotlin/w/More.kt"] = """\
fun g() {
    Timber.tag("x").w("decoy opened")
    val mac = Mac.getInstance("HmacSHA256").apply { init(ks.getKey(alias, null)) }
}
"""
        self.assertEqual(rules(scan(app)), [
            ("clipboard-seed", "more.dart", 2),
            ("clipboard-seed", "more.dart", 3),
            ("clipboard-seed", "more.dart", 4),
            ("clipboard-seed", "more.dart", 7),
            ("log-leak", "More.kt", 2),
            ("log-leak", "more.dart", 9),
            ("log-leak", "more.dart", 10),
        ])

    def test_names_judged_by_value(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/Paths.kt"] = """\
object ProfilePaths {
    const val REAL_DIR = "r"
    const val DECOY_DIR = "decoy"
}
class Ui(val context: Context) {
    val hidden = booleanPreferencesKey("hidden")
    val tokens = stringSetPreferencesKey("hidden_tokens")
    val wallet = booleanPreferencesKey("hidden_wallet")
    val label = context.getString(R.string.decoy_address)
    val a = File(context.noBackupFilesDir, ProfilePaths.REAL_DIR)
    val b = File(context.noBackupFilesDir, ProfilePaths.DECOY_DIR)
    val c = File(context.noBackupFilesDir, decoyStorage().name("x"))
}
"""
        f = scan(app)
        self.assertEqual(sorted((x.rule, x.severity, x.line) for x in f if x.path.endswith("Paths.kt")), [
            ("file-name", "error", 11),
            ("file-name", "warning", 12),
            ("storage-key", "error", 8),
        ])

    def test_tear_offs_editable_text_and_long_calls(self):
        app = good_app()
        filler = "".join(f"    Text('row {i}'),\n" for i in range(400))  # pushes the last argument past 4000 chars
        app["lib/fields.dart"] = f"""\
void _onPinChanged(String v) {{
  if (v.length == 6) submit(v);
}}

Widget a() => TextField(obscureText: true, enableSuggestions: false, autocorrect: false,
    enableIMEPersonalizedLearning: false, onChanged: _onPinChanged);
Widget b(TextEditingController c, FocusNode f) => EditableText(controller: c, focusNode: f, obscureText: true,
    style: s, cursorColor: k, backgroundCursorColor: k);
Widget c() => TextField(
  obscureText: true,
  decoration: InputDecoration(helper: Column(children: [
{filler}  ])),
  enableSuggestions: false,
  autocorrect: false,
  enableIMEPersonalizedLearning: false,
);
"""
        self.assertEqual(rules(scan(app)), [
            ("pin-auto-submit", "fields.dart", 5),
            ("pin-keyboard", "fields.dart", 7),
        ])

    def test_missing_suggestions_only_is_a_warning(self):
        app = good_app()
        app["lib/f.dart"] = "Widget f() => TextField(obscureText: true, enableIMEPersonalizedLearning: false);\n"
        f = scan(app)
        self.assertEqual([(x.rule, x.severity) for x in f], [("pin-keyboard", "warning")])
        self.assertIn("enableSuggestions, autocorrect", f[0].message)

    def test_expressions_count_as_set(self):
        app = good_app()
        app["lib/f.dart"] = ("Widget f(bool pin) => TextField(obscureText: pin, enableSuggestions: !pin, "
                             "autocorrect: !pin, enableIMEPersonalizedLearning: !pin);\n")
        self.assertEqual(rules(scan(app)), [])

    def test_strings_and_comments_do_not_confuse_the_parser(self):
        app = good_app()
        app["lib/f.dart"] = """\
// prefs.setBool('decoy', true);
/* File('decoy.db') /* nested */ debugPrint('panic'); */
final s = 'a ) string with ( parens and "quotes"';
final r = r'raw \\ string';
void f() { prefs.setString('lang', s + ')'); }
"""
        self.assertEqual(rules(scan(app)), [])

    def test_escaped_quotes(self):
        app = good_app()
        app["lib/f.dart"] = "void f() { prefs.setString('k', 'a\\') b'); prefs.setBool('decoy', true); }\n"
        app["ios/Runner/F.swift"] = 'func f() { let s = "a\\") \\(x) b"; UserDefaults.standard.set(1, forKey: "decoy") }\n'
        self.assertEqual(rules(scan(app)), [("storage-key", "F.swift", 1), ("storage-key", "f.dart", 1)])

    def test_inline_ignore(self):
        app = good_app()
        app["lib/f.dart"] = """\
// duress-check: ignore[log-leak] -- the word is a product name here
void f() { debugPrint('Panic Button Ltd.'); }
void g() { debugPrint('decoy'); } // duress-check: ignore
void h() { debugPrint('decoy'); } // duress-check: ignore[storage-key]
"""
        self.assertEqual(rules(scan(app)), [("log-leak", "f.dart", 4)])

    def test_tests_are_skipped_unless_asked(self):
        app = good_app()
        app["test/vault_test.dart"] = "void t() { debugPrint('decoy'); }\n"
        app["lib/vault_test.dart"] = "void t() { debugPrint('decoy'); }\n"
        self.assertEqual(rules(scan(app)), [])
        self.assertEqual(len(scan(app, include_tests=True)), 2)

    def test_generated_bindings_are_skipped(self):
        app = good_app()
        app["lib/src/duress_ffi.dart"] = "void t() { print('DuressDecoy'); VaultConfig(); }\n"
        self.assertEqual(rules(scan(app)), [])


class AndroidLeaks(unittest.TestCase):
    def test_kotlin_leaks(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/Leaks.kt"] = """\
fun leaks(ctx: Context, profileId: Int) {
    ctx.getSharedPreferences("prefs", 0).edit().putBoolean("duress_enabled", true).apply()
    val spec = KeyGenParameterSpec.Builder("decoy_key", KeyProperties.PURPOSE_SIGN).build()
    ks.getKey("wallet_" + profileId, null)
    Log.d(TAG, "panic pin entered")
    Timber.i("unlocked real wallet")
    val db = ctx.getDatabasePath("decoy.db")
    val clip = ClipData.newPlainText("seed", words)
    val config = VaultConfig(deviceSecret = null, minUnlockMs = 750u)
}
"""
        # The `decoy.db` database is also an SDK-style file in the data directory that the good rules do not exclude.
        self.assertEqual(rules(scan(app)), [
            ("android-backup", "AndroidManifest.xml", 2),
            ("clipboard-seed", "Leaks.kt", 8),
            ("device-secret", "Leaks.kt", 9),
            ("file-name", "Leaks.kt", 7),
            ("keystore-alias", "Leaks.kt", 3),
            ("log-leak", "Leaks.kt", 5),
            ("log-leak", "Leaks.kt", 6),
            ("per-profile-name", "Leaks.kt", 4),
            ("storage-key", "Leaks.kt", 2),
        ])

    def manifest(self, app_attrs, rules_xml=None, legacy_xml=None):
        app = good_app()
        app["android/app/src/main/AndroidManifest.xml"] = GOOD_MANIFEST.replace(
            'android:allowBackup="false" android:dataExtractionRules="@xml/extraction"', app_attrs)
        del app["android/app/src/main/res/xml/extraction.xml"]
        if rules_xml:
            app["android/app/src/main/res/xml/extraction.xml"] = rules_xml
        if legacy_xml:
            app["android/app/src/main/res/xml/legacy.xml"] = legacy_xml
        return [(f.rule, f.severity, f.line) for f in scan(app)], scan(app)

    def test_default_backup_is_an_error(self):
        f, raw = self.manifest("")
        self.assertEqual(f, [("android-backup", "error", 2)])
        self.assertIn("cloud backup", raw[0].message)
        self.assertIn("Android 11", raw[0].message)

    def test_allow_backup_false_without_transfer_rules_is_a_warning(self):
        f, raw = self.manifest('android:allowBackup="false"')
        self.assertEqual(f, [("android-backup", "warning", 2)])
        self.assertIn("device-to-device", raw[0].message)

    def test_rules_without_device_transfer(self):
        cloud_only = "<data-extraction-rules><cloud-backup><exclude domain=\"file\" path=\".\"/></cloud-backup>" \
                     "</data-extraction-rules>"
        f, _ = self.manifest('android:allowBackup="false" android:dataExtractionRules="@xml/extraction"', cloud_only)
        self.assertEqual(f, [("android-backup", "warning", 2)])
        f, raw = self.manifest('android:dataExtractionRules="@xml/extraction" android:fullBackupContent="@xml/legacy"',
                               cloud_only, '<full-backup-content><exclude domain="file" path="."/></full-backup-content>')
        self.assertEqual(f, [("android-backup", "error", 2)])
        self.assertIn("device-to-device", raw[0].message)
        self.assertNotIn("cloud backup", raw[0].message)

    def test_backup_on_with_all_rules_passes(self):
        f, _ = self.manifest('android:dataExtractionRules="@xml/extraction" android:fullBackupContent="@xml/legacy"',
                             GOOD_RULES, '<full-backup-content><exclude domain="file" path="."/></full-backup-content>')
        self.assertEqual(f, [])

    def test_backup_on_with_missing_rules_file(self):
        f, raw = self.manifest('android:dataExtractionRules="@xml/extraction" android:fullBackupContent="@xml/legacy"')
        self.assertEqual(f, [("android-backup", "error", 2)])
        self.assertIn("rules file not found", raw[0].message)

    def vault_rules(self, kotlin, cloud, transfer=None, attrs='android:dataExtractionRules="@xml/extraction" '
                    'android:fullBackupContent="@xml/legacy"', legacy=None, extra=None):
        """Findings for an app whose vault is opened by `kotlin` (instead of the Dart vaultPath()) and backed up
        under the given rules sections."""
        app = good_app()
        app["lib/main.dart"] = GOOD_DART.replace("Vault.withFile(path: await vaultPath(), ", "Vault.open(")
        app["android/app/src/main/kotlin/w/Store.kt"] = kotlin
        app.update(extra or {})
        app["android/app/src/main/AndroidManifest.xml"] = GOOD_MANIFEST.replace(
            'android:allowBackup="false" android:dataExtractionRules="@xml/extraction"', attrs)
        app["android/app/src/main/res/xml/extraction.xml"] = (
            f"<data-extraction-rules><cloud-backup>{cloud}</cloud-backup>"
            f"<device-transfer>{transfer if transfer is not None else cloud}</device-transfer></data-extraction-rules>")
        app["android/app/src/main/res/xml/legacy.xml"] = f"<full-backup-content>{legacy or cloud}</full-backup-content>"
        found = [f for f in scan(app) if f.rule == "android-backup"]
        return [(f.severity, f.line) for f in found], [f.message for f in found]

    KOTLIN_VAULT = """\
fun open(context: Context, config: VaultConfig): Vault {
    val dir = File(context.filesDir, "s").apply { mkdirs() }
    return Vault.withFile(File(dir, "c7").path, config)
}
"""

    def test_rules_that_exclude_the_vault_directory_pass(self):
        for rule in ('<exclude domain="file" path="s"/>',
                     '<exclude domain="file" path="./s/"/>', '<exclude domain="root" path="files/s"/>',
                     '<exclude domain="file"/>', '<include domain="sharedpref" path="settings.xml"/>'):
            with self.subTest(rule=rule):
                self.assertEqual(self.vault_rules(self.KOTLIN_VAULT, rule), ([], []))

    def test_excluding_only_the_vault_file_leaves_its_siblings_in(self):
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s/c7"/>')
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("c7.tmp", msg[0])
        self.assertIn("c7.lock", msg[0])
        self.assertIn("exclude the directory files/s", msg[0])
        # Only the rules that name just the file are reported.
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s/c7"/>',
                                  transfer='<exclude domain="file" path="s"/>', legacy='<exclude domain="file" path="s"/>')
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("cloud backup", msg[0])
        self.assertNotIn("device-to-device", msg[0])

    def test_excluding_the_siblings_too_is_enough(self):
        f, _ = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s/c7"/>'
                                '<exclude domain="file" path="s/c7.tmp"/><exclude domain="file" path="s/c7.lock"/>')
        self.assertEqual(f, [])
        f, _ = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s/c7"/>'
                                '<exclude domain="file" path="s/c7.tmp"/>')
        self.assertEqual(f, [("warning", 2)])

    def test_sibling_warning_is_not_repeated_per_call_site(self):
        f, _ = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s/c7"/>',
                                extra={"android/app/src/main/kotlin/w/Again.kt": self.KOTLIN_VAULT})
        self.assertEqual(f, [("warning", 2)])

    def test_rules_that_leave_the_vault_out_are_an_error(self):
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="wallet.db"/>',
                                  legacy='<exclude domain="file" path="s"/>')
        self.assertEqual(f, [("error", 2)])
        self.assertIn("files/s/c7", msg[0])
        self.assertIn("Store.kt:3", msg[0])
        self.assertIn("cloud backup", msg[0])
        self.assertIn("device-to-device transfer", msg[0])
        self.assertNotIn("Android 11", msg[0])
        # An include of the whole files domain copies the vault even with other files excluded.
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<include domain="file" path="."/>'
                                  '<exclude domain="database" path="s"/>')
        self.assertEqual(f, [("error", 2)])

    def test_allow_backup_false_checks_only_device_transfer(self):
        attrs = 'android:allowBackup="false" android:dataExtractionRules="@xml/extraction"'
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="x"/>',
                                  '<exclude domain="database" path="s"/>', attrs=attrs)
        self.assertEqual(f, [("error", 2)])
        self.assertIn("from: device-to-device transfer", msg[0])
        self.assertEqual(self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="x"/>',
                                          '<exclude domain="file" path="s"/>', attrs=attrs), ([], []))

    KOTLIN_SDK = """\
fun open(context: Context, config: VaultConfig, session: Session): Vault {
    val dir = File(context.filesDir, "s").apply { mkdirs() }
    %s
    return Vault.withFile(File(dir, "c7").path, config)
}
"""

    def test_sdk_file_next_to_the_vault_passes_with_the_directory_excluded(self):
        kotlin = self.KOTLIN_SDK % 'val db = File(dir, session.blobName("bdk.sqlite"))'
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="s"/>'), ([], []))

    def test_sdk_file_the_rules_still_back_up_is_an_error(self):
        kotlin = self.KOTLIN_SDK % 'val db = context.getDatabasePath(session.blobName("bdk.sqlite"))'
        f, msg = self.vault_rules(kotlin, '<exclude domain="file" path="s"/>')
        self.assertEqual(f, [("error", 2)])
        self.assertIn("SDK file at databases/bdk.sqlite", msg[0])
        self.assertIn("Store.kt:3", msg[0])
        # Excluding the databases directory covers it.
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="s"/><exclude domain="database"/>'),
                         ([], []))
        # A database named with a literal, from Dart's sqflite.
        dart = GOOD_DART.replace("Vault.withFile(path: await vaultPath(), ", "Vault.open(").replace(
            "debugPrint('wallet opened');", "await openDatabase(join(await getDatabasesPath(), 'wallet.db'));")
        f, msg = self.vault_rules(self.KOTLIN_VAULT, '<exclude domain="file" path="s"/>', extra={"lib/main.dart": dart})
        self.assertEqual(f, [("error", 2)])
        self.assertIn("databases/wallet.db", msg[0])

    def test_sdk_file_on_a_path_the_scan_only_guesses_is_a_warning(self):
        kotlin = self.KOTLIN_SDK % 'val db = File(File(context.filesDir, folder), session.blobName("bdk.sqlite"))'
        f, msg = self.vault_rules(kotlin, '<exclude domain="file" path="s"/>')
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("partly guessed", msg[0])

    def test_sdk_file_where_the_scan_cannot_place_it_or_android_never_backs_it_up_is_not_judged(self):
        for line in ('val db = File(someDir, session.blobName("bdk.sqlite"))',
                     'val db = File(context.noBackupFilesDir, session.blobName("bdk.sqlite"))',
                     'val db = File(context.cacheDir, "wallet.db")'):
            with self.subTest(line=line):
                self.assertEqual(self.vault_rules(self.KOTLIN_SDK % line, '<exclude domain="file" path="s"/>'),
                                 ([], []))

    NAMES_DIR = "android/app/src/main/kotlin/w/"

    def test_sdk_file_named_by_a_constant_or_getter_is_judged(self):
        rule = '<exclude domain="file" path="s"/>'
        kotlin = self.KOTLIN_SDK % "val db = context.getDatabasePath(Names.walletDb)"
        for names in ('object Names {\n    val walletDb get() = "wallet.db"\n}\n',
                      'object Names {\n    const val walletDb = "wallet.db"\n}\n',
                      'object Names {\n    fun walletDb(): String { return session.blobName("bdk.sqlite") }\n}\n'):
            with self.subTest(names=names):
                f, msg = self.vault_rules(kotlin, rule, extra={self.NAMES_DIR + "Names.kt": names})
                self.assertEqual(f, [("error", 2)])
                self.assertIn("SDK file at databases/", msg[0])
        # The same file, and a Java constant.
        same = (self.KOTLIN_SDK % "val db = context.getDatabasePath(walletDb)") + 'val walletDb get() = "wallet.db"\n'
        self.assertEqual(self.vault_rules(same, rule)[0], [("error", 2)])
        java = "class Names {\n    static final String WALLET_DB = \"wallet.db\";\n}\n"
        kotlin = self.KOTLIN_SDK % "val db = context.getDatabasePath(Names.WALLET_DB)"
        self.assertEqual(self.vault_rules(kotlin, rule, extra={self.NAMES_DIR + "Names.java": java})[0],
                         [("error", 2)])

    def test_sdk_file_named_by_a_constant_is_not_judged_when_covered_or_not_a_file_name(self):
        names = {self.NAMES_DIR + "Names.kt": 'object Names {\n    val walletDb get() = "wallet.db"\n'
                                              '    val title = "Wallet"\n}\n'}
        kotlin = self.KOTLIN_SDK % "val db = File(dir, Names.walletDb)"
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="s"/>', extra=names), ([], []))
        kotlin = self.KOTLIN_SDK % "val db = context.getDatabasePath(Names.title)"
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="s"/>', extra=names), ([], []))

    def test_sdk_file_named_by_a_constant_with_several_definitions_is_a_warning(self):
        kotlin = self.KOTLIN_SDK % "val db = context.getDatabasePath(Names.walletDb)"
        extra = {self.NAMES_DIR + "Names.kt": 'object Names {\n    val walletDb get() = "wallet.db"\n}\n',
                 self.NAMES_DIR + "More.kt": 'object More {\n    val walletDb get() = "other.db"\n}\n'}
        f, msg = self.vault_rules(kotlin, '<exclude domain="file" path="s"/>', extra=extra)
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("partly guessed", msg[0])

    def test_dart_sdk_file_named_by_a_constant_or_getter(self):
        dart = GOOD_DART.replace("Vault.withFile(path: await vaultPath(), ", "Vault.open(").replace(
            "debugPrint('wallet opened');", "await openDatabase(join(await getDatabasesPath(), Names.walletDb));")
        rule = '<exclude domain="file" path="s"/>'
        for names in ("class Names {\n  static const walletDb = 'wallet.db';\n}\n",
                      "class Names {\n  static String get walletDb => 'wallet.db';\n}\n",
                      "class Names {\n  String walletDb() => 'wallet.db';\n}\n"):
            with self.subTest(names=names):
                f, msg = self.vault_rules(self.KOTLIN_VAULT, rule,
                                          extra={"lib/main.dart": dart, "lib/names.dart": names})
                self.assertEqual(f, [("error", 2)])
                self.assertIn("databases/wallet.db", msg[0])
        names = "class Names {\n  static const walletDb = 'wallet.db';\n}\n"
        other = names.replace("Names", "More").replace("wallet.db", "x.db")
        f, msg = self.vault_rules(self.KOTLIN_VAULT, rule, extra={"lib/main.dart": dart, "lib/names.dart": names,
                                                                  "lib/more.dart": other})
        self.assertEqual(f, [("warning", 2)])
        # A constant that is not a file name is not judged.
        label = names.replace("wallet.db", "wallet")
        self.assertEqual(self.vault_rules(self.KOTLIN_VAULT, rule,
                                          extra={"lib/main.dart": dart, "lib/names.dart": label}), ([], []))

    def test_vault_android_never_backs_up_needs_no_rule(self):
        kotlin = self.KOTLIN_VAULT.replace("context.filesDir", "context.noBackupFilesDir")
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="x"/>'), ([], []))

    def test_vault_path_from_a_constant_in_another_file(self):
        kotlin = self.KOTLIN_VAULT.replace('"s"', "VAULT_DIR")
        extra = {"android/app/src/main/kotlin/w/Paths.kt": 'object Paths {\n    const val VAULT_DIR = "v"\n}\n'}
        f, msg = self.vault_rules(kotlin, '<exclude domain="file" path="s"/>', extra=extra)
        self.assertEqual(f, [("error", 2)])
        self.assertIn("files/v/c7", msg[0])
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="v"/>', extra=extra), ([], []))

    def test_vault_path_through_a_dart_function(self):
        # The clean app's vaultPath() puts the vault at files/c7; rules for another file miss it.
        app = good_app()
        app["android/app/src/main/res/xml/extraction.xml"] = GOOD_RULES.replace('path="."', 'path="s"')
        found = [f for f in scan(app) if f.rule == "android-backup"]
        self.assertEqual([(f.severity, f.line) for f in found], [("error", 2)])
        self.assertIn("files/c7", found[0].message)
        self.assertIn("main.dart:10", found[0].message)

    PATHS_KT = """\
class ProfilePaths(private val context: Context) {
    fun vaultDir(): File = File(context.filesDir, "s").apply { mkdirs() }
    fun vaultFile(): File = File(vaultDir(), "c7")
}
"""
    STORE_KT = """\
class Store(private val paths: ProfilePaths) {
    fun open(config: VaultConfig): Vault {
        val file = paths.vaultFile()
        return Vault.withFile(file.path, config)
    }
}
"""

    def test_vault_path_defined_in_another_kotlin_file(self):
        extra = {"android/app/src/main/kotlin/w/Paths.kt": self.PATHS_KT}
        f, msg = self.vault_rules(self.STORE_KT, '<exclude domain="file" path="x"/>', extra=extra)
        self.assertEqual(f, [("error", 2)])
        self.assertIn("files/s/c7", msg[0])
        self.assertEqual(self.vault_rules(self.STORE_KT, '<exclude domain="file" path="s"/>', extra=extra), ([], []))

    def test_vault_path_from_a_kotlin_getter_in_another_file(self):
        paths = 'class P(val context: Context) {\n    val vaultFile: File\n        get() = File(File(context.filesDir, "s"), "c7")\n}\n'
        store = self.STORE_KT.replace("paths.vaultFile()", "paths.vaultFile")
        f, msg = self.vault_rules(store, '<exclude domain="file" path="x"/>',
                                  extra={"android/app/src/main/kotlin/w/Paths.kt": paths})
        self.assertEqual(f, [("error", 2)])
        self.assertIn("files/s/c7", msg[0])

    def test_vault_path_defined_in_another_dart_file(self):
        app = good_app()
        app["lib/main.dart"] = GOOD_DART.replace("await vaultPath()", "await VaultPaths.file()")
        app["lib/paths.dart"] = ("class VaultPaths {\n  static Future<String> file() async =>\n"
                                 "      '${(await getApplicationSupportDirectory()).path}/s/c7';\n}\n")
        app["android/app/src/main/res/xml/extraction.xml"] = GOOD_RULES.replace('path="."', 'path="x"')
        found = [f for f in scan(app) if f.rule == "android-backup"]
        self.assertEqual([(f.severity, f.line) for f in found], [("error", 2)])
        self.assertIn("files/s/c7", found[0].message)
        app["android/app/src/main/res/xml/extraction.xml"] = GOOD_RULES.replace('path="."', 'path="s"')
        self.assertEqual([f for f in scan(app) if f.rule == "android-backup"], [])

    def test_vault_path_with_several_definitions_is_a_warning(self):
        store = self.STORE_KT.replace("paths.vaultFile()", 'File(File(context.filesDir, "s"), paths.vaultName())')
        one = "class A { fun vaultName(): String = \"c7\" }\n"
        extra = {"android/app/src/main/kotlin/w/A.kt": one}
        f, msg = self.vault_rules(store, '<exclude domain="file" path="x"/>', extra=extra)
        self.assertEqual(f, [("error", 2)])
        extra["android/app/src/main/kotlin/w/B.kt"] = one.replace("A", "B").replace("c7", "d8")
        f, msg = self.vault_rules(store, '<exclude domain="file" path="x"/>', extra=extra)
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("partly guessed", msg[0])

    def test_vault_path_ignores_a_local_variable_of_another_file(self):
        # `vaultFile` is a local there, not something Store.kt can reach: nothing to follow.
        other = "fun f() {\n    val vaultFile = File(context.filesDir, \"zz\")\n}\n"
        f, _ = self.vault_rules(self.STORE_KT, '<exclude domain="file" path="x"/>',
                                extra={"android/app/src/main/kotlin/w/Other.kt": other})
        self.assertEqual(f, [])

    def test_vault_path_with_a_name_the_scan_cannot_follow_is_a_warning(self):
        kotlin = self.KOTLIN_VAULT.replace('File(dir, "c7")', 'File(dir, name)')
        f, msg = self.vault_rules(kotlin, '<exclude domain="file" path="x"/>')
        self.assertEqual(f, [("warning", 2)])
        self.assertIn("partly guessed", msg[0])

    def test_vault_path_outside_a_known_directory_is_not_judged(self):
        kotlin = self.KOTLIN_VAULT.replace("context.filesDir", "paths.root()")
        self.assertEqual(self.vault_rules(kotlin, '<exclude domain="file" path="x"/>'), ([], []))

    def test_debug_manifest_and_libraries_are_ignored(self):
        app = good_app()
        app["android/app/src/debug/AndroidManifest.xml"] = "<manifest><application/></manifest>"
        app["android/lib/src/main/AndroidManifest.xml"] = "<manifest><application/></manifest>"
        self.assertEqual(rules(scan(app)), [])

    def test_no_flag_secure(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/MainActivity.kt"] = GOOD_KOTLIN.replace("FLAG_SECURE", "FLAG_FULLSCREEN")
        self.assertEqual(rules(scan(app)), [("android-recents", "AndroidManifest.xml", None)])
        app["pubspec.yaml"] += "  screen_protector: ^1.4.0\n"
        self.assertEqual(rules(scan(app)), [])

    def test_clearing_flag_secure_is_not_evidence(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/MainActivity.kt"] = GOOD_KOTLIN.replace(
            "window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)",
            "window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)")
        self.assertEqual(rules(scan(app)), [("android-recents", "AndroidManifest.xml", None)])

    def test_layout_pin_field(self):
        app = good_app()
        app["android/app/src/main/res/layout/lock.xml"] = """\
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
    <EditText android:id="@+id/name" android:inputType="text"/>
    <EditText
        android:id="@+id/pin"
        android:inputType="numberPassword"/>
    <com.google.android.material.textfield.TextInputEditText
        android:id="@+id/pin2" android:inputType="numberPassword" android:imeOptions="flagNoPersonalizedLearning"/>
</LinearLayout>
"""
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 4)])

    LAYOUT_TWO_FIELDS = """\
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
    <EditText android:id="@+id/pin" android:inputType="numberPassword"/>
    <EditText android:id="@+id/other_pin" android:inputType="numberPassword"/>
</LinearLayout>
"""

    def test_ime_flag_in_code_exempts_only_the_view_it_names(self):
        app = good_app()
        app["android/app/src/main/res/layout/lock.xml"] = self.LAYOUT_TWO_FIELDS
        # A flag set somewhere unrelated no longer hides every layout field.
        app["android/app/src/main/kotlin/w/Other.kt"] = (
            "fun a(e: EditText) { e.imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING }\n")
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 2), ("pin-keyboard", "lock.xml", 3)])
        # The source that sets the flag refers to one of the ids.
        app["android/app/src/main/kotlin/w/Other.kt"] = (
            "fun a(act: Activity) {\n  act.findViewById<EditText>(R.id.pin).imeOptions = "
            "EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING\n}\n")
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 3)])
        # View binding: the property of the field, or the activity that inflates the layout.
        app["android/app/src/main/kotlin/w/Other.kt"] = (
            "fun a(binding: LockBinding) { binding.otherPin.imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING }\n")
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 2)])
        # A member access that is no binding (user.otherPin) proves nothing.
        app["android/app/src/main/kotlin/w/Other.kt"] = (
            "fun a(user: User) { user.otherPin; EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING }\n")
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 2), ("pin-keyboard", "lock.xml", 3)])
        # Inflating the layout exempts it only when it has a single password field.
        app["android/app/src/main/kotlin/w/Other.kt"] = (
            "class A { fun a() { setContentView(R.layout.lock); EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING } }\n")
        self.assertEqual(rules(scan(app)), [("pin-keyboard", "lock.xml", 2), ("pin-keyboard", "lock.xml", 3)])
        app["android/app/src/main/res/layout/lock.xml"] = self.LAYOUT_TWO_FIELDS.replace(
            '    <EditText android:id="@+id/other_pin" android:inputType="numberPassword"/>\n', "")
        self.assertEqual(rules(scan(app)), [])

    TWO_ACTIVITIES = GOOD_MANIFEST.replace("</application>", '<activity android:name=".SecondActivity"/>\n</application>')

    def test_recents_class_parsing(self):
        base = good_app()
        manifest = GOOD_MANIFEST.replace("</application>",
                                         '<activity android:name=".A"/><activity android:name="w.B"/></application>')
        base["android/app/src/main/AndroidManifest.xml"] = manifest
        protected = "class Base : FlutterActivity() { fun p() { window.addFlags(FLAG_SECURE) } }\n"
        for header in ("class A(val x: Int) : Base()", "class A<T : View> : Base()", "class A : Iface, Base()"):
            app = dict(base)
            app["android/app/src/main/kotlin/w/Base.kt"] = protected
            app["android/app/src/main/kotlin/w/A.kt"] = header + " {}\n"
            app["android/app/src/main/kotlin/w/B.kt"] = "class B : Base()\n"
            with self.subTest(header=header):
                self.assertEqual([x for x in scan(app) if x.rule == "android-recents"], [])
        app = dict(base)
        app["android/app/src/main/kotlin/w/Base.kt"] = "class Base {\n  // class Fake\n  fun p() { window.addFlags(FLAG_SECURE) }\n}\n"
        app["android/app/src/main/kotlin/w/A.java"] = "public class A extends Base {}\n"
        app["android/app/src/main/kotlin/w/B.kt"] = "class B : Other()\n"
        f = [x for x in scan(app) if x.rule == "android-recents"]
        self.assertEqual(len(f), 1)
        self.assertTrue(f[0].message.endswith("found in: B"), f[0].message)
        self.assertNotIn("A,", f[0].message)

    def test_recents_warning_once_per_manifest_and_not_across_packages(self):
        app = good_app()
        app["android/app/src/main/AndroidManifest.xml"] = self.TWO_ACTIVITIES
        app["android/app/src/debug/AndroidManifest.xml"] = self.TWO_ACTIVITIES
        app["android/app/src/main/kotlin/w/Second.kt"] = "class SecondActivity : FlutterActivity() {}\n"
        f = [x for x in scan(app) if x.rule == "android-recents"]
        self.assertLessEqual(len(f), 2)
        for x in f:
            self.assertEqual(x.message.count("SecondActivity"), 1)
        # Same simple name in two packages: the one the manifest names is judged.
        app = good_app()
        app["android/app/src/main/AndroidManifest.xml"] = GOOD_MANIFEST.replace(
            "<manifest", '<manifest package="w"', 1).replace(
            "</application>", '<activity android:name="w.sub.SecondActivity"/></application>')
        app["android/app/src/main/kotlin/w/sub/Second.kt"] = (
            "package w.sub\nclass SecondActivity : FlutterActivity() {}\n")
        app["android/app/src/main/kotlin/w/other/Second.kt"] = (
            "package w.other\nclass SecondActivity : FlutterActivity() { fun p() { window.addFlags(FLAG_SECURE) } }\n")
        f = [x for x in scan(app) if x.rule == "android-recents"]
        self.assertEqual([x.severity for x in f], ["warning"])

    def test_recents_protection_for_only_some_activities_is_a_warning(self):
        app = good_app()
        app["android/app/src/main/AndroidManifest.xml"] = self.TWO_ACTIVITIES
        app["android/app/src/main/kotlin/w/Second.kt"] = "class SecondActivity : FlutterActivity() {}\n"
        f = [x for x in scan(app) if x.rule == "android-recents"]
        self.assertEqual([x.severity for x in f], ["warning"])
        self.assertIn("SecondActivity", f[0].message)
        # A protected superclass covers the subclass.
        app["android/app/src/main/kotlin/w/Second.kt"] = "class SecondActivity : MainActivity() {}\n"
        self.assertEqual([x for x in scan(app) if x.rule == "android-recents"], [])
        # So does the same call in its own class.
        app["android/app/src/main/kotlin/w/Second.kt"] = GOOD_KOTLIN.replace("MainActivity", "SecondActivity")\
            .split("object DeviceSecret")[0]
        self.assertEqual([x for x in scan(app) if x.rule == "android-recents"], [])

    COMPOSE_LOCK = """\
@Composable
fun Lock(pin: String, onPin: (String) -> Unit, seed: String, onSeed: (String) -> Unit, st: TextFieldState) {
    OutlinedTextField(value = pin, onValueChange = onPin, visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
    TextField(value = seed, onValueChange = onSeed, label = { Text("Recovery seed") })
    SecureTextField(state = st)
    TextField(value = name, onValueChange = onName, label = { Text("Wallet name") })
    TextField(value = seed, onValueChange = onSeed, keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
}
"""
    NO_LEARNING = """\
@Composable
fun NoLearning(content: @Composable () -> Unit) = InterceptPlatformTextInput(
    interceptor = { request, next ->
        next.startInputMethod(object : PlatformTextInputMethodRequest {
            override fun createInputConnection(outAttributes: EditorInfo): InputConnection =
                request.createInputConnection(outAttributes).also {
                    outAttributes.imeOptions = outAttributes.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                }
        })
    },
    content = content,
)
"""

    def test_compose_pin_fields(self):
        # Compose has no KeyboardOptions switch for personalised learning, so every PIN/seed field needs the
        # interceptor; password keyboard types already turn autocorrect off.
        app = good_app()
        app["android/app/src/main/kotlin/w/Lock.kt"] = self.COMPOSE_LOCK
        f = scan(app)
        self.assertEqual([(x.rule, x.severity, x.line) for x in f],
                         [("pin-keyboard", "error", n) for n in (3, 5, 6, 8)])
        self.assertIn("autoCorrectEnabled = false", f[1].message)
        self.assertNotIn("autoCorrect", f[0].message)

    def test_compose_interceptor_turns_learning_off(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/Lock.kt"] = self.COMPOSE_LOCK.replace("{", "{ NoLearning {", 1) + "}\n"
        app["android/app/src/main/kotlin/w/NoLearning.kt"] = self.NO_LEARNING
        f = scan(app)
        self.assertEqual([(x.rule, x.severity, x.line) for x in f], [("pin-keyboard", "warning", 5)])
        self.assertIn("autoCorrectEnabled = false", f[0].message)
        self.assertNotIn("verify", f[0].message)

    def test_compose_scope_ends_at_closing_brace(self):
        app = good_app()
        app["Lock.kt"] = """\
fun Lock() {
    NoLearning { SecureTextField(state = first) }
    SecureTextField(state = second)
    InterceptPlatformTextInput(interceptor = { it.imeOptions = IME_FLAG_NO_PERSONALIZED_LEARNING }) {
        SecureTextField(state = third)
    }
    SecureTextField(state = fourth)
}
"""
        app["NoLearning.kt"] = self.NO_LEARNING
        f = scan(app)
        self.assertEqual([(x.severity, x.line) for x in f], [("warning", 3), ("warning", 7)])
        self.assertTrue(all("verify the interceptor" in x.message for x in f))

    def test_compose_strings_do_not_protect_fields(self):
        app = good_app()
        app["Lock.kt"] = 'val s = "InterceptPlatformTextInput(IME_FLAG_NO_PERSONALIZED_LEARNING)"\nSecureTextField()'
        self.assertEqual([(x.severity, x.line) for x in scan(app)], [("error", 2)])


class ReactNativeLeaks(unittest.TestCase):
    def test_text_inputs(self):
        app = good_app()
        app["Lock.tsx"] = """\
<TextInput value={pin} onChangeText={t => setPin(t)} secureTextEntry={false} />
<TextInput value={pin} secureTextEntry />
<TextInput value={password} secureTextEntry={true} />
<TextInput placeholder="Recovery seed" autoCorrect={false} />
<TextInput value={mnemonic} spellCheck={false} autoCorrect={false} />
<TextInput value={name} />
// <TextInput value={pin} />
"""
        f = scan(app)
        self.assertEqual([(x.rule, x.severity, x.line) for x in f],
                         [("pin-keyboard", "warning", 1), ("pin-keyboard", "warning", 4)])
        self.assertIn("secureTextEntry", f[0].message)
        self.assertIn("spellCheck", f[1].message)


class IosLeaks(unittest.TestCase):
    def test_uikit_fields(self):
        app = good_app()
        app["ios/Runner/Lock.swift"] = """\
let pinField = UITextField()
other.isSecureTextEntry = true
let password: UITextField = UITextField(frame: .zero)
password.isSecureTextEntry = true
let seed = UITextField()
seed.autocorrectionType = .no
let mnemonic = UITextField()
let name = UITextField()
"""
        f = scan(app)
        self.assertEqual([(x.rule, x.severity, x.line) for x in f],
                         [("pin-keyboard", "warning", 1), ("pin-keyboard", "warning", 7)])
        self.assertIn("isSecureTextEntry", f[0].message)
        self.assertIn("autocorrectionType", f[1].message)

    def test_swift_leaks(self):
        app = good_app()
        app["ios/Runner/Leaks.swift"] = """\
func leaks(profileId: UInt32, seedPhrase: String) {
  UserDefaults.standard.set(true, forKey: "hasDecoy")
  let q: [String: Any] = [kSecAttrService as String: "wallet", kSecAttrAccount as String: "decoy-key"]
  let p: [String: Any] = [kSecAttrAccount as String: "key-\\(profileId)"]
  UIPasteboard.general.string = seedPhrase
  let c = VaultConfig(deviceSecret: nil, minUnlockMs: 750)
  NSLog("opened hidden wallet")
  let url = dir.appendingPathComponent("decoy.sqlite")
}
"""
        self.assertEqual(rules(scan(app)), [
            ("clipboard-seed", "Leaks.swift", 5),
            ("device-secret", "Leaks.swift", 6),
            ("file-name", "Leaks.swift", 8),
            ("keystore-alias", "Leaks.swift", 3),
            ("log-leak", "Leaks.swift", 7),
            ("per-profile-name", "Leaks.swift", 4),
            ("storage-key", "Leaks.swift", 2),
        ])

    def test_objc_keychain_and_swift_raw_strings(self):
        app = good_app()
        app["ios/Runner/Keys.m"] = """\
void keys(NSMutableDictionary *q, CFMutableDictionaryRef r) {
  CFDictionarySetValue(r, kSecAttrService, CFSTR("decoy-wallet"));
  [q setObject:@"hidden-wallet" forKey:(__bridge id)kSecAttrAccount];
  [q setObject:@"c7" forKey:(__bridge id)kSecAttrLabel];
}
"""
        app["ios/Runner/Raw.swift"] = """\
let pattern = #"a "quoted" (part"#
let path = dir.appendingPathComponent("decoy.sqlite")
"""
        self.assertEqual(rules(scan(app)), [
            ("file-name", "Raw.swift", 2),
            ("keystore-alias", "Keys.m", 2),
            ("keystore-alias", "Keys.m", 3),
        ])

    SWIFTUI_LOCK = """\
struct LockView: View {
  @State var pin = ""
  @State var seedPhrase = ""
  var body: some View {
    VStack {
      TextField("PIN", text: $pin)
      SecureField("PIN", text: $pin)
      TextField("Seed phrase", text: $seedPhrase)
        .autocorrectionDisabled()
      TextField("Seed phrase", text: $seedPhrase)
      TextField("Name", text: $name)
    }
  }
}
"""

    def test_swiftui_pin_fields(self):
        app = good_app()
        app["ios/Runner/LockView.swift"] = self.SWIFTUI_LOCK
        f = scan(app)
        self.assertEqual([(x.rule, x.severity, x.line) for x in f],
                         [("pin-keyboard", "warning", n) for n in (6, 8, 10)])
        self.assertIn("SecureField", f[0].message)
        self.assertNotIn("autocorrection", f[1].message)
        self.assertIn("autocorrectionDisabled", f[2].message)
        self.assertTrue(all("custom keyboards" in x.message for x in f))

    def test_swiftui_custom_keyboards_rejected(self):
        app = good_app()
        app["ios/Runner/LockView.swift"] = self.SWIFTUI_LOCK
        app["ios/Runner/AppDelegate.swift"] = (
            "func application(_ a: UIApplication, shouldAllowExtensionPointIdentifier id: "
            "UIApplication.ExtensionPointIdentifier) -> Bool { id != .keyboard }\n")
        f = scan(app)
        self.assertEqual([x.line for x in f], [6, 10])
        self.assertFalse(any("custom keyboards" in x.message for x in f))

    def test_backup_exclusion_turned_off_is_not_evidence(self):
        app = good_app()
        app["ios/Runner/SceneDelegate.swift"] = GOOD_SWIFT.replace("isExcludedFromBackup = true",
                                                                   "isExcludedFromBackup = false")
        self.assertEqual(rules(scan(app)), [("ios-backup", "Runner.xcodeproj", None)])

    STORE = """\
import Foundation
enum Store {
  static var dir: URL {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
      .appendingPathComponent("s", isDirectory: true)
  }
  static func open(secret: Data) throws -> Vault {
    let vault = dir.appendingPathComponent("c7")
    var url = vault.deletingLastPathComponent()
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try url.setResourceValues(values)
    return try Vault.withFile(path: vault.path, config: VaultConfig(deviceSecret: secret))
  }
}
"""

    @staticmethod
    def ios_app(**files):
        """An iOS app whose only backup exclusion is the one in the given files."""
        app = good_app()
        del app["lib/main.dart"]
        app["ios/Runner/SceneDelegate.swift"] = GOOD_SWIFT.split("func protect")[0]
        app.update({f"ios/Runner/{name}.swift": text for name, text in files.items()})
        return app

    def test_exclusion_of_the_vault_directory_passes(self):
        self.assertEqual(rules(scan(self.ios_app(Store=self.STORE))), [])

    def test_exclusion_of_another_directory_is_an_error(self):
        store = self.STORE.replace("var url = vault.deletingLastPathComponent()",
                                   "var url = URL.documentsDirectory.appending(path: \"s\")")
        f = scan(self.ios_app(Store=store))
        self.assertEqual(rules(f), [("ios-backup", "Store.swift", 13)])
        self.assertEqual(f[0].severity, "error")
        self.assertIn("Library/Application Support/s/c7", f[0].message)
        self.assertIn("excluded: Documents/s", f[0].message)

    def test_exclusion_on_the_vault_file_is_an_error(self):
        store = self.STORE.replace("vault.deletingLastPathComponent()", "vault")
        f = scan(self.ios_app(Store=store))
        self.assertEqual(rules(f), [("ios-backup", "Store.swift", 13)])
        self.assertIn("on the vault file", f[0].message)
        self.assertIn("Store.swift:11", f[0].message)

    def sdk_store(self, line):
        return self.STORE.replace("    let vault = ", f"    {line}\n    let vault = ")

    def test_exclusion_of_the_vault_directory_covers_an_sdk_file_next_to_it(self):
        store = self.sdk_store('let db = dir.appendingPathComponent(session.blobName("bdk.sqlite"))')
        self.assertEqual(rules(scan(self.ios_app(Store=store))), [])

    def test_exclusion_that_leaves_an_sdk_file_out_is_an_error(self):
        store = self.sdk_store('let db = URL.documentsDirectory.appendingPathComponent("wallet.db")')
        f = scan(self.ios_app(Store=store))
        self.assertEqual(rules(f), [("ios-backup", "Store.swift", 8)])
        self.assertEqual(f[0].severity, "error")
        self.assertIn("SDK file Documents/wallet.db", f[0].message)
        self.assertIn("excluded: Library/Application Support/s", f[0].message)
        # A flag on the file itself covers it.
        store = store.replace("var values =", 'var w = URL.documentsDirectory.appendingPathComponent("wallet.db")\n'
                              "    var wv = URLResourceValues()\n    wv.isExcludedFromBackup = true\n"
                              "    try w.setResourceValues(wv)\n    var values =")
        self.assertEqual(rules(scan(self.ios_app(Store=store))), [])

    def test_sdk_file_in_a_guessed_ios_directory_is_a_warning_and_a_cache_is_not_judged(self):
        store = self.sdk_store('let db = URL.documentsDirectory.appendingPathComponent(folder).appendingPathComponent'
                               '(session.blobName("bdk.sqlite"))')
        f = scan(self.ios_app(Store=store))
        self.assertEqual([(x.rule, x.severity) for x in f], [("ios-backup", "warning")])
        store = self.sdk_store('let db = URL.cachesDirectory.appendingPathComponent("wallet.db")')
        self.assertEqual(rules(scan(self.ios_app(Store=store))), [])

    SWIFT_NAMES = 'import Foundation\nenum Names {\n  static let walletDb = "wallet.realm"\n}\n'

    def test_sdk_file_named_by_a_swift_constant_or_getter_is_judged(self):
        store = self.sdk_store("let db = URL.documentsDirectory.appendingPathComponent(Names.walletDb)")
        for names in (self.SWIFT_NAMES,
                      'enum Names {\n  static var walletDb: String { "wallet.realm" }\n}\n',
                      'enum Names {\n  static func walletDb() -> String { return session.blobName("bdk.sqlite") }\n}\n'):
            with self.subTest(names=names):
                f = scan(self.ios_app(Store=store, Names=names))
                self.assertEqual(rules(f), [("ios-backup", "Store.swift", 8)])
                self.assertEqual(f[0].severity, "error")
                self.assertIn("SDK file Documents/", f[0].message)
        # In the vault's directory it is covered; a constant that is not a file name is not judged.
        covered = self.sdk_store("let db = dir.appendingPathComponent(Names.walletDb)")
        self.assertEqual(rules(scan(self.ios_app(Store=covered, Names=self.SWIFT_NAMES))), [])
        label = self.SWIFT_NAMES.replace("wallet.realm", "wallet")
        self.assertEqual(rules(scan(self.ios_app(Store=store, Names=label))), [])

    def test_sdk_file_named_by_a_swift_constant_with_several_definitions_is_a_warning(self):
        store = self.sdk_store("let db = URL.documentsDirectory.appendingPathComponent(Names.walletDb)")
        other = self.SWIFT_NAMES.replace("Names", "More").replace("wallet.realm", "x.realm")
        f = scan(self.ios_app(Store=store, Names=self.SWIFT_NAMES, More=other))
        self.assertEqual([(x.rule, x.severity) for x in f], [("ios-backup", "warning")])

    def test_vault_in_a_directory_ios_never_backs_up_is_not_judged(self):
        store = self.STORE.replace(".applicationSupportDirectory", ".cachesDirectory").replace(
            "var url = vault.deletingLastPathComponent()", "var url = URL.documentsDirectory")
        self.assertEqual(rules(scan(self.ios_app(Store=store))), [])

    def test_exclusion_with_the_directory_defined_in_another_swift_file(self):
        dirs = 'import Foundation\nenum Dirs {\n  static let support = URL.applicationSupportDirectory.appending(path: "s")\n}\n'
        store = self.STORE.replace("dir.appendingPathComponent", "Dirs.support.appendingPathComponent").replace(
            "var url = vault.deletingLastPathComponent()", "var url = URL.documentsDirectory")
        f = scan(self.ios_app(Store=store, Dirs=dirs))
        self.assertEqual(rules(f), [("ios-backup", "Store.swift", 13)])
        self.assertIn("Library/Application Support/s/c7", f[0].message)
        ok = store.replace("URL.documentsDirectory", "vault.deletingLastPathComponent()")
        self.assertEqual(rules(scan(self.ios_app(Store=ok, Dirs=dirs))), [])

    def test_exclusion_with_several_definitions_is_not_judged(self):
        dirs = 'import Foundation\nenum Dirs {\n  static let support = URL.applicationSupportDirectory.appending(path: "s")\n}\n'
        other = dirs.replace("Dirs", "More").replace('"s"', '"t"')
        store = self.STORE.replace("dir.appendingPathComponent", "Dirs.support.appendingPathComponent").replace(
            "var url = vault.deletingLastPathComponent()", "var url = URL.documentsDirectory")
        self.assertEqual(rules(scan(self.ios_app(Store=store, Dirs=dirs, More=other))), [])

    HELPER = """\
import Foundation
let vaultDir = URL.applicationSupportDirectory.appending(path: "s")
func protect(_ url: URL) throws {
  var u = url
  try (u as NSURL).setResourceValue(true, forKey: .isExcludedFromBackupKey)
}
func open(secret: Data) throws -> Vault {
  try protect(vaultDir)
  return try Vault.withFile(path: "\\(vaultDir.path)/c7", config: VaultConfig(deviceSecret: secret))
}
"""

    def test_exclusion_through_a_helper_is_followed_to_its_callers(self):
        self.assertEqual(rules(scan(self.ios_app(Store=self.HELPER))), [])
        wrong = self.HELPER.replace("try protect(vaultDir)", "try protect(URL.documentsDirectory)")
        self.assertEqual(rules(scan(self.ios_app(Store=wrong))), [("ios-backup", "Store.swift", 9)])
        # A second caller the scan cannot follow could be the vault's directory: nothing is judged.
        unknown = wrong.replace("func open(", "func other(_ d: URL) throws { try protect(d) }\nfunc open(")
        self.assertEqual(rules(scan(self.ios_app(Store=unknown))), [])

    def test_exclusion_the_scan_cannot_follow_is_not_judged(self):
        app = self.ios_app(Store=self.STORE.replace("var url = vault.deletingLastPathComponent()",
                                                    "var url = URL.documentsDirectory"))
        app["ios/Runner/SceneDelegate.swift"] = GOOD_SWIFT  # protect(url) without callers
        self.assertEqual(rules(scan(app)), [])

    CHANNEL_DART = """\
import 'package:duress/duress.dart';
const _device = MethodChannel('w/device');
Future<String> vaultPath() async {
  final dir = Directory('${(await getApplicationSupportDirectory()).path}/s');
  await _device.invokeMethod<void>('excludeFromBackup', dir.path);
  return '${dir.path}/c7';
}
Future<bool?> excluded(String p) => _device.invokeMethod<bool>('isExcludedFromBackup', p);
Future<void> open(Uint8List secret) async {
  final path = await vaultPath();
  Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
}
"""
    CHANNEL_SWIFT = """\
import Flutter
func register(_ channel: FlutterMethodChannel) {
  channel.setMethodCallHandler { call, result in
    guard let path = call.arguments as? String else { return }
    Backup.exclude(path)
  }
}
enum Backup {
  static func exclude(_ path: String) {
    var url = URL(fileURLWithPath: path, isDirectory: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? url.setResourceValues(values)
  }
}
"""

    def test_flutter_channel_is_judged_on_the_dart_side(self):
        app = self.ios_app(Channel=self.CHANNEL_SWIFT)
        app["lib/main.dart"] = self.CHANNEL_DART
        self.assertEqual([f for f in scan(app) if f.rule == "ios-backup"], [])
        app["lib/main.dart"] = self.CHANNEL_DART.replace("'excludeFromBackup', dir.path",
                                                         "'excludeFromBackup', '${dir.path}/c7'")
        f = [f for f in scan(app) if f.rule == "ios-backup"]
        self.assertEqual(rules(f), [("ios-backup", "main.dart", 11)])
        self.assertIn("on the vault file", f[0].message)

    def test_missing_backup_exclusion_and_blur(self):
        app = good_app()
        app["ios/Runner/SceneDelegate.swift"] = "import UIKit\n"
        self.assertEqual(rules(scan(app)), [("ios-backup", "Runner.xcodeproj", None),
                                            ("ios-snapshot", "Runner.xcodeproj", None)])

    def test_lifecycle_hook_without_a_cover_is_not_snapshot_protection(self):
        app = good_app()
        app["ios/Runner/SceneDelegate.swift"] = "import UIKit\n"
        app["lib/lifecycle.dart"] = ("void didChangeAppLifecycleState(AppLifecycleState s) {\n"
                                     "  if (s == AppLifecycleState.inactive) { log(s); }\n}\n")
        app["ios/Runner/Store.swift"] = IosLeaks.STORE
        self.assertIn(("ios-snapshot", "Runner.xcodeproj", None), rules(scan(app)))
        app["lib/lifecycle.dart"] = ("void didChangeAppLifecycleState(AppLifecycleState s) {\n"
                                     "  if (s == AppLifecycleState.inactive) { showPrivacyCover(); }\n}\n")
        self.assertNotIn(("ios-snapshot", "Runner.xcodeproj", None), rules(scan(app)))

    def test_unrelated_blur_and_cover_names_are_not_a_cover(self):
        app = good_app()
        app["ios/Runner/SceneDelegate.swift"] = "import UIKit\n"
        app["ios/Runner/Store.swift"] = IosLeaks.STORE
        app["lib/lifecycle.dart"] = (
            "void didChangeAppLifecycleState(AppLifecycleState s) {\n"
            "  if (s == AppLifecycleState.inactive) { recover(); }\n}\n"
            "Widget f() => TextField(onBlur: () {}, placeholder: 'x', child: Text('Privacy Policy'));\n")
        self.assertIn(("ios-snapshot", "Runner.xcodeproj", None), rules(scan(app)))
        app["lib/lifecycle.dart"] = ("void didChangeAppLifecycleState(AppLifecycleState s) {\n"
                                     "  if (s == AppLifecycleState.inactive) { x = BackdropFilter(); }\n}\n")
        self.assertNotIn(("ios-snapshot", "Runner.xcodeproj", None), rules(scan(app)))

    def test_macos_project_is_not_ios(self):
        app = good_app()
        app["ios/Runner.xcodeproj/project.pbxproj"] = "{ SDKROOT = macosx; }\n"
        app["ios/Runner/SceneDelegate.swift"] = "import AppKit\n"
        self.assertEqual(rules(scan(app)), [])


class Guardrails(unittest.TestCase):
    """Settings the library accepts but that weaken it: minUnlockMs, KdfConfig, app-implemented storage."""

    def findings(self, rel, code):
        app = good_app()
        app[rel] = code
        return [(f.rule, f.severity, f.line) for f in scan(app) if f.path.endswith(os.path.basename(rel))]

    def test_dart(self):
        got = self.findings("lib/cfg.dart", """\
final a = VaultConfig(deviceSecret: s, minUnlockMs: 0);
final b = VaultConfig(deviceSecret: s, minUnlockMs: 300);
final c = VaultConfig(deviceSecret: s, minUnlockMs: 1_000);
final d = VaultConfig(deviceSecret: s, minUnlockMs: slowest + 200);
final e = KdfConfig(mCostKib: 8, tCost: 1, pCost: 1);
final f = KdfConfig(mCostKib: 65536, tCost: 3, pCost: 1);
final g = Vault.withStorage(storage: MyStorage(), config: VaultConfig(deviceSecret: s));
final h = VaultConfig(deviceSecret: s, allowWithoutDeviceSecret: true);
final i = VaultConfig(deviceSecret: s, allowWithoutDeviceSecret: false);
""")
        self.assertEqual(sorted(got), [
            ("app-storage", "warning", 7),
            ("device-secret", "error", 8),
            ("unlock-padding", "error", 1),
            ("unlock-padding", "warning", 2),
            ("weak-kdf", "warning", 5),
        ])

    def test_kotlin_and_swift(self):
        kt = self.findings("android/app/src/main/kotlin/w/Cfg.kt", """\
val a = VaultConfig(deviceSecret = s, minUnlockMs = 0uL)
val b = KdfConfig(mCostKib = 131072u, tCost = 2u, pCost = 1u)
val c = Vault.withStorage(MyStorage(), VaultConfig(deviceSecret = s, minUnlockMs = 750uL))
val d = Vault.withStorageAndLockFile(MyStorage(), lockPath, VaultConfig(deviceSecret = s, minUnlockMs = 750uL))
""")
        self.assertEqual(sorted(kt), [("app-storage", "warning", 3), ("app-storage", "warning", 4),
                                      ("unlock-padding", "error", 1), ("weak-kdf", "warning", 2)])
        sw = self.findings("ios/Runner/Cfg.swift", """\
let a = VaultConfig(deviceSecret: s, minUnlockMs: 100)
let b = KdfConfig(mCostKib: 1024, tCost: 3, pCost: 1)
""")
        self.assertEqual(sorted(sw), [("unlock-padding", "warning", 1), ("weak-kdf", "warning", 2)])

    def test_dart_constants_and_expressions(self):
        got = self.findings("lib/cfg.dart", """\
const kFast = 300;
final int kSlow = 2 * 500 + 250;
const kMem = 64 * 1024;
const kLow = 1 << 12;
final a = VaultConfig(deviceSecret: s, minUnlockMs: kFast);
final b = VaultConfig(deviceSecret: s, minUnlockMs: kSlow);
final c = KdfConfig(mCostKib: kLow, tCost: 3, pCost: 1);
final d = KdfConfig(mCostKib: kMem, tCost: 3, pCost: 1);
final e = KdfConfig(mCostKib: 64_000, tCost: (1 + 1).toInt(), pCost: 1);
final f = VaultConfig(deviceSecret: s, minUnlockMs: measured());
final g = VaultConfig(deviceSecret: s, minUnlockMs: kFast * 4);
final h = KdfConfig(mCostKib: 1 << 16, tCost: 3, pCost: 1);
""")
        self.assertEqual(sorted(got), [("unlock-padding", "warning", 5), ("weak-kdf", "warning", 7),
                                       ("weak-kdf", "warning", 9)])

    def test_kotlin_constants_and_casts(self):
        got = self.findings("android/app/src/main/kotlin/w/Cfg.kt", """\
const val FAST = 300L
private val MEM = 64 * 1024
object Defaults { const val PASSES: UInt = 2u }
val a = VaultConfig(deviceSecret = s, minUnlockMs = FAST.toULong())
val b = KdfConfig(mCostKib = MEM.toUInt(), tCost = Defaults.PASSES, pCost = 1u)
val c = VaultConfig(deviceSecret = s, minUnlockMs = (FAST * 3).toULong())
val d = KdfConfig(mCostKib = MEM.toUInt(), tCost = 3u, pCost = 1u)
val e = VaultConfig(deviceSecret = s, minUnlockMs = unknown.toULong())
""")
        self.assertEqual(sorted(got), [("unlock-padding", "warning", 4), ("weak-kdf", "warning", 5)])

    def test_swift_constants_and_casts(self):
        got = self.findings("ios/Runner/Cfg.swift", """\
let fast = 100
let mem: UInt32 = 1 << 10
let a = VaultConfig(deviceSecret: s, minUnlockMs: UInt64(fast))
let b = KdfConfig(mCostKib: mem, tCost: UInt32(3), pCost: 1)
let c = VaultConfig(deviceSecret: s, minUnlockMs: UInt64(fast * 20))
let d = KdfConfig(mCostKib: UInt32(64 * 1024), tCost: 3, pCost: 1)
let e = VaultConfig(deviceSecret: s, minUnlockMs: slowest)
""")
        self.assertEqual(sorted(got), [("unlock-padding", "warning", 3), ("weak-kdf", "warning", 4)])

    def test_constant_in_another_file(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/Limits.kt"] = "object Limits { const val MIN_MS = 200L }\n"
        app["android/app/src/main/java/w/Other.java"] = "class Other { static final long OTHER_MS = 100; }\n"
        app["android/app/src/main/kotlin/w/Cfg.kt"] = (
            "val a = VaultConfig(deviceSecret = s, minUnlockMs = Limits.MIN_MS.toULong())\n"
            "val b = VaultConfig(deviceSecret = s, minUnlockMs = Other.OTHER_MS.toULong())\n"
            "val c = VaultConfig(deviceSecret = s, minUnlockMs = TWICE.toULong())\n")
        app["android/app/src/main/kotlin/w/A.kt"] = "const val TWICE = 100L\n"
        app["android/app/src/main/kotlin/w/B.kt"] = "const val TWICE = 900L\n"
        got = [(f.rule, f.line) for f in scan(app) if f.path.endswith("Cfg.kt")]
        # A name two files define differently is not guessed.
        self.assertEqual(sorted(got), [("unlock-padding", 1), ("unlock-padding", 2)])

    def test_constants_cycles_and_long_input_stay_fast(self):
        long_sum = " + ".join(["1"] * 5000)
        nested = "(" * 3000 + "1" + ")" * 3000
        code = ("const a = b;\nconst b = a;\n"
                f"final x = VaultConfig(deviceSecret: s, minUnlockMs: a);\n"
                f"final y = VaultConfig(deviceSecret: s, minUnlockMs: {long_sum});\n"
                f"final z = VaultConfig(deviceSecret: s, minUnlockMs: {nested});\n"
                "final w = VaultConfig(deviceSecret: s, minUnlockMs: " + "0_" * 5000 + "x);\n")
        start = time.monotonic()
        self.assertEqual(self.findings("lib/long.dart", code), [])
        self.assertLess(time.monotonic() - start, 5)

    def test_test_directories_are_skipped(self):
        # Low KDF settings and no padding are normal in tests, which the scan skips by default.
        app = good_app()
        app["test/vault_test.dart"] = "final k = KdfConfig(mCostKib: 8, tCost: 1, pCost: 1);\n"
        self.assertEqual(rules(scan(app)), [])
        self.assertEqual(rules(scan(app, include_tests=True)), [("weak-kdf", "vault_test.dart", 1)])


class DeviceSecretFlow(unittest.TestCase):
    """A device secret cleared after construction, or taken from a helper that can return null."""

    def ds(self, rel, code):
        app = good_app()
        app[rel] = code
        return sorted(((f.severity, f.line) for f in scan(app) if f.rule == "device-secret" and f.path.endswith(rel)),
                      key=lambda x: x[1])

    def test_long_chain_as_secret_scans_fast(self):
        # The helper-call regex backtracked exponentially on `A .A .A …(` (CodeQL).
        code = "final c = VaultConfig(deviceSecret: A" + " .A" * 40 + "(, minUnlockMs: 750);\n"
        start = time.monotonic()
        self.assertEqual(self.ds("lib/c.dart", code), [])
        self.assertLess(time.monotonic() - start, 5)

    def test_dart_cleared(self):
        self.assertEqual(self.ds("lib/c.dart", """\
final a = base.copyWith(deviceSecret: null, minUnlockMs: 750);
final b = base.copyWith(minUnlockMs: 750);
final c = base.copyWith(deviceSecret: secret);
"""), [("error", 1)])

    def test_dart_nullable_helper(self):
        head = "Future<Uint8List?> load() async => null;\nFuture<Uint8List> strict() async => Uint8List(32);\n"
        self.assertEqual(self.ds("lib/n.dart", head + """\
Future<void> a() async {
  final secret = await load();
  final c = VaultConfig(deviceSecret: secret);
  final d = VaultConfig(deviceSecret: await load());
  final e = base.copyWith(deviceSecret: secret);
}
"""), [("warning", 5), ("warning", 6), ("warning", 7)])
        self.assertEqual(self.ds("lib/n2.dart", head + """\
Future<void> a() async {
  final s1 = await load();
  final c = VaultConfig(deviceSecret: s1!);
  final s2 = await load() ?? (throw StateError('x'));
  final d = VaultConfig(deviceSecret: s2);
  final s3 = await load();
  if (s3 == null) throw StateError('x');
  final e = VaultConfig(deviceSecret: s3);
  final s4 = await strict();
  final f = VaultConfig(deviceSecret: s4);
  final g = VaultConfig(deviceSecret: await strict());
  final h = VaultConfig(deviceSecret: await load() ?? (throw StateError('x')));
  final i = VaultConfig(deviceSecret: secret);
  final j = VaultConfig(deviceSecret: other.read());
  final k = VaultConfig(deviceSecret: keys?.read() ?? (throw StateError('x')));
  final l = VaultConfig(deviceSecret: keys?.read()!);
}
"""), [])
        self.assertEqual(self.ds("lib/n3.dart", """\
Future<void> a(MethodChannel ch) async {
  final c = VaultConfig(deviceSecret: await ch.invokeMethod<Uint8List>('deviceSecret'));
}
"""), [("warning", 2)])

    def test_kotlin(self):
        head = "fun load(): ByteArray? = null\nfun strict(): ByteArray = ByteArray(32)\n"
        self.assertEqual(self.ds("android/app/src/main/kotlin/w/N.kt", head + """\
fun a(base: VaultConfig) {
    val secret = load()
    val c = VaultConfig(deviceSecret = secret)
    val d = VaultConfig(deviceSecret = load())
    val e = base.copy(deviceSecret = null)
    val f = base.copy(deviceSecret = secret)
    base.deviceSecret = null
    val g = VaultConfig(deviceSecret = keyStore?.getKey()?.encoded)
    base?.deviceSecret = null
    base.deviceSecret = strict()
    if (base.deviceSecret == null) return
}
"""), [("warning", 5), ("warning", 6), ("error", 7), ("warning", 8), ("error", 9), ("warning", 10), ("error", 11)])
        self.assertEqual(self.ds("android/app/src/main/kotlin/w/N2.kt", head + """\
fun a() {
    val s1 = load()
    val c = VaultConfig(deviceSecret = s1!!)
    val s2 = load() ?: error("none")
    val d = VaultConfig(deviceSecret = s2)
    val s3 = requireNotNull(load())
    val e = VaultConfig(deviceSecret = s3)
    val f = VaultConfig(deviceSecret = load()!!)
    val g = VaultConfig(deviceSecret = strict())
    val s4 = strict()
    val h = VaultConfig(deviceSecret = s4)
    val i = VaultConfig(deviceSecret = load() ?: throw IllegalStateException())
    val j = VaultConfig(deviceSecret = keys?.read() ?: error("none"))
    val k = VaultConfig(deviceSecret = keys?.read()!!)
}
"""), [])

    def test_swift(self):
        head = "func load() -> Data? { nil }\nfunc strict() throws -> Data { Data() }\n"
        self.assertEqual(self.ds("ios/Runner/N.swift", head + """\
func a(base: VaultConfig) {
  let secret = load()
  let c = VaultConfig(deviceSecret: secret)
  let d = VaultConfig(deviceSecret: load())
  var e = base
  e.deviceSecret = nil
  let s2 = try? strict()
  let f = VaultConfig(deviceSecret: s2)
  let g = VaultConfig(deviceSecret: try? strict())
  let h = VaultConfig(deviceSecret: keychain?.read())
}
"""), [("warning", 5), ("warning", 6), ("error", 8), ("warning", 10), ("warning", 11), ("warning", 12)])
        self.assertEqual(self.ds("ios/Runner/N2.swift", head + """\
func a() throws {
  guard let s1 = load() else { return }
  let c = VaultConfig(deviceSecret: s1)
  let s2 = load()!
  let d = VaultConfig(deviceSecret: s2)
  let e = VaultConfig(deviceSecret: try strict())
  let f = VaultConfig(deviceSecret: load()!)
  let g = VaultConfig(deviceSecret: try! strict())
  let h = VaultConfig(deviceSecret: load() ?? Data(count: 32))
  let i = VaultConfig(deviceSecret: keychain?.read() ?? Data(count: 32))
  let j = VaultConfig(deviceSecret: (try? strict())!)
}
"""), [])

    def test_unknown_helper_is_not_reported(self):
        # A helper declared in another file, an overloaded one and a parameter: nothing to judge.
        self.assertEqual(self.ds("lib/u.dart", """\
Future<Uint8List?> load(int a) async => null;
Future<Uint8List?> load(String a) async => null;
Future<void> a(Uint8List? secret) async {
  final c = VaultConfig(deviceSecret: secret);
  final d = VaultConfig(deviceSecret: await load(1));
  final e = VaultConfig(deviceSecret: await elsewhere());
}
"""), [])


class NameFlow(unittest.TestCase):
    """A file name or log message built in a helper, passed as an argument or kept in a field."""

    @staticmethod
    def found(name, text, lang_files=None):
        app = good_app()
        app[name] = text
        return [r for r in rules(scan(app)) if os.path.basename(name) in r]

    DART_HELPER = """\
String storeName() => 'decoy_store';
String okName() => 'c7';
String message() { return 'opened decoy profile'; }
Future<void> a() async {
  final f = File(storeName());
  final g = File(okName());
  debugPrint(message());
  print('done ${okName()}');
}
"""

    def test_dart_helper(self):
        self.assertEqual(self.found("lib/h.dart", self.DART_HELPER),
                         [("file-name", "h.dart", 5), ("log-leak", "h.dart", 7)])

    def test_dart_parameter_to_depth_two(self):
        text = """\
void open(String n) { File(n); }
void wrap(String m) { open(m); }
void c1() { wrap('decoy_x'); }
void c3() { open('c7'); }
void quiet(String q) { debugPrint(q); }
void c4() { quiet('c7'); }
void c5() { quiet('duress unlocked'); }
"""
        self.assertEqual(self.found("lib/p.dart", text), [("file-name", "p.dart", 1), ("log-leak", "p.dart", 5)])

    def test_dart_parameter_beyond_depth_two_is_not_followed(self):
        text = """\
void open(String n) { File(n); }
void wrap(String m) { open(m); }
void deep(String k) { wrap(k); }
void c2() { deep('decoy_y'); }
"""
        self.assertEqual(self.found("lib/d.dart", text), [])

    def test_parameter_name_outside_its_function_is_not_followed(self):
        text = """\
void f(String n) {}
String n = 'c7';
final top = File(n);
void h() { f('decoy_x'); }
"""
        self.assertEqual(self.found("lib/o.dart", text), [])

    def test_dart_parameter_neutral_callers(self):
        text = """\
void open(String n) { File(n); }
void c() { open('c7'); open(name: 'wallet'); }
"""
        self.assertEqual(self.found("lib/n.dart", text), [])

    def test_dart_field(self):
        text = """\
class Store {
  final String name;
  String _p = '';
  Store(this.name);
  void setup() { _p = 'panic_db'; }
  void use() { File(name); File(_p); }
}
void mk() { Store('fake_wallet'); }
class Neutral {
  final String name;
  Neutral(this.name);
  void use() { File(name); }
}
void mk2() { Neutral('c7'); }
"""
        self.assertEqual(self.found("lib/f.dart", text),
                         [("file-name", "f.dart", 6), ("file-name", "f.dart", 6)])

    def test_dart_named_parameter_field(self):
        text = """\
class Store {
  final String name;
  Store({required this.name});
  void use() { File(name); }
}
void mk() { Store(name: 'decoy_db'); }
"""
        self.assertEqual(self.found("lib/g.dart", text), [("file-name", "g.dart", 4)])

    def test_dart_interpolated_helper(self):
        text = """\
String label() => 'duress';
void a() { print('state: ${label()}'); }
String id(int profileId) => 'w_$profileId';
void b(int i) { File(id(i)); }
"""
        self.assertEqual(self.found("lib/i.dart", text), [("log-leak", "i.dart", 2), ("per-profile-name", "i.dart", 4)])

    KOTLIN = """\
fun storeName(): String = "decoy_store"
fun okName(): String {
    return "c7"
}
fun message(): String { return "opened decoy profile" }
class Use(private val ctx: Context) {
    fun a() {
        File(ctx.filesDir, storeName())
        File(ctx.filesDir, okName())
        Log.i("W", message())
        Log.i("W", okName())
    }
}
fun open(ctx: Context, n: String) { File(ctx.filesDir, n) }
fun wrap(ctx: Context, m: String) { open(ctx, m) }
fun caller(ctx: Context) { wrap(ctx, "decoy_x") }
class Store(private val name: String) {
    private var p = ""
    fun init() { p = "panic_db" }
    fun use(ctx: Context) { File(ctx.filesDir, name); File(ctx.filesDir, p) }
}
fun mk() { Store("fake_wallet") }
class Neutral(private val name: String) {
    fun use(ctx: Context) { File(ctx.filesDir, name) }
}
fun mk2() { Neutral("c7") }
"""

    def test_kotlin(self):
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Flow.kt", self.KOTLIN), [
            ("file-name", "Flow.kt", 8), ("file-name", "Flow.kt", 14), ("file-name", "Flow.kt", 20),
            ("file-name", "Flow.kt", 20), ("log-leak", "Flow.kt", 10)])

    def test_java(self):
        text = """\
class Flow {
    private String p = "";
    String storeName() { return "decoy_store"; }
    String okName() { return "c7"; }
    void a(Context ctx) {
        new File(ctx.getFilesDir(), storeName());
        new File(ctx.getFilesDir(), okName());
        Log.i("W", okName());
    }
    void b() { p = "panic_db"; }
    void c(Context ctx) { new File(ctx.getFilesDir(), p); }
    void d(Context ctx, String n) { new File(ctx.getFilesDir(), n); }
    void e(Context ctx) { d(ctx, "hidden_wallet"); }
}
"""
        self.assertEqual(self.found("android/app/src/main/java/w/Flow.java", text),
                         [("file-name", "Flow.java", 6), ("file-name", "Flow.java", 11), ("file-name", "Flow.java", 12)])

    SWIFT = """\
func storeName() -> String { return "decoy_store" }
func okName() -> String { "c7" }
func message() -> String { return "opened decoy profile" }
func a(dir: URL) {
    let f = dir.appendingPathComponent(storeName())
    let g = dir.appendingPathComponent(okName())
    NSLog(message())
    NSLog(okName())
}
func open(dir: URL, n: String) { _ = dir.appendingPathComponent(n) }
func wrap(dir: URL, m: String) { open(dir: dir, n: m) }
func caller(dir: URL) { wrap(dir: dir, m: "decoy_x") }
final class Store {
    private let name: String
    private var p = ""
    init(name: String) { self.name = name }
    func setup() { p = "panic_db" }
    func use(dir: URL) { _ = dir.appendingPathComponent(name); _ = dir.appendingPathComponent(p) }
}
func mk() { _ = Store(name: "fake_wallet") }
final class Neutral {
    private let name: String
    init(name: String) { self.name = name }
    func use(dir: URL) { _ = dir.appendingPathComponent(name) }
}
func mk2() { _ = Neutral(name: "c7") }
"""

    def test_swift(self):
        self.assertEqual(self.found("ios/Runner/Flow.swift", self.SWIFT), [
            ("file-name", "Flow.swift", 5), ("file-name", "Flow.swift", 10), ("file-name", "Flow.swift", 18),
            ("file-name", "Flow.swift", 18), ("log-leak", "Flow.swift", 7)])

    def test_diagnostic_message_and_receiver_helper_stay_a_warning(self):
        kt = """\
class W(private val decoy: DecoyStorage?) {
    private fun decoyStorage(): DecoyStorage = checkNotNull(decoy) { "The decoy wallet's files are only reachable" }
    fun file(name: String): File =
        File(vaultDir(), decoyStorage().name(name))
}
"""
        swift = """\
final class W {
    var decoy: Storage?
    func decoyStorage() -> Storage {
        guard let d = decoy else { fatalError("decoy closed") }
        return d
    }
    func url(_ dir: URL, _ n: String) -> URL { dir.appendingPathComponent(decoyStorage().name(n)) }
}
"""
        dart = """\
class W {
  Storage? decoy;
  Storage decoyStorage() => decoy ?? (throw StateError('decoy closed'));
  File file(Directory d, String n) => File(join(d.path, decoyStorage().name(n)));
}
"""
        for name, text, line in (("android/app/src/main/kotlin/w/W.kt", kt, 4), ("ios/Runner/W.swift", swift, 7),
                                 ("lib/w.dart", dart, 4)):
            app = good_app()
            app[name] = text
            found = [f for f in scan(app) if f.path.endswith(os.path.basename(name))]
            self.assertEqual([(f.rule, f.severity, f.line) for f in found], [("file-name", "warning", line)], name)

    def test_diagnostic_text_is_not_the_helper_value_but_returned_text_is(self):
        text = """\
String closed() => throw StateError('decoy closed');
String real() => 'decoy_store';
void a() { File(closed()); File(real()); }
"""
        self.assertEqual(self.found("lib/dg.dart", text), [("file-name", "dg.dart", 3)])

    def test_receiver_helper_is_not_the_name(self):
        text = """\
fun store(): Storage = Storage("decoy_store")
fun nm(): String = checkNotNull(x) { "decoy closed" }
fun a(ctx: Context, n: String) { File(ctx.filesDir, store().name(n)); File(ctx.filesDir, nm()) }
"""
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Rcv.kt", text), [])

    def test_call_site_in_another_file(self):
        app = good_app()
        app["lib/a.dart"] = "void open(String n) { File(n); }\n"
        app["lib/b.dart"] = "void go() { open('decoy_x'); }\n"
        self.assertEqual([r for r in rules(scan(app)) if r[0] == "file-name" and r[1] == "a.dart"],
                         [("file-name", "a.dart", 1)])

    def test_ambiguous_names_are_not_followed(self):
        text = """\
fun name(): String = "decoy_a"
fun name(x: Int): String = "c7"
fun a(ctx: Context) { File(ctx.filesDir, name()) }
"""
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Amb.kt", text), [])

    def test_flow_scans_long_inputs_fast(self):
        long_helpers = "".join(f"String h{i}() => h{i + 1}();\n" for i in range(1000)) + "String h1000() => 'c7';\n"
        calls = "void a() {\n" + "".join(f"  File(h{i % 1000}()); print(h{i % 1000}());\n" for i in range(2000)) + "}\n"
        spaces = "void b() { File(x" + " " * 50000 + "(y)); }\nString x() => 'c7';\n"
        files = good_app()
        files["lib/long.dart"] = long_helpers + calls + spaces
        files["lib/ctor.dart"] = "class A {\n" + "".join(f"  A{i}(this.n{i});\n" for i in range(2000)) + "}\n"
        files["lib/chain.dart"] = ("void c(String n) { " + "A(" * 3000 + "n" + ")" * 3000 + "; }\n"
                                   + "void d() { c(" + "x  .  " * 20000 + "y); }\n")
        start = time.monotonic()
        scan(files)
        self.assertLess(time.monotonic() - start, 20)


class SecretSourceFlow(unittest.TestCase):
    """A secret held in a neutrally named variable: the PIN, the device secret or a value judged secret by name."""

    def flow(self, rel, code):
        app = good_app()
        app[rel] = code
        return sorted((f.rule, f.line) for f in scan(app) if f.path.endswith(rel))

    def test_dart(self):
        self.assertEqual(self.flow("lib/f.dart", """\
Future<void> a(String pin, Uint8List deviceSecret, SharedPreferences prefs) async {
  final t = pin;
  final u = t.trim();
  print(u);
  final d = deviceSecret;
  await prefs.setString('k', d);
  Clipboard.setData(ClipboardData(text: t));
  final c = decoyKey;
  debugPrint(c);
}
"""), [("clipboard-seed", 7), ("log-leak", 4), ("log-leak", 9), ("storage-key", 6)])

    def test_dart_goes_to_unlock(self):
        self.assertEqual(self.flow("lib/g.dart", """\
Future<void> a(TextEditingController controller, Vault vault) async {
  final v = controller.text;
  final w = v;
  print(w);
  vault.unlock(pin: utf8.encode(w));
}
Future<void> b(TextEditingController controller) async {
  final v = controller.text;
  print(v);
}
"""), [("log-leak", 4)])

    def test_dart_non_secret_is_silent(self):
        self.assertEqual(self.flow("lib/h.dart", """\
Future<void> a(String pin, String name, SharedPreferences prefs, Vault vault) async {
  final t = name;
  final n = pin.length;
  final ok = pin == name;
  final s = vault.unlock(pin: utf8.encode(pin));
  final pinLength = 6;
  final k = pinLength;
  print(t);
  print(n);
  print(ok);
  print(s);
  print(k);
  prefs.setInt('x', n);
}
"""), [])

    def test_kotlin(self):
        self.assertEqual(self.flow("android/app/src/main/kotlin/w/Flow.kt", """\
class Flow(private val prefs: SharedPreferences, private val vault: Vault) {
    fun a(pin: String, deviceSecret: ByteArray) {
        val x = pin
        val y = x
        Log.d("t", y)
        prefs.edit().putString("k", "$x").apply()
        val z = deviceSecret
        File(dir, "f").writeBytes(z)
        val n = pin.length
        Log.d("t", "$n")
    }

    fun b(editText: EditText) {
        val raw = editText.text.toString()
        Timber.i(raw)
        vault.unlock(raw.toByteArray())
        val other = editText.hint.toString()
        Timber.i(other)
    }
}
"""), [("log-leak", 5), ("log-leak", 15), ("storage-key", 6), ("storage-key", 8)])

    def test_dart_own_name(self):
        self.assertEqual(self.flow("lib/o.dart", """\
Future<void> a(String pin, Uint8List deviceSecret, SharedPreferences prefs) async {
  print(pin);
  print('pin=$pin');
  print("pin=${pin}");
  debugPrint('$deviceSecret');
  await prefs.setString('k', pin);
  print('Enter PIN');
  print(pin.length);
  print('${pin.length}');
  print(pin.isEmpty);
  print(pin == 'x');
  print(isPinSet());
  print(pinLength);
}
"""), [("log-leak", 2), ("log-leak", 3), ("log-leak", 4), ("log-leak", 5), ("storage-key", 6)])

    def test_kotlin_own_name(self):
        self.assertEqual(self.flow("android/app/src/main/kotlin/w/Own.kt", """\
fun f(pin: String, deviceSecret: ByteArray, dir: File) {
    Log.d("t", pin)
    Log.d("t", "pin=$pin")
    Log.d("t", "pin=${pin}")
    File(dir, "f").writeBytes(deviceSecret)
    Log.d("t", "Enter PIN")
    Log.d("t", "${pin.length}")
    Log.d("t", pin.isEmpty().toString())
    Log.d("t", (pin == "1").toString())
    Log.d("t", pinOf(1))
}
"""), [("log-leak", 2), ("log-leak", 3), ("log-leak", 4), ("storage-key", 5)])

    def test_swift_own_name(self):
        self.assertEqual(self.flow("ios/Runner/Own.swift", """\
func f(pin: String, deviceSecret: Data) {
    NSLog("%@", pin)
    NSLog("pin=\\(pin)")
    UserDefaults.standard.set(deviceSecret, forKey: "k")
    NSLog("Enter PIN")
    NSLog("\\(pin.isEmpty)")
    NSLog("%d", pin.isEmpty)
    NSLog("%d", pin == "1")
}
"""), [("log-leak", 2), ("log-leak", 3), ("storage-key", 4)])

    def test_local_stays_in_its_function(self):
        self.assertEqual(self.flow("android/app/src/main/kotlin/w/Scope.kt", """\
class Scope {
    fun a(pin: String) {
        val x = pin
    }

    fun b(x: String) {
        Log.d("t", x)
    }
}
"""), [])

    def test_kotlin_field(self):
        self.assertEqual(self.flow("android/app/src/main/kotlin/w/Field.kt", """\
class Field(private val vault: Vault) {
    private var cache: String? = null
    fun a(pin: String) { this.cache = pin }
    fun b() { Log.w("t", cache) }
}
"""), [("log-leak", 4)])

    def test_swift(self):
        self.assertEqual(self.flow("ios/Runner/Flow.swift", """\
func a(pin: String, deviceSecret: Data) throws {
    let t = deviceSecret
    UserDefaults.standard.set(t, forKey: "k")
    let u = pin
    NSLog("%@", u)
    try t.write(to: url)
    UIPasteboard.general.string = u
    let q = pin.isEmpty
    NSLog("%d", q)
}
func b(field: UITextField, vault: Vault) throws {
    let v = field.text ?? ""
    os_log("%@", v)
    _ = try vault.unlock(pin: Data(v.utf8))
    let w = field.placeholder ?? ""
    os_log("%@", w)
}
"""), [("log-leak", 5), ("log-leak", 13), ("storage-key", 3), ("storage-key", 6)])

    def test_secure_storage_is_where_a_device_secret_belongs(self):
        self.assertEqual(self.flow("lib/s.dart", """\
Future<void> a(Uint8List deviceSecret, FlutterSecureStorage store) async {
  final d = base64Encode(deviceSecret);
  await store.write(key: 'c7', value: d);
}
"""), [])

    def test_long_input_scans_fast(self):
        code = "void a() {\n" + "val x = y = " * 4000 + "\n" + " " * 100000 + "\nunlock(" + "(" * 5000 + "\n" * 30000 + "}\n"
        start = time.monotonic()
        self.flow("android/app/src/main/kotlin/w/Long.kt", code)
        self.flow("lib/long.dart", "final t = " + "a.trim() " * 5000 + "\n" + "x = " * 20000 + ";\n")
        self.assertLess(time.monotonic() - start, 10)


class Cli(unittest.TestCase):
    def run_cli(self, files, *args):
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            out = io.StringIO()
            with redirect_stdout(out):
                code = dc.main([d, *args])
            return code, out.getvalue()

    def test_markdown_excludes_untrusted_source(self):
        app = good_app()
        app["lib/private.dart"] = "void f() { prefs.setBool('decoy', true); } // @everyone"
        code, out = self.run_cli(app, "--format", "markdown")
        self.assertEqual(code, 1)
        self.assertIn("## duress-check — FAIL", out)
        self.assertIn("| `storage-key` | error | 1 |", out)
        self.assertIn("Static scan only", out)
        self.assertNotIn("private.dart", out)
        self.assertNotIn("@everyone", out)

    def test_summary_groups_without_source(self):
        app = good_app()
        for name in ("private_one", "private_two"):
            app[f"lib/{name}.dart"] = "void f() { prefs.setBool('decoy', true); }\n"
        code, out = self.run_cli(app, "--summary")
        self.assertEqual(code, 1)
        self.assertIn("ERROR storage-key x2", out)
        self.assertNotIn("private_", out)
        self.assertNotIn("prefs", out)
        self.assertEqual(self.run_cli(good_app(), "--summary")[0], 0)

    def test_exit_codes(self):
        code, out = self.run_cli(good_app())
        self.assertEqual(code, 0)
        self.assertIn("PASS: 0 error(s), 0 warning(s)", out)
        app = good_app()
        app["ios/Runner/SceneDelegate.swift"] = GOOD_SWIFT.replace("UIVisualEffectView", "UIView").replace(
            "UIBlurEffect", "UIColor")
        code, out = self.run_cli(app)
        self.assertEqual(code, 0)
        self.assertIn("PASS: 0 error(s), 1 warning(s)", out)
        self.assertEqual(self.run_cli(app, "--strict")[0], 1)
        self.assertEqual(self.run_cli(app, "--strict", "--ignore", "ios-snapshot")[0], 0)
        app["lib/x.dart"] = "void f() { prefs.setBool('decoy', true); }\n"
        code, out = self.run_cli(app)
        self.assertEqual(code, 1)
        self.assertIn("ERROR   storage-key", out)
        self.assertIn("How to fix:", out)
        self.assertEqual(self.run_cli(app, "--exclude", "lib/x.dart")[0], 0)
        self.assertEqual(self.run_cli(app, "--ignore", "no-such-rule")[0], 2)

    def test_json(self):
        app = good_app()
        app["lib/x.dart"] = "void f() { prefs.setBool('decoy', true); }\n"
        code, out = self.run_cli(app, "--json")
        r = json.loads(out)
        self.assertEqual((code, r["result"]), (1, "fail"))
        self.assertEqual(r["platforms"]["ios"], [os.path.join("ios", "Runner.xcodeproj")])
        f = r["findings"][0]
        self.assertEqual((f["rule"], f["severity"], f["path"], f["line"]), ("storage-key", "error", "lib/x.dart", 1))
        self.assertTrue(f["fix"] and f["doc"].startswith("docs/INTEGRATION.md"))

    def test_every_rule_is_documented(self):
        with open(os.path.join(ROOT, "tools", "duress-check", "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        for r in dc.RULES:
            self.assertIn(f"`{r}`", readme)


# --------------------------------------------------------------------------------------------------------------
# One report for all three parts: device report lines (package:duress/check_report.dart) + the static scan.

def scenario_line(failed=(), drop=(), state=True, result=None, prefix="I/flutter (4242): "):
    names = [n for n in dc.SCENARIO_CHECKS + (dc.SCENARIO_STATE_CHECKS if state else []) if n not in drop]
    steps = [{"name": n, "passed": n not in failed, **({"detail": "layout differs"} if n in failed else {})}
             for n in names]
    r = {"format": 1, "check": "pin-scenario", "result": result or ("fail" if failed else "pass"), "steps": steps,
         "device": "android"}
    return prefix + dc.REPORT_PREFIX + json.dumps(r)


def timing_line(t=1.2, n=30, threshold=4.5, labels=("real", "duress", "panic", "wrong"), result=None):
    pairs = [{"a": a, "b": b, "t": t if (a, b) == ("real", "panic") else 0.3}
             for i, a in enumerate(labels) for b in labels[i + 1:]]
    r = {"format": 1, "check": "unlock-timing", "result": result or ("pass" if abs(t) < threshold else "fail"),
         "threshold": threshold, "outcomes": {l: {"n": n, "median_ms": 800.0} for l in labels}, "pairs": pairs,
         "worst": max(pairs, key=lambda p: abs(p["t"]))}
    return dc.REPORT_PREFIX + json.dumps(r)


class DeviceReports(unittest.TestCase):
    def run_all(self, *lines, args=("--all",), files=None):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app")
            write(app, files or good_app())
            log = os.path.join(d, "device.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write("00:01 +0: loading\n" + "\n".join(lines) + "\nAll tests passed!\n")
            out = io.StringIO()
            with redirect_stdout(out):
                code = dc.main([app, *args, "--device-report", log])
            return code, out.getvalue()

    def parts(self, *lines, **kw):
        code, out = self.run_all(*lines, args=kw.pop("args", ("--all",)) + ("--json",), **kw)
        r = json.loads(out)
        return code, r["result"], {(p["check"], p["result"]) for p in r["parts"]}, r

    def test_markdown_combined(self):
        args = ("--all", "--format", "markdown")
        code, out = self.run_all(scenario_line(), args=args)
        self.assertEqual(code, 1)
        self.assertIn("| unlock timing | NOT RUN |", out)
        self.assertNotIn("device.log", out)
        code, out = self.run_all(scenario_line(), timing_line(), args=args)
        self.assertEqual(code, 0)
        self.assertIn("| PIN scenario | PASS |", out)

    def test_summary_marks_missing_without_log_path(self):
        code, out = self.run_all(scenario_line(), args=("--all", "--summary"))
        self.assertEqual(code, 1)
        self.assertIn("PIN scenario PASS", out)
        self.assertIn("unlock timing NOT RUN", out)
        self.assertNotIn("device.log", out)
        self.assertNotIn("android", out)

    def test_all_three_pass(self):
        code, out = self.run_all(scenario_line(), timing_line())
        self.assertEqual(code, 0, out)
        self.assertIn("PIN scenario   PASS     all 15 checks passed (android, ", out)
        self.assertIn("unlock timing  PASS     largest |t| = 1.20 (real vs panic) < 4.5", out)
        self.assertIn("PASS: static scan, PIN scenario and unlock timing all passed", out)

    def test_missing_part_fails_only_with_all(self):
        code, out = self.run_all(scenario_line())
        self.assertEqual(code, 1)
        self.assertIn("unlock timing  NOT RUN  no report line", out)
        self.assertIn("FAIL: not run: unlock timing", out)
        code, out = self.run_all(scenario_line(), args=())
        self.assertEqual(code, 0)
        self.assertIn("PASS for the parts that ran; not run: unlock timing", out)
        code, out = self.run_all(args=("--all",))
        self.assertEqual(code, 1)
        self.assertIn("FAIL: not run: PIN scenario, unlock timing", out)

    def test_failing_parts(self):
        code, result, parts, r = self.parts(scenario_line(failed=["decoy looks like the real wallet"]),
                                            timing_line(t=-6.0))
        self.assertEqual((code, result), (1, "fail"))
        self.assertEqual(parts, {("static-scan", "pass"), ("pin-scenario", "fail"), ("unlock-timing", "fail")})
        scenario = next(p for p in r["parts"] if p["check"] == "pin-scenario")
        self.assertEqual(scenario["failures"], ["decoy looks like the real wallet: layout differs"])
        self.assertEqual((scenario["device"], scenario["source"].endswith("device.log:2")), ("android", True))

    def test_static_failure_fails_the_whole(self):
        app = good_app()
        app["lib/x.dart"] = "void f() { prefs.setBool('decoy', true); }\n"
        code, result, parts, _ = self.parts(scenario_line(), timing_line(), files=app)
        self.assertEqual((code, result), (1, "fail"))
        self.assertIn(("static-scan", "fail"), parts)

    def test_any_failing_run_fails(self):
        code, _, parts, _ = self.parts(scenario_line(), scenario_line(failed=["wrong PIN is rejected"]), timing_line())
        self.assertEqual(code, 1)
        self.assertEqual(parts, {("static-scan", "pass"), ("pin-scenario", "pass"), ("pin-scenario", "fail"),
                                 ("unlock-timing", "pass")})

    def test_report_cannot_be_talked_into_a_pass(self):
        # A raised threshold is judged at 4.5.
        self.assertEqual(self.parts(scenario_line(), timing_line(t=6.0, threshold=1e9))[0], 1)
        # "pass" over failing checks, or with checks missing.
        self.assertEqual(self.parts(scenario_line(failed=["wrong PIN is rejected"], result="pass"),
                                    timing_line())[0], 1)
        self.assertEqual(self.parts(scenario_line(drop=["real PIN is rejected after panic"]), timing_line())[0], 1)
        # Not every pair compared.
        line = timing_line()
        r = json.loads(line[len(dc.REPORT_PREFIX):])
        r["pairs"] = r["pairs"][:1]
        self.assertEqual(self.parts(scenario_line(), dc.REPORT_PREFIX + json.dumps(r))[0], 1)
        # A "fail" stays a fail.
        self.assertEqual(self.parts(scenario_line(), timing_line(result="fail"))[0], 1)

    def test_non_finite_numbers_are_rejected(self):
        # NaN compares false with the threshold, so it must not count as a small t.
        for bad in ("NaN", "Infinity", "-Infinity"):
            line = timing_line().replace('"t": 1.2', f'"t": {bad}')
            with self.subTest(t=bad), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(self.run_all(scenario_line(), line)[0], 2)
                self.assertIn("not valid JSON", err.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(self.run_all(scenario_line(), timing_line().replace('"threshold": 4.5',
                                                                                '"threshold": NaN'))[0], 2)
        # A huge finite t (how the Dart report writes an infinite one) fails.
        self.assertEqual(self.parts(scenario_line(), timing_line(t=-1e9))[0], 1)

    def test_warnings_fail_with_strict(self):
        lines = (scenario_line(), timing_line(n=10))
        code, out = self.run_all(*lines)
        self.assertEqual(code, 0, out)
        self.assertIn("WARNING: only 10 samples per outcome", out)
        for options in ((), ("--summary",), ("--format", "markdown")):
            for strict, label in ((False, "PASS"), (True, "FAIL")):
                args = ("--all", *options) + (("--strict",) if strict else ())
                with self.subTest(args=args):
                    code, out = self.run_all(*lines, args=args)
                    self.assertEqual(code, int(strict), out)
                    self.assertRegex(out, rf"unlock timing[\s|]+{label}")
        code, result, parts, _ = self.parts(*lines, args=("--all", "--strict"))
        self.assertEqual((code, result), (1, "fail"))
        self.assertIn(("unlock-timing", "fail"), parts)

    def timing_part(self, line):
        _, _, _, r = self.parts(scenario_line(), line)
        return next(p for p in r["parts"] if p["check"] == "unlock-timing")

    def test_timing_judges_the_value_just_below_the_threshold(self):
        # Producers write t at full precision; a value rounded to 4.500 would fail a run that passed on the device.
        self.assertEqual(self.timing_part(timing_line(t=4.4998483164))["result"], "pass")
        self.assertEqual(self.timing_part(timing_line(t=-4.4998483164))["result"], "pass")
        self.assertEqual(self.timing_part(timing_line(t=4.5))["result"], "fail")
        self.assertEqual(self.timing_part(timing_line(t=-4.504))["result"], "fail")

    def test_timing_pairs_and_keys_in_any_order(self):
        # A JSON object has no order: the same report re-encoded with sorted keys must judge the same.
        line = timing_line(t=0.0)
        r = json.loads(line[len(dc.REPORT_PREFIX):])
        for p in r["pairs"]:
            p["a"], p["b"] = p["b"], p["a"]
        for encoded in (json.dumps(r, sort_keys=True), json.dumps(r)):
            with self.subTest(encoded=encoded[:60]):
                part = self.timing_part(dc.REPORT_PREFIX + encoded)
                self.assertEqual(part["result"], "pass", part)
                self.assertIn("< 4.5", part["summary"])

    def test_timing_rejects_self_and_repeated_pairs(self):
        r = json.loads(timing_line()[len(dc.REPORT_PREFIX):])
        cases = {
            "the report compares an outcome with itself": r["pairs"][:-1] + [{"a": "real", "b": "real", "t": 0.1}],
            "the report compares a pair of outcomes more than once": r["pairs"] + [
                {"a": "duress", "b": "real", "t": 0.1}],
        }
        for failure, pairs in cases.items():
            with self.subTest(failure=failure):
                part = self.timing_part(dc.REPORT_PREFIX + json.dumps({**r, "pairs": pairs}))
                self.assertEqual(part["result"], "fail")
                self.assertIn(failure, part["failures"])

    def test_timing_summary_sign_follows_t_alone(self):
        # An incomplete report fails, but its largest t is still below the threshold and the summary says so.
        r = json.loads(timing_line(t=0.0)[len(dc.REPORT_PREFIX):])
        part = self.timing_part(dc.REPORT_PREFIX + json.dumps({**r, "pairs": r["pairs"][:-1]}))
        self.assertEqual(part["result"], "fail")
        self.assertIn("the report does not compare every pair of outcomes", part["failures"])
        self.assertIn("< 4.5", part["summary"])
        self.assertNotIn(">= 4.5", part["summary"])

    def test_all_requires_every_timing_outcome(self):
        # Real against wrong alone says nothing: a wrong PIN is visible anyway. Duress and panic are what matter.
        lines = (scenario_line(), timing_line(labels=("real", "wrong")))
        code, out = self.run_all(*lines)
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL: outcomes not measured: duress, panic (measure real, duress, panic and wrong PINs) "
                      "(required with --all)", out)
        self.assertNotIn("WARNING: outcomes not measured", out)
        self.assertNotIn("all passed", out)
        code, out = self.run_all(*lines, args=())
        self.assertEqual(code, 0, out)
        self.assertIn("WARNING: outcomes not measured: duress, panic", out)
        self.assertEqual(self.run_all(scenario_line(), timing_line())[0], 0)

    def test_all_requires_persistent_state(self):
        code, out = self.run_all(scenario_line(state=False), timing_line())
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL: no persistentState given", out)
        code, out = self.run_all(scenario_line(state=False), timing_line(), args=())
        self.assertEqual(code, 0, out)
        self.assertIn("WARNING: no persistentState given", out)

    def test_one_of_two_state_checks_is_a_failure(self):
        one = scenario_line(drop=(dc.SCENARIO_STATE_CHECKS[1],))
        for args in (("--all",), ()):
            code, out = self.run_all(one, timing_line(), args=args)
            self.assertEqual(code, 1, out)
            self.assertIn(f"{dc.SCENARIO_STATE_CHECKS[1]}: missing from the report", out)
        self.assertEqual(self.run_all(scenario_line(), timing_line())[0], 0)
        self.assertEqual(self.run_all(scenario_line(state=False), timing_line(), args=())[0], 0)

    def test_run_id_binds_reports_to_the_run(self):
        def with_id(line, run_id):
            head, payload = line.split(dc.REPORT_PREFIX)
            r = json.loads(payload)
            r["run_id"] = run_id
            return head + dc.REPORT_PREFIX + json.dumps(r)
        good = (with_id(scenario_line(), "42-1"), with_id(timing_line(), "42-1"))
        self.assertEqual(self.run_all(*good, args=("--all", "--run-id", "42-1"))[0], 0)
        code, out = self.run_all(*good, args=("--all", "--run-id", "43-1"))
        self.assertEqual(code, 1)
        self.assertIn("report is from run '42-1', not '43-1'", out)
        code, out = self.run_all(scenario_line(), timing_line(), args=("--all", "--run-id", "43-1"))
        self.assertEqual(code, 1)
        self.assertIn("report has no run_id", out)
        # An unset CI variable must not switch the binding off.
        for empty in ("", "  "):
            with self.subTest(run_id=empty), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(self.run_all(scenario_line(), timing_line(), args=("--all", "--run-id", empty))[0], 2)
                self.assertIn("--run-id is empty", err.getvalue())

    def test_unreadable_reports_are_usage_errors(self):
        bad = [
            dc.REPORT_PREFIX + '{"format": 1, "check": "pin-scenario", "result": "pass", "steps": [',
            scenario_line(prefix="").replace('"format": 1', '"format": 2'),
            dc.REPORT_PREFIX + '{"format": 1, "check": "other", "result": "pass"}',
            dc.REPORT_PREFIX + '{"format": 1, "check": "pin-scenario", "result": "ok", "steps": []}',
            dc.REPORT_PREFIX + '{"format": 1, "check": "unlock-timing", "result": "pass", "threshold": 4.5, '
                               '"outcomes": {"real": {"n": 30, "median_ms": 1}}, "pairs": []}',
            # Shapes that used to crash with a TypeError traceback.
            timing_line().replace('"a": "real"', '"a": ["real"]', 1),
            timing_line().replace('"b": "duress"', '"b": {"x": 1}', 1),
            timing_line().replace('"n": 30', '"n": true', 1),
            dc.REPORT_PREFIX + '{"format": 1, "check": "unlock-timing", "result": "pass", "threshold": 4.5, '
                               '"outcomes": [], "pairs": []}',
        ]
        for line in bad:
            with self.subTest(line=line), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(self.run_all(line)[0], 2)
                self.assertIn("device.log:2", err.getvalue())
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(dc.main([ROOT, "--device-report", "/no/such/file"]), 2)

    def test_static_only_output_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, good_app())
            out = io.StringIO()
            with redirect_stdout(out):
                dc.main([d, "--json"])
        self.assertNotIn("parts", json.loads(out.getvalue()))


class NotScanned(unittest.TestCase):
    """Whatever cannot be checked is a `not-scanned` warning, so --strict fails; what is skipped on purpose is not."""

    LEAK = 'fun f(pin: String) { Log.d("w", "pin=$pin") }\n'
    LAYOUT = ('<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">\n'
              '  <EditText android:id="@+id/pin" android:inputType="numberPassword"/>\n')  # not closed

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "app")
        write(self.root, good_app())

    def path(self, rel):
        return os.path.join(self.root, rel)

    def put(self, rel, data):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "wb") as fh:
            fh.write(data)

    def link(self, target, rel, **kw):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        try:
            os.symlink(target, self.path(rel), **kw)
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks here")

    def run_main(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = dc.main([self.root, "--json", *args])
        return code, json.loads(out.getvalue())

    def assert_not_scanned(self, rel, text):
        """Exactly one finding: a warning for `rel`; it fails --strict only."""
        code, out = self.run_main()
        self.assertEqual([(f["rule"], f["severity"], f["path"]) for f in out["findings"]],
                         [("not-scanned", "warning", os.path.normpath(rel))])
        self.assertIn(text, out["findings"][0]["message"])
        self.assertEqual(code, 0)
        self.assertEqual(self.run_main("--strict")[0], 1)
        self.assertEqual(self.run_main("--strict", "--ignore", "not-scanned")[0], 0)
        return out

    def assert_clean(self, *args):
        code, out = self.run_main("--strict", *args)
        self.assertEqual((code, out["findings"]), (0, []))
        return out

    def test_clean_project_stays_clean(self):
        self.assert_clean()

    def test_oversized_source(self):
        self.put("lib/big.kt", self.LEAK.encode() + b"//" + b"x" * dc.MAX_FILE)
        out = self.assert_not_scanned("lib/big.kt", "Larger than 2 MiB")
        self.assertEqual(out["files_scanned"], self.clean_count())

    def test_source_at_the_limit_is_scanned(self):
        self.put("lib/big.kt", self.LEAK.encode() + b"/" * (dc.MAX_FILE - len(self.LEAK)))
        self.assertEqual([f["rule"] for f in self.run_main()[1]["findings"]], ["log-leak"])

    def clean_count(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, good_app())
            sc = dc.Scanner(d)
            sc.run()
            return sc.files_scanned

    def test_skipped_places_stay_silent(self):
        big = b"x" * (dc.MAX_FILE + 1)
        for rel in ("build/a.kt", "node_modules/a.js", "test/a.kt", "lib/a_test.dart", "lib/a.g.dart", "old/a.kt"):
            self.put(rel, big)
        for rel in ("build/Gone.kt", "test/Gone.kt", "lib/b_test.dart", "lib/b.g.dart", "old/Gone.kt"):
            self.link("nowhere", rel)
        outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(outside)
        for rel in ("node_modules/dep", "ios/.symlinks/plugin", "build/dep", "tests/dep", "old/dep"):
            self.link(outside, rel, target_is_directory=True)
        self.assert_clean("--exclude", "old")

    def test_broken_layout(self):
        rel = "android/app/src/main/res/layout/pin.xml"
        self.put(rel, self.LAYOUT.encode())
        out = self.assert_not_scanned(rel, "Could not parse the XML")
        self.assertEqual(out["files_scanned"], self.clean_count())

    def test_layout_with_unknown_encoding(self):
        rel = "android/app/src/main/res/layout/pin.xml"
        self.put(rel, b'<?xml version="1.0" encoding="no-such"?><a/>')
        self.assert_not_scanned(rel, "Could not parse the XML")

    def test_broken_backup_rules(self):
        rel = "android/app/src/main/res/xml/extraction.xml"
        self.put(rel, b"<data-extraction-rules>\n<cloud-backup>\n")
        findings = self.run_main()[1]["findings"]
        self.assertEqual([f["path"] for f in findings if f["rule"] == "not-scanned"], [os.path.normpath(rel)])

    def test_backup_rules_shared_by_two_manifests_reported_once(self):
        self.put("android/app/src/free/AndroidManifest.xml", GOOD_MANIFEST.encode())
        self.put("android/app/src/free/res/xml/extraction.xml", b"<broken")
        self.put("android/app/src/main/res/xml/extraction.xml", b"<broken")
        paths = [f["path"] for f in self.run_main()[1]["findings"] if f["rule"] == "not-scanned"]
        self.assertEqual(len(paths), 2)
        self.assertEqual(len(set(paths)), 2)

    def test_broken_manifest_reported_once(self):
        rel = "android/app/src/main/AndroidManifest.xml"
        self.put(rel, GOOD_MANIFEST.replace("</manifest>", "").encode())
        findings = self.run_main()[1]["findings"]
        self.assertEqual([(f["rule"], f["severity"]) for f in findings], [("android-backup", "warning")])
        self.assertEqual(self.run_main("--strict")[0], 1)

    def test_dangling_symlinks(self):
        for rel in ("lib/Gone.kt", "android/app/src/main/res/layout/gone.xml", "pkg/pubspec.yaml",
                    "ios/Other.xcodeproj/project.pbxproj", "android/app/src/other/AndroidManifest.xml"):
            with self.subTest(rel=rel):
                self.link("nowhere", rel)
                self.assert_not_scanned(rel, "symlink without a target")
                os.remove(self.path(rel))

    def test_dangling_directory_symlink(self):
        self.link("nowhere", "shared")
        self.assert_not_scanned("shared", "Symlink without a target")
        os.remove(self.path("shared"))
        for rel in ("build", "test", ".cache", "logo.png"):  # skipped names and files that are never read
            self.link("nowhere", rel)
        self.assertEqual([f for f in self.run_main()[1]["findings"] if f["rule"] == "not-scanned"], [])

    def test_editor_and_metadata_files_are_silent(self):
        self.put("lib/._a.dart", b"\0\5\x16\7" + b"\0" * 200)
        self.link("user@host.1", "lib/.#a.kt")
        self.assertEqual([f for f in self.run_main()[1]["findings"] if f["rule"] == "not-scanned"], [])

    def test_dangling_backup_rules(self):
        rel = "android/app/src/main/res/xml/extraction.xml"
        os.remove(self.path(rel))
        self.link("nowhere", rel)
        findings = self.run_main()[1]["findings"]
        self.assertEqual([f["path"] for f in findings if f["rule"] == "not-scanned"], [os.path.normpath(rel)])

    def test_unreadable_file_and_directory(self):
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("permissions are not enforced")
        for rel, target in (("lib/locked.kt", "lib/locked.kt"), ("locked", "locked/a.kt")):
            with self.subTest(rel=rel):
                self.put(target, self.LEAK.encode())
                os.chmod(self.path(rel), 0)
                try:
                    self.assert_not_scanned(rel, "Could not read")
                finally:
                    os.chmod(self.path(rel), 0o700)
                    os.remove(self.path(target))

    def test_file_vanishing_mid_scan(self):
        self.put("lib/gone.kt", b"fun f() {}\n")
        walk = os.walk

        def vanishing(*args, **kw):
            for entry in walk(*args, **kw):
                if "gone.kt" in entry[2]:
                    os.remove(os.path.join(entry[0], "gone.kt"))
                yield entry

        with mock.patch.object(os, "walk", vanishing):
            findings = dc.Scanner(self.root).run()
        self.assertEqual(rules(findings), [("not-scanned", "gone.kt", None)])

    def test_file_vanishing_before_suppression_keeps_the_finding(self):
        self.put("lib/leak.kt", self.LEAK.encode())
        sc = dc.Scanner(self.root)
        scan_ios = sc.scan_ios

        def then_remove():
            scan_ios()
            os.remove(self.path("lib/leak.kt"))

        sc.scan_ios = then_remove
        self.assertEqual(rules(sc.run()), [("log-leak", "leak.kt", 1)])

    def test_not_a_regular_file(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs here")
        os.mkfifo(self.path("lib/pipe.kt"))
        self.assert_not_scanned("lib/pipe.kt", "Not a regular file")

    def test_symlinked_directory_outside_the_root(self):
        outside = os.path.join(self.tmp.name, "outside")
        write(outside, {"a.kt": self.LEAK})
        self.link(outside, "shared", target_is_directory=True)
        self.assert_not_scanned("shared", "outside the scanned root")

    def test_symlinked_directory_inside_the_root_is_silent(self):
        self.link(self.path("lib"), "alias", target_is_directory=True)
        self.assert_clean()

    def test_utf16_with_a_bom_is_scanned(self):
        self.put("lib/wide.kt", self.LEAK.encode("utf-16"))
        self.assertEqual([(f["rule"], f["line"]) for f in self.run_main()[1]["findings"]], [("log-leak", 1)])

    def test_undecodable_source(self):
        self.put("lib/wide.kt", self.LEAK.encode("utf-16-le"))
        self.assert_not_scanned("lib/wide.kt", "Not UTF-8 text")

    def test_stray_bytes_are_scanned_without_noise(self):
        self.put("lib/latin.kt", b"// caf\xe9\n" + self.LEAK.encode())
        self.assertEqual([(f["rule"], f["line"]) for f in self.run_main()[1]["findings"]], [("log-leak", 2)])

    def test_device_report_encodings(self):
        log = os.path.join(self.tmp.name, "device.log")
        with open(log, "wb") as fh:
            fh.write((scenario_line() + "\n").encode("utf-16"))
        self.assertEqual([p.check for p in dc.read_device_reports([log])], ["pin-scenario"])
        with open(log, "wb") as fh:
            fh.write(scenario_line().encode("utf-16-le"))
        with self.assertRaisesRegex(dc.ReportError, "not a text file"):
            dc.read_device_reports([log])
        stdin = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\x00"), encoding="utf-8")
        with mock.patch.object(sys, "stdin", stdin), self.assertRaisesRegex(dc.ReportError, "not UTF-8 text"):
            dc.read_device_reports(["-"])


if __name__ == "__main__":
    unittest.main()
