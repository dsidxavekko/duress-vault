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
        "lib/lock.dart": "final lock = AppLifecycleListener(onHide: lockWallet);\n",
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
        start = time.process_time()
        scan(files)
        self.assertLess(time.process_time() - start, 5)

    def test_long_chain_in_an_sdk_path_scans_fast(self):
        # The `receiver.blobName(` token backtracked exponentially on `A .A .A …(` (CodeQL).
        files = good_app()
        files["lib/sdk.dart"] = ("Future<void> f() async { final db = File('${(await getApplicationSupportDirectory())"
                                 ".path}/' + A" + " .A" * 40 + "(x) + s.blobName('bdk.sqlite')); }\n")
        start = time.process_time()
        scan(files)
        self.assertLess(time.process_time() - start, 5)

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
        start = time.process_time()
        scan(files)
        # About 2 s locally and grows linearly with the input; the bound catches backtracking, not slow runners.
        self.assertLess(time.process_time() - start, 20)

    def test_escaped_quotes_scan_in_linear_time(self):
        run = '\\"' * 50000
        start = time.process_time()
        dc.Scanner.STRING_LIT.sub(" ", run)
        files = good_app()
        files["lib/clip.dart"] = "void a() { Clipboard.setData(ClipboardData(text: " + run + ")); }\n"
        scan(files)
        self.assertLess(time.process_time() - start, 20)

    def test_member_chain_root_is_linear(self):
        # A regex for the receiver of a member backtracked exponentially on `A.A .A .A …(` (CodeQL).
        start = time.process_time()
        for chain in ("A.A" + " .A" * 100000 + "(", "A.A" + " .A" * 100000):
            dc.Scanner._chain_root(chain)
        self.assertLess(time.process_time() - start, 5)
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

    def test_vault_the_system_never_backs_up_needs_no_rules(self):
        """The recipe of ANDROID.md §2 with backup left on. The exemption ends where the scan cannot follow a path."""
        vault = "    fun open%d(s: ByteArray%s) = Vault.withFile(%s, VaultConfig(deviceSecret = s))\n"
        inside = vault % (1, "", 'File(File(context.noBackupFilesDir, "s"), "c7").path')

        def found(*members):
            app = {"app/src/main/AndroidManifest.xml": GOOD_MANIFEST.replace(
                       '"false" android:dataExtractionRules="@xml/extraction"', '"true"'),
                   "app/src/main/kotlin/w/Vaults.kt":
                       "class Vaults(val context: Context) {\n" + "".join(members) + "}\n"}
            return [(f.rule, f.severity, f.line) for f in scan(app) if f.rule == "android-backup"]

        backup = [("android-backup", "error", 2)]
        self.assertEqual(found(inside), [])
        self.assertEqual(found(vault % (1, "", 'File(context.cacheDir, "c7").path')), [])
        for other in (
                vault % (2, "", 'File(File(context.filesDir, "s"), "c7").path'),
                vault % (2, ", path: String", "path"),
                vault % (2, "", 'File(context.noBackupFilesDir, "../files/c7").path'),
                "    fun mine(s: VaultStorage) = Vault.withStorage(s, config)\n",
                '    fun sdk(session: Session) = File(context.filesDir, session.blobName("bdk"))\n',
                '    fun sdk(session: Session, dir: File) = File(dir, session.blobName("bdk"))\n',
                '    fun sdk(session: Session) = context.getDatabasePath(session.blobName("bdk"))\n',
                '    fun db() = Room.databaseBuilder(context, Db::class.java, "wallet.db").build()\n'):
            with self.subTest(other):
                self.assertEqual(found(inside, other), backup)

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

    def test_reassigned_or_shadowed_constant_is_not_guessed(self):
        self.assertEqual(self.findings("lib/cfg.dart", """\
var ms = 0;
void tune() { ms = 900; }
final a = VaultConfig(deviceSecret: s, minUnlockMs: ms);
var step = 100;
void more() { step += 800; }
final b = VaultConfig(deviceSecret: s, minUnlockMs: step);
const wait = 100;
VaultConfig c(int wait) => VaultConfig(deviceSecret: s, minUnlockMs: wait);
void d() { final n = 100; use(n); }
void e() { final n = 900; VaultConfig(deviceSecret: s, minUnlockMs: n); }
"""), [])
        self.assertEqual(self.findings("android/app/src/main/kotlin/w/Cfg.kt", """\
const val wait = 100L
fun a(wait: Long) = VaultConfig(deviceSecret = s, minUnlockMs = wait.toULong())
"""), [])

    def test_constant_used_as_a_named_argument_is_still_judged(self):
        self.assertEqual(self.findings("android/app/src/main/kotlin/w/Cfg.kt", """\
const val minUnlockMs = 100uL
val a = VaultConfig(
    deviceSecret = s,
    minUnlockMs = minUnlockMs,
)
"""), [("unlock-padding", "warning", 2)])

    def test_reassigned_member_of_another_file_is_not_guessed(self):
        app = good_app()
        app["lib/limits.dart"] = "class Limits { static var minMs = 0; static void slow() { minMs = 900; } }\n"
        app["lib/cfg.dart"] = "final a = VaultConfig(deviceSecret: s, minUnlockMs: Limits.minMs);\n"
        self.assertEqual([f.rule for f in scan(app) if f.path.endswith("cfg.dart")], [])
        app["lib/limits.dart"] = "class Limits { static var minMs = 0; }\n"
        self.assertEqual([f.rule for f in scan(app) if f.path.endswith("cfg.dart")], ["unlock-padding"])

    def test_kdf_values_the_library_refuses(self):
        self.assertEqual(self.findings("lib/cfg.dart", """\
final a = KdfConfig(mCostKib: 65536, tCost: 3, pCost: 4);
final b = KdfConfig(mCostKib: 65536, tCost: 3, pCost: 5);
final c = KdfConfig(mCostKib: 65536, tCost: 3, pCost: 0);
final d = KdfConfig(mCostKib: 262144, tCost: 8, pCost: 1);
final e = KdfConfig(mCostKib: 262145, tCost: 3, pCost: 1);
final f = KdfConfig(mCostKib: 65536, tCost: 9, pCost: 1);
"""), [("weak-kdf", "warning", n) for n in (2, 3, 5, 6)])
        self.assertEqual(self.findings("android/app/src/main/kotlin/w/Cfg.kt", """\
val a = KdfConfig(65536u, 3u, 8u)
fun f(k: KdfConfig) { k.pCost = 9u }
"""), [("weak-kdf", "warning", 1), ("weak-kdf", "warning", 2)])

    def test_constants_cycles_and_long_input_stay_fast(self):
        long_sum = " + ".join(["1"] * 5000)
        nested = "(" * 3000 + "1" + ")" * 3000
        code = ("const a = b;\nconst b = a;\n"
                f"final x = VaultConfig(deviceSecret: s, minUnlockMs: a);\n"
                f"final y = VaultConfig(deviceSecret: s, minUnlockMs: {long_sum});\n"
                f"final z = VaultConfig(deviceSecret: s, minUnlockMs: {nested});\n"
                "final w = VaultConfig(deviceSecret: s, minUnlockMs: " + "0_" * 5000 + "x);\n")
        start = time.process_time()
        # Line 5 nests deeper than CALL_DEPTH_LIMIT, so its value was not read: said, not guessed.
        self.assertEqual(self.findings("lib/long.dart", code), [("not-scanned", "warning", 5)])
        self.assertLess(time.process_time() - start, 5)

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
        start = time.process_time()
        self.assertEqual(self.ds("lib/c.dart", code), [])
        self.assertLess(time.process_time() - start, 5)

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
        start = time.process_time()
        scan(files)
        self.assertLess(time.process_time() - start, 20)


class BackgroundLock(unittest.TestCase):
    """An app in which no code reacts to the background is reported; a hook is no proof, so its presence says nothing."""

    @staticmethod
    def found(files):
        return [os.path.basename(f.path) for f in scan(files) if f.rule == "background-lock"]

    def app(self, **extra):
        app = good_app()
        del app["lib/lock.dart"]
        app.update(extra)
        return app

    def test_no_hook_at_all(self):
        self.assertEqual(self.found(self.app()), ["AndroidManifest.xml"])  # the iOS side has a scene hook
        self.assertEqual(self.found(self.app(**{"ios/Runner/SceneDelegate.swift": GOOD_SWIFT.replace(
            "sceneWillResignActive", "show")})), ["AndroidManifest.xml", "Runner.xcodeproj"])

    def test_a_hook_in_a_comment_or_string_is_none(self):
        self.assertEqual(self.found(self.app(**{"lib/x.dart": "// AppLifecycleListener\nfinal a = 'AppLifecycleState';\n"})),
                         ["AndroidManifest.xml"])

    def test_every_kind_of_hook(self):
        for rel, text in (("lib/x.dart", "void didChangeAppLifecycleState(s) {}\n"),
                          ("src/x.ts", "AppState.addEventListener('change', lock);\n"),
                          ("android/app/src/main/kotlin/w/X.kt", "class X { override fun onStop() { lock() } }\n"),
                          ("android/app/src/main/kotlin/w/X.kt", "fun f(e: Lifecycle.Event) = e == Lifecycle.Event.ON_STOP\n"),
                          ("pubspec.yaml", "name: w\ndependencies:\n  flutter_app_lock: ^4.0.0\n")):
            self.assertEqual(self.found(self.app(**{rel: text})), [], text)

    def test_swift_hook(self):
        swift = GOOD_SWIFT.replace("sceneWillResignActive", "show")
        for hook in ("func sceneDidEnterBackground(_ s: UIScene) {}\n", "@Environment(\\.scenePhase) var phase\n",
                     "let n = UIApplication.didEnterBackgroundNotification\n"):
            self.assertEqual(self.found(self.app(**{"ios/Runner/SceneDelegate.swift": swift + hook})),
                             ["AndroidManifest.xml"], hook)


class StoredModels(unittest.TestCase):
    """Fields that a database, a box or a serializer writes under their own names."""

    @staticmethod
    def found(rel, text):
        app = good_app()
        app[rel] = text
        return [(f.rule, f.line, f.severity) for f in scan(app) if f.path.endswith(os.path.basename(rel))]

    def test_dart(self):
        for head in ("@HiveType(typeId: 3)\nclass W extends HiveObject {", "\n@collection\nclass W {".lstrip("\n"),
                     "// x\nclass W extends HiveObject {"):
            self.assertEqual(self.found("lib/w.dart", head + "\n  late String id;\n  bool isDecoy = false;\n}\n"),
                             [("storage-key", 4, "error")], head)
        self.assertEqual(self.found("lib/w.dart", "class Ws extends Table {\n  TextColumn get id => text()();\n"
                                    "  BoolColumn get isDecoy => boolean()();\n}\n"), [("storage-key", 3, "error")])

    def test_kotlin(self):
        self.assertEqual(self.found("android/app/src/main/kotlin/w/W.kt", """\
@Entity
data class W(@PrimaryKey val id: String, val isDecoy: Boolean)
@Serializable
data class S(val currency: String, val duressEnabled: Boolean)
@Serializable
data class T(@SerialName("duress_on") val mode: Boolean)
"""), [("storage-key", 2, "error"), ("storage-key", 4, "warning"), ("storage-key", 6, "warning")])

    def test_swift(self):
        self.assertEqual(self.found("ios/Runner/W.swift", """\
@Model
final class W {
  var id: UUID
  var isDecoy: Bool
}
struct S: Codable {
  var duressEnabled = false
}
"""), [("storage-key", 4, "error"), ("storage-key", 7, "warning")])

    def test_what_is_not_stored_is_not_reported(self):
        for rel, text in (
                ("lib/w.dart", "class W {\n  bool isDecoy = false;\n}\n"),
                ("lib/w.dart", "@collection\nclass A {\n  int x = 0;\n}\nclass W {\n  bool isDecoy = false;\n}\n"),
                ("lib/w.dart", "@collection\nclass A {\n  void f() {\n    bool isDecoy = false;\n  }\n}\n"),
                ("ios/Runner/W.swift", "struct K: Codable {\n  var profileType = 1\n}\n"),
                ("ios/Runner/W.swift", "struct K {\n  var isDecoy = false\n}\n"),
                ("android/app/src/main/kotlin/w/W.kt", "data class W(val isDecoy: Boolean)\n")):
            self.assertEqual(self.found(rel, text), [], text)

    def test_long_classes_scan_fast(self):
        app = good_app()
        app["lib/w.dart"] = "@collection\nclass W {\n" + "  int a = 0;\n" * 20000 + "}\n" + "class A { " * 5000
        app["lib/x.dart"] = "@collection\nclass X {\n" + "late " * 20000 + "\n" + "a " * 20000 + "\n}\n"
        app["ios/Runner/W.swift"] = "@Model class W {\n" + "var a: " + " " * 30000 + "\n" + "{" * 5000 + "}\n"
        app["android/app/src/main/kotlin/w/W.kt"] = "@Entity class W(val a: Int)" + " (a)" * 20000 + "\n"
        start = time.process_time()
        scan(app)
        self.assertLess(time.process_time() - start, 20)


class SerializersAndStores(unittest.TestCase):
    """Hand-written serializers and persisted JavaScript stores."""

    @staticmethod
    def found(files):
        app = good_app()
        app.update(files)
        names = {os.path.basename(rel) for rel in files}
        return sorted((os.path.basename(f.path), f.line, f.severity) for f in scan(app)
                      if f.rule == "storage-key" and os.path.basename(f.path) in names)

    def lines(self, rel, text):
        return [(line, severity) for _, line, severity in self.found({rel: text})]

    def test_dart(self):
        self.assertEqual(self.lines("lib/w.dart", """\
class W {
  Map<String, dynamic> toJson() => {
        'id': id,
        'isDecoy': flag,
        'mode': wallet.isDuress,
      };
  Map<String, Object?> toMap() {
    final map = <String, Object?>{'id': id, if (x) 'panic_on': true};
    map['kind'] = 'decoy';
    return map;
  }
}
"""), [(4, "warning"), (5, "warning"), (8, "warning"), (9, "warning")])

    def test_kotlin_java_swift(self):
        self.assertEqual(self.lines("android/app/src/main/kotlin/w/W.kt", """\
class W {
  fun toJson(): JSONObject = JSONObject()
      .put("id", id)
      .put("isDecoy", flag)
  fun toMap() = mapOf(
      "id" to id,
      "duress" to on,
  )
  fun W.toJSONObject(): JSONObject {
      return JSONObject().apply { put("mode", isPanic) }
  }
}
"""), [(4, "warning"), (7, "warning"), (10, "warning")])
        self.assertEqual(self.lines("android/app/src/main/java/w/W.java", """\
class W {
  public JSONObject toJson() throws JSONException {
    JSONObject o = new JSONObject();
    o.put("isDecoy", decoy);
    return o;
  }
}
"""), [(4, "warning")])
        self.assertEqual(self.lines("ios/Runner/W.swift", """\
struct W {
  func toDictionary() -> [String: Any] {
    return ["id": id, "isDecoy": flag]
  }
  var dictionaryRepresentation: [String: Any] {
    ["duressOn": on]
  }
}
"""), [(3, "warning"), (6, "warning")])

    def test_what_is_not_serialized_is_not_reported(self):
        for rel, text in (
                ("lib/w.dart", "class W {\n  Map<String, dynamic> toJson() => {'isReal': r, 'profiles': list,\n"
                               "      'primaryWallet': p, 'hint': 'Panic button help'};\n}\n"),
                ("lib/w.dart", "void f() {\n  show({'isDecoy': x});\n  w.toJson();\n  if (w.toMap() != null) {\n"
                               "    g({'duress': 1});\n  }\n}\n"),
                ("lib/w.dart", "class W {\n  String toJson() {\n    log('isDecoy');\n    return t == 'decoy' ? a : b;\n"
                               "  }\n}\n"),
                ("lib/w.dart", "class W {\n  String toJson() => x ? 'decoy' : other;\n}\n"),
                ("android/app/src/main/kotlin/w/W.kt", "fun f() = JSONObject().put(\"isDecoy\", 1)\n"),
                ("ios/Runner/W.swift", "func f() {\n  let a = [\"isDecoy\": true]\n}\n")):
            self.assertEqual(self.lines(rel, text), [], text)

    def test_zustand(self):
        head = "import { create } from 'zustand';\nimport { persist } from 'zustand/middleware';\n"
        self.assertEqual(self.lines("src/store.ts", head + """\
export const useStore = create<S>()(
  persist(
    (set, get) => ({
      id: '',
      isDecoy: false,
      panicCount: 0,
      enterDuress: () => set({ on: true }),
      wipeDecoy(x: string) { return x; },
      isReal: true,
      profiles: [] as Profile[],
    }),
    { name: 'app', storage: createJSONStorage(() => AsyncStorage) },
  ),
);
"""), [(7, "error"), (8, "error")])
        self.assertEqual(self.lines("src/store.ts", head + "const s = create(persist((set) => {\n  const a = 1;\n"
                                    "  return { duressPin: a };\n}, { name: 'a' }));\n"), [(5, "error")])
        self.assertEqual(self.lines("src/store.ts", head + "create(persist((set) => ({ isDecoy: false, n: 1 }),\n"
                                    "  { name: 'a', partialize: (s) => ({ n: s.n,\n  m: s.isDuress }) }));\n"),
                         [(5, "error")])

    def test_zustand_not_persisted(self):
        head = "import { create } from 'zustand';\nimport { persist, devtools } from 'zustand/middleware';\n"
        for text in (
                "create(devtools((set) => ({ isDecoy: false })));\ncreate(persist((set) => ({ n: 1 }), {name: 'a'}));\n",
                "create(persist((set) => ({ isDecoy: false }), { name: 'a', storage: j(() => sessionStorage) }));\n",
                "create(persist((set) => ({ isDecoy: false }), options));\n",
                "create(persist((set) => ({ isDecoy: false }), { ...base, name: 'a' }));\n",
                "create(persist((set) => ({ isDecoy: false }), { name: 'a', partialize: ({ isDecoy, ...r }) => r }));\n",
                "create(persist((set) => ({ n: 1, f: async (v: string) => set({ isDecoy: v }) }), { name: 'a' }));\n"):
            self.assertEqual(self.lines("src/store.ts", head + text), [], text)
        self.assertEqual(self.lines("src/store.ts", "import { create } from 'zustand';\n"
                                    "create((set) => ({ isDecoy: false }));\n"), [])

    def test_redux_persist(self):
        slice_ = """\
const initialState: S = {
  isDecoy: false,
  theme: 'a',
};
const walletSlice = createSlice({ name: 'wallet', initialState, reducers: {} });
export default walletSlice.reducer;
"""
        root = ("import { persistReducer } from 'redux-persist';\nimport wallet from './walletSlice';\n"
                "const root = combineReducers({ wallet, decoyUi: ui });\n")
        for config, expected in (
                ("{ key: 'root', storage }", [("root.ts", 3, "error"), ("walletSlice.ts", 2, "error")]),
                ("{ key: 'root', storage, whitelist: ['wallet'] }", [("walletSlice.ts", 2, "error")]),
                ("{ key: 'root', storage, blacklist: ['wallet', 'decoyUi'] }", []),
                ("{ key: 'root', storage, whitelist: keys }", []),
                ("{ ...base, key: 'root' }", [])):
            files = {"src/walletSlice.ts": slice_,
                     "src/root.ts": root + f"export default persistReducer({config}, root);\n"}
            self.assertEqual(self.found(files), expected, config)
        self.assertEqual(self.found({"src/walletSlice.ts": slice_}), [])

    def test_redux_persist_one_reducer(self):
        head = "import { persistReducer } from 'redux-persist';\n"
        self.assertEqual(self.lines("src/r.js", head + "function r(state = { duressOn: false, n: 1 }, action) {\n"
                                    "  return state;\n}\nexport default persistReducer({ key: 'r', storage }, r);\n"),
                         [(2, "error")])
        text = (head + "const config = { key: 'r', storage, blacklist: ['isDecoy'] };\n"
                "const slice = createSlice({ name: 's', initialState: {\n  isDecoy: 1,\n"
                "  panicOn: 0 } });\n"
                "export default persistReducer(config, slice.reducer);\n")
        self.assertEqual(self.lines("src/r.js", text), [(5, "error")])

    def test_watermelon(self):
        self.assertEqual(self.lines("src/model.ts", """\
import { Model, tableSchema } from '@nozbe/watermelondb';
import { field } from '@nozbe/watermelondb/decorators';
export class Wallet extends Model {
  @field('is_decoy') flag;
  @field('name') name;
}
export const t = tableSchema({ name: 'wallets', columns: [
  { name: 'duress_on', type: 'boolean' },
  { name: 'is_real', type: 'boolean' },
] });
"""), [(4, "error"), (8, "error")])
        self.assertEqual(self.lines("src/model.ts", "const t = tableSchema({ name: 'duress' });\n"), [])

    def test_hostile_text_scans_fast(self):
        app = good_app()
        app["lib/a.dart"] = "toJson() {" * 5000 + "\n" + "toJson()" + " " * 30000 + "\n" + "{'a': " * 5000
        app["android/app/src/main/kotlin/w/A.kt"] = "fun a." * 20000 + "\nfun toMap() = " + "x(" * 5000
        app["lib/b.dart"] = "toJson() {" + "(a) 'k': " * 20000 + "x['k'] = " * 20000 + "}\n"
        app["src/a.ts"] = ("import 'zustand/middleware';\nimport 'redux-persist';\nimport" + " " * 30000 + "\n"
                           + "persist(" * 3000 + "\n" + "persist((s) => { " * 2000)
        app["src/b.ts"] = ("import 'redux-persist';\nconst r = combineReducers({ " + "a: r, " * 5000 + "});\n"
                           + "persistReducer({ key: 'k' }, r);\n" * 3000 + "const" + " " * 30000 + "\n")
        start = time.process_time()
        scan(app)
        self.assertLess(time.process_time() - start, 30)


class GuardrailValues(unittest.TestCase):
    """minUnlockMs written as a Duration or a condition, and device secrets that are none."""

    @staticmethod
    def found(rel, text):
        app = good_app()
        app[rel] = text
        return [(f.rule, f.severity) for f in scan(app) if f.path.endswith(os.path.basename(rel))]

    def dart(self, value, extra=""):
        return self.found("lib/v.dart", f"final c = VaultConfig(deviceSecret: s, minUnlockMs: {value});\n{extra}")

    def kotlin(self, value, secret="s"):
        return self.found("android/app/src/main/kotlin/w/V.kt",
                          f"fun c() = VaultConfig(deviceSecret = {secret}, minUnlockMs = {value})\n")

    def test_duration(self):
        low = [("unlock-padding", "warning")]
        self.assertEqual(self.dart("const Duration(milliseconds: 100).inMilliseconds"), low)
        self.assertEqual(self.dart("Duration(seconds: 1).inMilliseconds"), [])
        self.assertEqual(self.dart("Duration(seconds: 0, milliseconds: 5 * 100).inMilliseconds"), low)
        self.assertEqual(self.dart("Duration(milliseconds: measured).inMilliseconds"), [])
        self.assertEqual(self.dart("A.unlock.inMilliseconds", "class A { static const Duration unlock = "
                                   "Duration(milliseconds: 100); }\n"), low)
        self.assertEqual(self.dart("A.unlock.inMilliseconds", "class A { static const Duration unlock = "
                                   "Duration(seconds: 2); }\n"), [])
        self.assertEqual(self.dart("unlock.inMilliseconds", "void a() { final unlock = Duration(milliseconds: 100); }\n"
                                   "void b() { final unlock = Duration(seconds: 2); }\n"), [])
        self.assertEqual(self.kotlin("100.milliseconds.inWholeMilliseconds.toULong()"), low)
        self.assertEqual(self.kotlin("1.seconds.inWholeMilliseconds.toULong()"), [])

    def test_condition(self):
        off, low = [("unlock-padding", "error")], [("unlock-padding", "warning")]
        self.assertEqual(self.kotlin("if (lowEnd) 0uL else 750uL"), off)
        self.assertEqual(self.kotlin("if (lowEnd) 900uL else 750uL"), [])
        self.assertEqual(self.dart("lowEnd ? 750 : 0"), off)
        self.assertEqual(self.dart("lowEnd ? measured : 100"), low)
        # Zero in a debug build is fine when the release build keeps the default.
        self.assertEqual(self.dart("kDebugMode ? 0 : 750"), [])
        self.assertEqual(self.dart("kDebugMode ? 0 : 200"), low)
        self.assertEqual(self.dart("kDebugMode ? 0 : measured"), [])
        self.assertEqual(self.dart("stored ?? 0"), [])
        self.assertEqual(self.kotlin("stored ?: 0uL"), [])

    def test_condition_about_the_build_type(self):
        """Only the value of a release build counts, whichever way round the condition is written."""
        off = [("unlock-padding", "error")]
        for value in ("kDebugMode ? 750 : 0", "!kDebugMode ? 0 : 750", "(!kDebugMode) ? 0 : 750", "kReleaseMode ? 0 : 750",
                      "kDebugMode == false ? 0 : 750", "kDebugMode || lowEnd ? 0 : 750", "!kDebugMode && lowEnd ? 0 : 750",
                      "kDebugMode ? 750 : lowEnd ? 0 : 750", "flavor != 'debug' ? 0 : 750"):
            with self.subTest(value=value):
                self.assertEqual(self.dart(value), off)
        for value in ("!kDebugMode ? 750 : 0", "kReleaseMode ? 750 : 0", "kDebugMode && lowEnd ? 0 : 750",
                      "kDebugMode || kProfileMode ? 0 : 750", "kDebugMode == true ? 0 : 750", "flavor == 'debug' ? 0 : 750"):
            with self.subTest(value=value):
                self.assertEqual(self.dart(value), [])
        self.assertEqual(self.kotlin("if (BuildConfig.DEBUG) 750uL else 0uL"), off)
        self.assertEqual(self.kotlin('if (BuildConfig.BUILD_TYPE == "release") 0uL else 750uL'), off)
        self.assertEqual(self.kotlin("if (!BuildConfig.DEBUG) 750uL else 0uL"), [])
        # A constant says more than its name.
        self.assertEqual(self.dart("isDebug ? 0 : 750", "const isDebug = true;\n"), off)
        self.assertEqual(self.dart("isDebug ? 0 : 750", "const isDebug = kDebugMode;\n"), [])

    def test_decoys_without_a_secret_as_an_expression(self):
        bad = [("device-secret", "error")]
        for value, expected in (
            ("!false", bad), ("(true)", bad), ("lowEnd ? true : false", bad), ("kDebugMode ? false : true", bad),
            ("!kDebugMode", bad), ("true || lowEnd", bad),
            ("!true", []), ("lowEnd ? false : false", []), ("kDebugMode ? true : false", []), ("kDebugMode", []),
            ("lowEnd", []), ("true && lowEnd", []),
        ):
            with self.subTest(value=value):
                self.assertEqual(self.found("lib/v.dart", "final c = VaultConfig(deviceSecret: s, "
                                            f"allowWithoutDeviceSecret: {value});\n"), expected)
        path = "android/app/src/main/kotlin/w/V.kt"
        self.assertEqual(self.found(path, "val allow = !false\nfun c() = VaultConfig(s, 750uL, allow)\n"), bad)
        self.assertEqual(self.found(path, "fun c() = VaultConfig(s, 750uL, if (BuildConfig.DEBUG) true else false)\n"), [])

    def test_hostile_conditions_scan_fast(self):
        start = time.process_time()
        for value in ("!" * 590 + "a", "(" * 290 + "a" + ")" * 290, "a ? " * 140 + "0", "a||" * 190 + "a",
                      "a?b:" * 140 + "0", "!" * 50000 + "a"):
            self.dart(value)
            self.found("lib/v.dart", f"final c = VaultConfig(deviceSecret: s, allowWithoutDeviceSecret: {value});\n")
        self.assertLess(time.process_time() - start, 30)

    def test_device_secret_that_is_none(self):
        bad = [("device-secret", "error")]
        self.assertEqual(self.kotlin("750uL", "SecureRandom().generateSeed(32)"), bad)
        self.assertEqual(self.kotlin("750uL", "sha256(Settings.Secure.getString(r, Settings.Secure.ANDROID_ID))"), bad)
        self.assertEqual(self.kotlin("750uL", "stored ?: SecureRandom().generateSeed(32)"), [])
        self.assertEqual(self.kotlin("750uL", "SecureRandom().generateSeed(32).also { save(it) }"), [])
        self.assertEqual(self.found("ios/Runner/V.swift", "let c = VaultConfig(deviceSecret: Data("
                                    "UIDevice.current.identifierForVendor!.uuidString.utf8))\n"), bad)


class DeviceSecretInCopies(unittest.TestCase):
    """A secret given by a copy of a config, or after a constructor that had none."""

    PATHS = {"kt": "android/app/src/main/kotlin/w/C.kt", "java": "android/app/src/main/java/w/C.java",
             "swift": "ios/Runner/C.swift", "dart": "lib/c.dart"}

    def found(self, lang, code, rule="device-secret"):
        app = good_app()
        app[self.PATHS[lang]] = code + "\n"
        return [(f.severity, f.line) for f in scan(app) if f.rule == rule and f.path == self.PATHS[lang]]

    def check(self, expected, rows, rule="device-secret"):
        for lang, code in rows:
            with self.subTest(lang=lang, code=code):
                self.assertEqual([severity for severity, _ in self.found(lang, code, rule)], expected)

    def test_copy_with_a_secret_that_is_none(self):
        self.check(["error"], (
            ("kt", "fun f(base: VaultConfig) = base.copy(deviceSecret = ByteArray(32))"),
            ("kt", 'fun f(base: VaultConfig) = base.copy(deviceSecret = "0123456789abcdef".toByteArray())'),
            ("kt", "fun f(base: VaultConfig) = base.copy(deviceSecret = SecureRandom().generateSeed(32))"),
            ("kt", "fun f(base: VaultConfig) = base.copy(\n    deviceSecret =\n        ByteArray(32),\n)"),
            ("kt", "fun f(base: VaultConfig): VaultConfig {\n    val s = Random.nextBytes(32)\n"
                   "    return base.copy(deviceSecret = s)\n}"),
            ("kt", "fun f() = VaultConfig().copy(deviceSecret = ByteArray(32))"),
            ("swift", "func f(_ b: VaultConfig) { _ = b.replace(deviceSecret: Data(count: 32)) }"),
            ("dart", "VaultConfig f(VaultConfig b) => b.copyWith(deviceSecret: Uint8List(32));"),
        ))
        self.check(["warning"], (
            ("kt", "fun load(): ByteArray? = null\nfun f(base: VaultConfig) = base.copy(deviceSecret = load())"),
        ))

    def test_copy_that_is_fine(self):
        self.check([], (
            ("kt", "fun f(base: VaultConfig, s: ByteArray) = base.copy(deviceSecret = s)"),
            ("kt", "fun f(base: VaultConfig) {\n    val s = Random.nextBytes(32)\n    save(s)\n"
                   "    open(base.copy(deviceSecret = s))\n}"),
            ("kt", "fun f(state: LoginState) = state.copy(loading = false, secret = ByteArray(32))"),
            ("kt", 'fun f(state: LoginState) = state.copy(deviceSecret = "")'),
            ("kt", "fun f(state: LoginState) = state.copy(bytes = ByteArray(32))"),
            ("dart", "State f(State s) => s.copyWith(deviceSecretShown: false);"),
        ))

    def test_min_unlock_in_a_copy(self):
        off, low = ["error"], ["warning"]
        for expected, value in ((off, "0uL"), (off, "if (lowEnd) 0uL else 750uL"),
                                (low, "100.milliseconds.inWholeMilliseconds.toULong()"), ([], "750uL"),
                                ([], "measured")):
            self.check(expected, (("kt", f"fun f(c: VaultConfig) = c.copy(minUnlockMs = {value})"),),
                       "unlock-padding")
        self.check(low, (("dart", "final c = base.copyWith(minUnlockMs: Duration(milliseconds: 100).inMilliseconds);"),),
                   "unlock-padding")
        self.check(off, (("dart", "final c = base.copyWith(minUnlockMs: lowEnd ? 0 : 750);"),), "unlock-padding")

    def test_secret_given_to_this_config(self):
        self.check([], (
            ("kt", "fun f(s: ByteArray) = VaultConfig().also { it.deviceSecret = s }"),
            ("kt", "fun f(s: ByteArray) = VaultConfig().also { c -> c.deviceSecret = s }"),
            ("kt", "fun f(s: ByteArray) = VaultConfig(minUnlockMs = 800uL)\n    .apply { this.deviceSecret = s }"),
            ("kt", "fun f(s: ByteArray) = VaultConfig().apply { minUnlockMs = 800uL }.copy(deviceSecret = s)"),
            ("kt", "fun f(s: ByteArray) = VaultConfig().let { it.copy(deviceSecret = s) }"),
            ("kt", "fun f(s: ByteArray) = with(VaultConfig()) { copy(deviceSecret = s) }"),
            ("kt", "fun f(s: ByteArray): VaultConfig {\n    val c = VaultConfig()\n    return c.copy(deviceSecret = s)\n}"),
            ("kt", "fun f(s: ByteArray) {\n    var c: VaultConfig = VaultConfig()\n    c.apply { deviceSecret = s }\n}"),
            ("kt", "fun f(s: ByteArray) {\n    val c = VaultConfig()\n    with(c) { deviceSecret = s }\n}"),
            ("kt", "class V {\n    private val config = VaultConfig()\n    fun setUp(s: ByteArray) {\n"
                   "        config.deviceSecret = s\n    }\n}"),
            ("kt", "class V {\n    private var config: VaultConfig? = null\n    fun make() {\n"
                   "        this.config = VaultConfig()\n    }\n    fun setUp(s: ByteArray) {\n"
                   "        this.config?.deviceSecret = s\n    }\n}"),
            ("java", "class V {\n  VaultConfig f(byte[] s) {\n    VaultConfig c = new VaultConfig();\n"
                     "    c.deviceSecret = s;\n    return c;\n  }\n}"),
            ("swift", "func f(_ s: Data) {\n  var c = VaultConfig(minUnlockMs: 800)\n  if ready {\n"
                      "    c.deviceSecret = s\n  }\n}"),
            ("swift", "final class V {\n  var config = VaultConfig()\n  func setUp(_ s: Data) {\n"
                      "    self.config.deviceSecret = s\n  }\n}"),
        ))

    def test_vault_only_deleted_needs_no_secret(self):
        # Vault.delete() never unlocks, so a missing secret cannot leak a decoy; any other use still counts.
        self.check([], (
            ("dart", "Future<void> reset(String path) async {\n  final vault = Vault.withFile(path: path, "
                     "config: VaultConfig());\n  try {\n    vault.delete();\n  } finally {\n"
                     "    vault.dispose();\n  }\n}"),
        ))
        self.check(["error"], (
            ("dart", "Future<void> open(String path) async {\n  final vault = Vault.withFile(path: path, "
                     "config: VaultConfig());\n  vault.unlock('1234');\n}"),
            ("dart", "Future<void> reset(String path) async {\n  final vault = Vault.withFile(path: path, "
                     "config: VaultConfig());\n  vault.delete();\n  vault.unlock('1234');\n}"),
        ))

    def test_secret_given_to_something_else(self):
        self.check(["error"], (
            ("kt", 'fun f() = Vault.withFile("p", VaultConfig())\n\nfun g() {\n    val deviceSecret = load()\n}'),
            ("kt", 'fun f() = Vault.withFile("p", VaultConfig())\nfun g(o: Other) {\n    o.deviceSecret = load()\n}'),
            ("kt", 'fun f(o: Other) {\n    Vault.withFile("p", VaultConfig())\n    o.deviceSecret = load()\n}'),
            ("kt", "fun f(o: Other) {\n    val c = VaultConfig()\n    o.deviceSecret = load()\n    open(c)\n}"),
            ("kt", "fun f(o: Other) {\n    val c = VaultConfig()\n    o.c.deviceSecret = load()\n}"),
            ("kt", "fun f() {\n    val c = VaultConfig()\n    open(c)\n}\nfun g(c: Other) {\n"
                   "    c.deviceSecret = load()\n}"),
            ("kt", "class V {\n    val c = VaultConfig()\n    fun g(c: Other) {\n        c.deviceSecret = load()\n"
                   "    }\n}"),
            ("kt", "class V {\n    val c = VaultConfig()\n    fun g() {\n        val c = Other()\n"
                   "        c.deviceSecret = load()\n    }\n}"),
            ("kt", "fun f(o: Other) = VaultConfig().apply { o.deviceSecret = load() }"),
            ("kt", "fun f(o: Other) = VaultConfig().also { o.deviceSecret = load() }"),
            ("java", "class V {\n  void f(Other o) {\n    VaultConfig c = new VaultConfig();\n"
                     "    o.deviceSecret = load();\n  }\n}"),
            ("swift", 'func f() { _ = Vault.withFile(path: "p", config: VaultConfig()) }\n'
                      "func g(_ o: Other) { o.deviceSecret = load() }"),
            ("swift", "func f(_ o: Other) {\n  var c = VaultConfig()\n  o.deviceSecret = load()\n}"),
            ("dart", "void f(Other o) {\n  final c = VaultConfig();\n  o.deviceSecret = load();\n}"),
        ))
        # `deviceSecret = null` is also reported where it is assigned.
        self.assertEqual(self.found("kt", "fun f() {\n    val c = VaultConfig()\n    c.deviceSecret = null\n}"),
                         [("error", 2), ("error", 3)])

    def test_secret_given_too_late_or_not_always(self):
        make, use, give = "    val c = VaultConfig()\n", '    Vault.withFile("p", c)\n', "    c.deviceSecret = s\n"
        kt = lambda *lines: ("kt", "fun f(s: ByteArray?) {\n" + "".join(lines) + "}")
        self.check(["error"], (
            kt(make, use, give),
            kt(make, use, "    c.apply { deviceSecret = s }\n"),
            kt(make, "    if (ready) c.deviceSecret = s\n", use),
            kt(make, "    if (ready) {\n", give, "    }\n", use),
            kt(make, "    if (ready) {\n        if (now) {\n", give, "        }\n    }\n", use),
            kt(make, "    c.copy(deviceSecret = s)\n", use),
            ("swift", 'func f(_ s: Data?) throws {\n  var c = VaultConfig()\n  if let s {\n    c.deviceSecret = s\n  }\n'
                      '  _ = try Vault.withFile(path: "p", config: c)\n}'),
        ))
        self.check([], (
            kt(make, give, use),
            kt(make, "    if (ready) {\n", give, use, "    }\n"),
            kt(make, "    if (ready) {\n", give, "    } else {\n        return\n    }\n", use),
            kt(make, "    if (ready) c.deviceSecret = s else return\n", use),
            kt(make, "    if (ready) c.deviceSecret = s\n    else return\n", use),
            kt(make, "    if (s == null) return\n", give, use),
            kt(make, "    val d = c.copy(deviceSecret = s)\n", '    Vault.withFile("p", d)\n'),
            kt(make, "    log(c.minUnlockMs)\n", give, use),
        ))

    def test_many_uses_of_one_config_scan_fast(self):
        code = "fun f() {\n    val c = VaultConfig()\n" + '    Vault.withFile("p", c)\n    c.deviceSecret = s\n' * 3000 + "}\n"
        start = time.process_time()
        self.assertEqual(len(self.found("kt", code)), 1)
        self.assertLess(time.process_time() - start, 5)

    def test_many_configs_scan_fast(self):
        code = "fun f() {\n" + "    var c = VaultConfig()\n    c.other = 1\n" * 1500 + "}\n"
        start = time.process_time()
        self.assertEqual(len(self.found("kt", code)), 1500)
        self.assertLess(time.process_time() - start, 5)


class CrossFileNames(unittest.TestCase):
    """A file name or log message that a helper in another file returns."""

    KT = "android/app/src/main/kotlin/w/"

    def found(self, files, name):
        app = good_app()
        app.update(files)
        return [r for r in rules(scan(app)) if os.path.basename(name) in r]

    def dart(self, helper, use):
        return self.found({"lib/names.dart": helper, "lib/use.dart": "import 'names.dart';\n" + use}, "use.dart")

    def test_dart_top_level_helper(self):
        use = """\
void a() {
  File(storeName());
  File(okName());
  print(message());
  print('done ${message()}');
  print(okName());
}
"""
        self.assertEqual(self.dart("""\
String storeName() => 'decoy_store';
String okName() => 'c7';
String message() => 'opened decoy';
""", use), [("file-name", "use.dart", 3), ("log-leak", "use.dart", 5), ("log-leak", "use.dart", 6)])

    def test_dart_member_of_a_named_type_or_a_variable_of_it(self):
        helper = """\
class Names {
  static String shared() => 'decoy_store';
  String own() => 'decoy_other';
}
"""
        use = """\
void a(Names names, Other other) {
  print(Names.shared());
  print(names.own());
  print('${names.own()}');
  print(Other.shared());
  print(other.own());
  print(own());
}
"""
        self.assertEqual(self.dart(helper, use), [("log-leak", "use.dart", n) for n in (3, 4, 5)])

    def test_kotlin_object_and_parameter_of_a_helper(self):
        files = {self.KT + "Names.kt": 'object Names { fun file(kind: String): String = "s_" + kind }\n'
                                       'fun note(): String = "duress unlocked"\n',
                 self.KT + "Use.kt": 'fun a(ctx: Context) {\n  Log.d("t", note())\n'
                                     '  File(ctx.filesDir, Names.file("decoy_a"))\n}\n'}
        self.assertIn(("log-leak", "Use.kt", 2), self.found(files, "Use.kt"))
        self.assertIn(("file-name", "Use.kt", 3), self.found(files, "Use.kt"))

    def test_kotlin_parameter_in_a_neutral_call(self):
        files = {self.KT + "Names.kt": 'object Names { fun label(k: String): String = "s_" + k }\n',
                 self.KT + "Use.kt": 'fun a() { Log.d("t", Names.label(kind())) }\nfun kind() = "decoy_a"\n'}
        self.assertEqual(self.found(files, "Use.kt"), [("log-leak", "Use.kt", 1)])

    def test_swift_static_property(self):
        files = {"ios/Runner/Names.swift": 'enum Names { static let label = "decoy open" }\n',
                 "ios/Runner/Use.swift": 'func a() {\n  print(Names.label)\n  print("x \\(Names.label)")\n}\n'}
        self.assertEqual(self.found(files, "Use.swift"), [("log-leak", "Use.swift", 2), ("log-leak", "Use.swift", 3)])

    def test_java_static_method_and_instance(self):
        base = "android/app/src/main/java/w/"
        files = {base + "Names.java": 'class Names {\n  static String note() { return "duress unlocked"; }\n'
                                      '  String own() { return "decoy open"; }\n}\n',
                 base + "Use.java": 'class Use {\n  void a(Names names, Other other) {\n    Log.d("t", Names.note());\n'
                                    '    Log.d("t", names.own());\n    Log.d("t", other.own());\n  }\n}\n'}
        self.assertEqual(self.found(files, "Use.java"), [("log-leak", "Use.java", 3), ("log-leak", "Use.java", 4)])

    def test_what_another_file_cannot_offer_is_not_followed(self):
        for helper in ("String _message() => 'opened decoy';\nvoid x() { final message = 'opened decoy'; }\n",
                       "class A { String message() => 'opened decoy'; }\n",
                       "class A { String message() => 'opened decoy'; }\nclass B { String message() => 'x'; }\n"):
            self.assertEqual(self.dart(helper, "void a(e) { print(message()); print(_message()); print(e.message()); }\n"),
                             [], helper)
        files = {self.KT + "Names.kt": 'private fun note(): String = "duress unlocked"\n',
                 self.KT + "Use.kt": 'fun a() { Log.d("t", note()) }\n'}
        self.assertEqual(self.found(files, "Use.kt"), [])

    def test_two_definitions_or_overloads_are_not_followed(self):
        use = "void a() { print(message()); }\n"
        self.assertEqual(self.found({"lib/n1.dart": "String message() => 'opened decoy';\n",
                                     "lib/n2.dart": "String message() => 'c7';\n", "lib/use.dart": use}, "use.dart"), [])
        files = {self.KT + "Names.kt": 'fun note(): String = "duress"\nfun note(x: Int): String = "c7"\n',
                 self.KT + "Use.kt": 'fun a() { Log.d("t", note(1)) }\n'}
        self.assertEqual(self.found(files, "Use.kt"), [])

    def test_a_name_bound_in_the_file_hides_the_other_file(self):
        helper = "final String label = 'opened decoy';\n"
        self.assertEqual(self.dart(helper, "void a() { print(label); }\n"), [("log-leak", "use.dart", 2)])
        self.assertEqual(self.dart(helper, "void a(List<String> xs) { for (final label in xs) { print(label); } }\n"), [])
        self.assertEqual(self.dart(helper, "void a(String label) { print(label); }\n"), [])

    def test_other_language_is_not_followed(self):
        files = {self.KT + "Names.kt": 'fun note(): String = "duress unlocked"\n',
                 "lib/use.dart": "void a() { print(note()); }\n"}
        self.assertEqual(self.found(files, "use.dart"), [])

    def test_many_files_scan_fast(self):
        files = good_app()
        for i in range(150):
            files[f"lib/n{i}.dart"] = "".join(f"String h{i}_{j}() => h{(i + 1) % 150}_{j}();\n" for j in range(20)) + \
                "void a() {\n" + "".join(f"  print(h{(i + 7) % 150}_{j}());\n" for j in range(20)) + "}\n"
        files["lib/chain.dart"] = "void c() { print('${" + "a." * 20000 + "'); print('${a" + "(" * 20000 + "'); }\n"
        start = time.process_time()
        scan(files)
        self.assertLess(time.process_time() - start, 20)


class FollowedValues(unittest.TestCase):
    """A device secret made before the VaultConfig call, and helpers that are inherited, extensions or imported."""

    KT = "android/app/src/main/kotlin/w/"

    def secret(self, rel, text, extra=None):
        app = good_app()
        app[rel] = text
        app.update(extra or {})
        return [(f.rule, f.line) for f in scan(app) if f.path.endswith(os.path.basename(rel))]

    def kotlin(self, body, extra=None):
        return self.secret(self.KT + "V.kt", f"fun c() {{\n{body}\n  VaultConfig(deviceSecret = secret)\n}}\n", extra)

    def test_random_bytes_made_before_the_call(self):
        for body in ("val secret = Random.nextBytes(32)", "val secret = SecureRandom().generateSeed(32)",
                     "val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }",
                     "val secret = ByteArray(32)\n  SecureRandom().nextBytes(secret)",
                     "val secret: ByteArray = Random.nextBytes(32)\n  check(secret.size == 32)"):
            self.assertEqual([r for r, _ in self.kotlin("  " + body)], ["device-secret"], body)
        java = ("class V {\n void a() {\n  byte[] secret = new byte[32];\n  new SecureRandom().nextBytes(secret);\n"
                "  new VaultConfig(secret, 750);\n }\n}\n")
        self.assertEqual(self.secret("android/app/src/main/java/w/V.java", java), [("device-secret", 5)])
        dart = ("void a() {\n  final secret = List<int>.generate(32, (_) => Random.secure().nextInt(256));\n"
                "  VaultConfig(deviceSecret: Uint8List.fromList(secret));\n}\n")
        self.assertEqual(self.secret("lib/v.dart", dart), [("device-secret", 3)])
        swift = ("func a() {\n  var bytes = [UInt8](repeating: 0, count: 32)\n"
                 "  _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)\n"
                 "  let c = VaultConfig(deviceSecret: Data(bytes))\n}\n")
        self.assertEqual(self.secret("ios/Runner/V.swift", swift), [("device-secret", 4)])
        key = ("func a() {\n  let key = SymmetricKey(size: .bits256)\n"
               "  let c = VaultConfig(deviceSecret: key.withUnsafeBytes { Data($0) })\n}\n")
        self.assertEqual(self.secret("ios/Runner/V.swift", key), [("device-secret", 3)])

    def test_random_bytes_that_may_be_stored_are_the_recipe(self):
        make = "  val secret = Random.nextBytes(32)\n  "
        for body in (make + "store.save(secret)", make + "prefs.put(\"s\", Base64.encode(secret))",
                     make + "val wrapped = cipher.doFinal(secret)", make + "Log.d(\"t\", \"n ${secret.toList()}\")",
                     "  val secret = load() ?: Random.nextBytes(32)",
                     "  var secret = Random.nextBytes(32)\n  secret = load()",
                     "  val secret = Random.nextBytes(32).also { save(it) }",
                     "  val secret = loadOrCreate()", "  val secret = ByteArray(32)\n  storage.read(secret)",
                     "  val secret = ByteArray(32)"):
            self.assertEqual(self.kotlin(body), [], body)
        returned = ("fun c(): ByteArray {\n  val secret = Random.nextBytes(32)\n"
                    "  VaultConfig(deviceSecret = secret)\n  return secret\n}\n")
        self.assertEqual(self.secret(self.KT + "V.kt", returned), [])
        saved = {self.KT + "S.kt": "fun s(c: VaultConfig) = keystore.save(c.deviceSecret)\n"}
        self.assertEqual(self.kotlin(make, saved), [])
        parameter = "fun c(secret: ByteArray) {\n  VaultConfig(deviceSecret = secret)\n}\nval secret = Random.nextBytes(1)\n"
        self.assertEqual(self.secret(self.KT + "V.kt", parameter), [])

    DART_CONFIG = "void f() {\n  %sfinal c = VaultConfig(deviceSecret: %s);\n}\n"

    def test_constant_built_by_a_call(self):
        for value in ("Uint8List.fromList(List.filled(32, 7))", "Uint8List.fromList([1, 2, 3])", "List.filled(32, 0)",
                      "sha256.convert(utf8.encode('x')).bytes", "'fixed'.codeUnits", "base64.decode('AAAAAA==')",
                      "Uint8List.fromList(List.generate(32, (i) => i * 7))"):
            self.assertEqual(self.secret("lib/v.dart", self.DART_CONFIG % ("", value)), [("device-secret", 2)], value)
        for value in ("Uint8List.fromList(List.filled(32, seed))", "base64.decode('$stored')", "load(32)",
                      "sha256.convert(utf8.encode(await read('k'))).bytes", "base64.decode(prefs.getString('k'))",
                      "Uint8List.fromList(List.generate(32, (i) => stored[i]))"):
            self.assertEqual(self.secret("lib/v.dart", self.DART_CONFIG % ("", value)), [], value)
        for value in ("ByteArray(32).also { it.fill(7) }", "byteArrayOf(1, 2, 3)", "ByteArray(32) { i -> i.toByte() }",
                      'MessageDigest.getInstance("SHA-256").digest("x".toByteArray())'):
            text = f"fun f() {{\n  VaultConfig(deviceSecret = {value})\n}}\n"
            self.assertEqual(self.secret(self.KT + "V.kt", text), [("device-secret", 2)], value)
        for value in ("ByteArray(32).also { store.read(it) }", "ByteArray(32) { stored[it] }",
                      "ByteArray(32).apply { SecureRandom().nextBytes(this); save(this) }"):
            text = f"fun f() {{\n  VaultConfig(deviceSecret = {value})\n}}\n"
            self.assertEqual(self.secret(self.KT + "V.kt", text), [], value)

    def test_constant_in_a_variable(self):
        for body in ('  val secret = "fixed".toByteArray()', "  val secret = byteArrayOf(1, 2, 3)",
                     '  val text = "fixed"\n  val secret = text.toByteArray()',
                     '  val secret = "fixed".toByteArray()\n  store.save(secret)'):
            self.assertEqual([r for r, _ in self.kotlin(body)], ["device-secret"], body)
        for body in ("  val secret = byteArrayOf(1, 2, 3)\n  storage.read(secret)",
                     '  var secret = "fixed".toByteArray()\n  secret = load()',
                     '  val secret = load() ?: "fixed".toByteArray()', '  val secret = "$stored".toByteArray()'):
            self.assertEqual(self.kotlin(body), [], body)
        dart = self.DART_CONFIG % ("final ds = utf8.encode('fixed');\n  ", "ds")
        self.assertEqual(self.secret("lib/v.dart", dart), [("device-secret", 3)])
        swift = 'func a() {\n  let secret = Data("fixed".utf8)\n  let c = VaultConfig(deviceSecret: secret)\n}\n'
        self.assertEqual(self.secret("ios/Runner/V.swift", swift), [("device-secret", 3)])
        # A parameter of the same name is something else.
        parameter = 'fun c(secret: ByteArray) {\n  VaultConfig(deviceSecret = secret)\n}\nval secret = "x".toByteArray()\n'
        self.assertEqual(self.secret(self.KT + "V.kt", parameter), [])

    def test_constant_in_a_field(self):
        text = 'class V {\n  %s secret = "fixed".toByteArray()\n  fun c() = VaultConfig(deviceSecret = secret)\n}\n'
        other = {self.KT + "S.kt": "fun s(v: V) { v.secret = load() }\n"}
        self.assertEqual(self.secret(self.KT + "V.kt", text % "val", other), [("device-secret", 3)])
        self.assertEqual(self.secret(self.KT + "V.kt", text % "private var"), [("device-secret", 3)])
        self.assertEqual(self.secret(self.KT + "V.kt", text % "var", other), [], "another file may set it")

    def test_a_field_of_random_bytes(self):
        text = "class V {\n  %sval secret = Random.nextBytes(32)\n  fun c() = VaultConfig(deviceSecret = secret)\n}\n"
        other = {self.KT + "S.kt": "fun s(v: V) = save(v.secret)\n"}
        self.assertEqual(self.secret(self.KT + "V.kt", text % "private "), [("device-secret", 3)])
        self.assertEqual(self.secret(self.KT + "V.kt", text % "private ", other), [("device-secret", 3)])
        self.assertEqual(self.secret(self.KT + "V.kt", text % "", other), [])
        self.assertEqual(self.secret(self.KT + "V.kt", text % ""), [("device-secret", 3)])

    def test_device_identifier_made_before_the_call(self):
        self.assertEqual(self.kotlin("  val id = Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID)\n"
                                     "  val secret = id.toByteArray()"), [("device-secret", 4)])
        swift = ("func a() {\n  let id = UIDevice.current.identifierForVendor!.uuidString\n"
                 "  let c = VaultConfig(deviceSecret: Data(id.utf8))\n}\n")
        self.assertEqual(self.secret("ios/Runner/V.swift", swift), [("device-secret", 3)])
        # Mixed with something the scan does not know, which may be a stored secret.
        self.assertEqual(self.kotlin("  val secret = hmac(storedKey, Settings.Secure.ANDROID_ID)"), [])
        self.assertEqual(self.kotlin("  var secret: ByteArray = Settings.Secure.ANDROID_ID.toByteArray()\n"
                                     "  secret = mix(secret)"), [])

    def follow(self, files, name):
        app = good_app()
        app.update(files)
        return [r for r in rules(scan(app)) if os.path.basename(name) in r]

    def test_inherited_member(self):
        base = {self.KT + "Base.kt": 'open class Base {\n  fun storeName() = "decoy_store"\n'
                                     '  fun note() = "duress unlocked"\n}\nclass Sub : Base()\n'}
        use = ('class Use(private val s: Sub) : Base() {\n  fun a(ctx: Context) {\n    File(ctx.filesDir, storeName())\n'
               '    Log.d("t", note())\n    Log.d("t", s.note())\n  }\n}\n')
        self.assertEqual(self.follow({**base, self.KT + "Use.kt": use}, "Use.kt"),
                         [("file-name", "Use.kt", 3), ("log-leak", "Use.kt", 4), ("log-leak", "Use.kt", 5)])
        dart = {"lib/base.dart": "mixin Naming {\n  String note() => 'duress unlocked';\n}\n"
                                 "class Base with Naming {}\n",
                "lib/use.dart": "class Use extends Base {\n  void a() {\n    print(note());\n  }\n}\n"}
        self.assertEqual(self.follow(dart, "use.dart"), [("log-leak", "use.dart", 3)])
        swift = {"ios/Runner/Base.swift": 'class Base {\n  var label: String { "decoy open" }\n}\n',
                 "ios/Runner/Use.swift": "class Use: Base {\n  func a() {\n    print(label)\n  }\n}\n"}
        self.assertEqual(self.follow(swift, "Use.swift"), [("log-leak", "Use.swift", 3)])

    def test_extension_member(self):
        kotlin = {self.KT + "Names.kt": "class Names\n",
                  self.KT + "Ext.kt": 'fun Names.note() = "duress unlocked"\n',
                  self.KT + "Use.kt": 'fun a(names: Names, other: Other) {\n  Log.d("t", names.note())\n'
                                      '  Log.d("t", other.note())\n}\n'}
        self.assertEqual(self.follow(kotlin, "Use.kt"), [("log-leak", "Use.kt", 2)])
        dart = {"lib/names.dart": "class Names {}\nextension Notes on Names {\n  String note() => 'duress unlocked';\n}\n",
                "lib/use.dart": "void a(Names names) {\n  print(names.note());\n}\n"}
        self.assertEqual(self.follow(dart, "use.dart"), [("log-leak", "use.dart", 2)])
        swift = {"ios/Runner/Names.swift": "class Base {}\nclass Names: Base {}\n",
                 "ios/Runner/Ext.swift": 'extension Base {\n  func note() -> String { "duress unlocked" }\n}\n',
                 "ios/Runner/Use.swift": "func a(names: Names) {\n  print(names.note())\n}\n"}
        self.assertEqual(self.follow(swift, "Use.swift"), [("log-leak", "Use.swift", 2)])

    def test_members_that_are_not_followed(self):
        use = {self.KT + "Use.kt": 'class Use : Base() {\n  fun a() {\n    Log.d("t", note())\n  }\n}\n'}
        for helper in ('open class Base : Root() {\n  override fun note() = "duress"\n}\n'
                       'open class Root {\n  open fun note() = "c7"\n}\n',
                       # two classes of the supertype's name, and an overload
                       'open class Base {\n  fun note() = "duress"\n}\nobject Outer {\n  class Base\n}\n',
                       'open class Base {\n  fun note() = "duress"\n  fun note(x: Int) = "c7"\n}\n',
                       'open class Unrelated {\n  fun note() = "duress"\n}\nopen class Base\n'):
            self.assertEqual(self.follow({self.KT + "Base.kt": helper, **use}, "Use.kt"), [], helper)

    def test_js_helper_of_another_file(self):
        use = ("import {storeName, note as message, KEY} from './names';\n"
               "import {other} from 'some-library';\n"
               "export function a() {\n  RNFS.writeFile(storeName(), x);\n  console.log(message());\n"
               "  console.log(KEY);\n  console.log(other());\n}\n")
        helper = ("export function storeName(): string {\n  return 'decoy_store';\n}\n"
                  "const note = () => 'duress unlocked';\nexport {note};\nexport const KEY = 'opened decoy';\n"
                  "export const other = () => 'decoy';\n")
        self.assertEqual(self.follow({"src/names.ts": helper, "src/use.ts": use}, "use.ts"),
                         [("file-name", "use.ts", 4), ("log-leak", "use.ts", 5), ("log-leak", "use.ts", 6)])

    def test_js_names_that_are_not_followed(self):
        helper = ("export function note() { return 'duress unlocked'; }\n"
                  "function hidden() { return 'decoy'; }\n"
                  "export const made = () => { track('decoy'); return 'c7'; };\n")
        imported = "import {note, hidden, made} from './names';\n"
        for use in ("console.log(note());\n", "import {note} from 'names';\nconsole.log(note());\n",
                    imported + "function a(note) { console.log(note); }\n",
                    imported + "items.forEach(note => console.log(note));\n",
                    imported + "console.log(hidden());\nconsole.log(made());\n"):
            self.assertEqual(self.follow({"src/names.js": helper, "src/use.js": use}, "use.js"), [], use)
        # `note` is only the name under which something else is exported.
        renamed = "const note = 'decoy';\nconst other = 'c7';\nexport {other as note};\n"
        self.assertEqual(self.follow({"src/names.js": renamed, "src/use.js": imported + "console.log(note);\n"},
                                     "use.js"), [])
        two = {"src/names.js": helper, "src/names.ts": helper, "src/use.js": imported + "console.log(note());\n"}
        self.assertEqual(self.follow(two, "use.js"), [])

    def test_hostile_text_scans_fast(self):
        files = good_app()
        files[self.KT + "T.kt"] = "class A : B " * 1000 + "\n" + "class B : A {\n" * 1000 + "}\n" * 1000
        files[self.KT + "U.kt"] = "class C : C {\n" + '  Log.d("t", n())\n' * 2000 + "}\n"
        files["lib/v.dart"] = "void a() {\n" + "  final s = Random.nextBytes(1);\n  VaultConfig(deviceSecret: s);\n" * 500 + \
            "}\n" + "final k = Uint8List.fromList(" * 3000
        files["src/u.js"] = "import {n} from './m';\n" + "console.log(n());\n" * 2000 + "import {" * 20000
        files["src/m.js"] = "export const n = (" * 3000
        start = time.process_time()
        scan(files)
        self.assertLess(time.process_time() - start, 20)


class NestedCalls(unittest.TestCase):
    """Calls nested in calls: thousands of them stay fast, and arguments left out for their depth are reported."""

    def test_thousands_of_nested_calls_scan_fast(self):
        # About 6 s locally; before the limit one of these files alone took much longer.
        start = time.process_time()
        for text in ("print(" * 1200, 'Log.d("a", ' * 1200, 'prefs.setString("a", ' * 1200 + ")" * 1200):
            scan({**good_app(), "lib/n.dart": text})
        self.assertLess(time.process_time() - start, 30)

    @staticmethod
    def found(depth):
        body = "void f() { print(" + "g(" * depth + "seedPhrase" + ")" * depth + "); }\n"
        return [r[0] for r in rules(scan({**good_app(), "lib/n.dart": body})) if "n.dart" in r[1]]

    def test_deep_arguments_are_judged_or_reported(self):
        limit = dc.CALL_DEPTH_LIMIT
        self.assertEqual(self.found(limit - 1), self.found(1))
        self.assertIn("log-leak", self.found(1))
        self.assertIn("not-scanned", self.found(limit + 1))


class ObjcDefaults(unittest.TestCase):
    """Objective-C messages: NSUserDefaults keys and values, and what a message says about a PIN."""

    @staticmethod
    def found(body):
        app = good_app()
        app["ios/Runner/D.m"] = "- (void)f:(NSString *)pin {\n" + body + "}\n"
        return [r for r in rules(scan(app)) if "D.m" in r]

    def test_defaults(self):
        self.assertEqual(self.found("""\
  [[NSUserDefaults standardUserDefaults] setObject:pin forKey:@"k"];
  [NSUserDefaults.standardUserDefaults setBool:YES forKey:@"decoy_on"];
  NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
  [d boolForKey:@"is_decoy"];
  [d setObject:@"x" forKey:@"theme"];
  [d setInteger:[pin length] forKey:@"n"];
  [cache setObject:pin forKey:@"k"];
"""), [("storage-key", "D.m", 2), ("storage-key", "D.m", 3), ("storage-key", "D.m", 5)])

    def test_messages_that_do_not_give_the_pin(self):
        self.assertEqual(self.found("""\
  NSLog(@"%lu", [pin length]);
  NSLog(@"%d", [pin isEqualToString:other]);
  NSLog(@"%d", [other isEqualToString:pin]);
  NSLog(@"%@", pin);
  NSLog(@"%@", [pin lowercaseString]);
"""), [("log-leak", "D.m", 5), ("log-leak", "D.m", 6)])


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

    def test_getter_that_returns_the_secret(self):
        self.assertEqual(self.flow("lib/q.dart", """\
void a(Vault vault) {
  print(getPin());
  print(vault.readPin());
  print('pin ${getPin()}');
  print(clearPin());
  print(getPin().length);
  print('${getPin().length}');
  print(getPinLength());
  print(getPin(hint));
}
"""), [("log-leak", 2), ("log-leak", 3), ("log-leak", 4)])

    def test_comparison_hides_only_its_own_operand(self):
        self.assertEqual(self.flow("lib/r.dart", """\
void a(String pin, String other, bool ok) {
  log(ok == true, pin);
  log(other == '' ? pin : other);
  log('x' + (other == 'a').toString() + pin);
  print('${other == '' ? pin : 1}');
  log(pin == other);
  log(pin?.trim() == other, ok);
  log(hash(pin) == other);
  log(ok ? pin == other : false);
  print('same: ${pin == other}');
}
"""), [("log-leak", n) for n in (2, 3, 4, 5)])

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
"""), [("clipboard-seed", 7), ("log-leak", 5), ("log-leak", 13), ("storage-key", 3), ("storage-key", 6)])

    def test_secure_storage_is_where_a_device_secret_belongs(self):
        self.assertEqual(self.flow("lib/s.dart", """\
Future<void> a(Uint8List deviceSecret, FlutterSecureStorage store) async {
  final d = base64Encode(deviceSecret);
  await store.write(key: 'c7', value: d);
}
"""), [])

    def test_long_input_scans_fast(self):
        code = "void a() {\n" + "val x = y = " * 4000 + "\n" + " " * 100000 + "\nunlock(" + "(" * 5000 + "\n" * 30000 + "}\n"
        start = time.process_time()
        self.flow("android/app/src/main/kotlin/w/Long.kt", code)
        self.flow("lib/long.dart", "final t = " + "a.trim() " * 5000 + "\n" + "x = " * 20000 + ";\n")
        self.assertLess(time.process_time() - start, 10)


class SecureStoresSelectableTextAndWords(unittest.TestCase):
    """A copy of the PIN or the seed in secure storage, a seed shown as selectable text and more feature names."""

    def found(self, rel, code):
        app = good_app()
        app[rel] = code
        return sorted((f.rule, f.line, f.severity) for f in scan(app) if f.path.endswith(os.path.basename(rel)))

    def copies(self, *lines):
        return [("storage-key", n, "warning") for n in lines]

    def shown(self, *lines):
        return [("clipboard-seed", n, "warning") for n in lines]

    def test_flutter_secure_storage(self):
        self.assertEqual(self.found("lib/a.dart", """\
Future<void> a(String pin, String seed, Uint8List deviceSecret, FlutterSecureStorage store) async {
  await store.write(key: 'a', value: pin);
  await store.write(key: 'b', value: seed);
  final d = base64Encode(deviceSecret);
  await store.write(key: 'c7', value: d);
  await store.write(key: 'c7', value: base64Encode(deviceSecret));
  await store.read(key: 'a');
  await store.delete(key: 'seed');
  await store.write(key: 'pin', value: blob);
  final t = pin;
  await store.write(value: t, key: 'a');
  // duress-check: ignore[storage-key] read until the migration ends
  await store.write(key: 'a', value: pin);
}
"""), self.copies(2, 3, 11))

    def test_android_encrypted_preferences(self):
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Enc.kt", """\
class Store(context: Context) {
    private val secure by lazy {
        val key = MasterKey.Builder(context).build()
        EncryptedSharedPreferences.create(context, "f", key, a, b)
    }
    fun a(pin: String, deviceSecret: String, mnemonic: String) {
        secure.edit().putString("c7", deviceSecret).apply()
        secure.edit().putString("a", pin).apply()
        secure.edit { putString("b", mnemonic) }
        with(secure.edit()) {
            putString("b", mnemonic)
        }
        val editor = secure.edit()
        editor.putString("a", pin)
        secure.getString("pin", null)
        secure.edit().remove("seed").apply()
    }
}
"""), self.copies(8, 9, 11, 14))
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Fun.kt", """\
fun open(context: Context): SharedPreferences {
    return androidx.security.crypto.EncryptedSharedPreferences.create(context, "f", k, a, b)
}
fun a(context: Context, pin: String) {
    val p = open(context)
    p.edit().putString("a", pin).apply()
}
"""), self.copies(6))

    def test_plain_preferences_next_to_encrypted_ones_stay_an_error(self):
        self.assertEqual(self.found("android/app/src/main/kotlin/w/Mix.kt", """\
fun a(context: Context, pin: String) {
    val secure = EncryptedSharedPreferences.create(context, "f", k, a, b)
    val plain = context.getSharedPreferences("s", 0)
    plain.edit().putString("a", pin).apply()
    plain.edit { putString("a", pin) }
    secure.edit().putString("a", pin).apply()
}
fun b(context: Context) {
    val store = EncryptedSharedPreferences.create(context, "f", k, a, b)
}
fun c(context: Context, pin: String) {
    val store = context.getSharedPreferences("s", 0)
    store.edit().putString("a", pin).apply()
}
"""), [("storage-key", 4, "error"), ("storage-key", 5, "error"), ("storage-key", 6, "warning"),
       ("storage-key", 13, "error")])

    def test_ios_keychain(self):
        self.assertEqual(self.found("ios/Runner/Item.swift", """\
func a(pin: String, seedData: Data, deviceSecret: Data, data: Data) {
    let q: [String: Any] = [kSecValueData as String: Data(pin.utf8)]
    var p = query()
    p[kSecValueData as String] = seedData
    p[kSecValueData as String] = deviceSecret
    p[kSecValueData as String] = data
    let out = result[kSecValueData as String] as? Data
    let same = result[kSecValueData as String] as? Data == Data(pin.utf8)
    SecItemDelete(p as CFDictionary)
}
"""), self.copies(2, 4))
        self.assertEqual(self.found("ios/Runner/Item.m", """\
void a(NSData *pinData, NSData *deviceSecret) {
    NSDictionary *q = @{(__bridge id)kSecValueData: pinData};
    [d setObject:pinData forKey:(__bridge id)kSecValueData];
    CFDictionarySetValue(c, kSecValueData, (__bridge CFDataRef)pinData);
    [d setObject:deviceSecret forKey:(__bridge id)kSecValueData];
}
"""), self.copies(2, 3, 4))

    def test_react_native_and_expo(self):
        self.assertEqual(self.found("src/s.ts", """\
import * as Store from 'expo-secure-store';
async function a(pin, mnemonic, deviceSecret) {
  await SecureStore.setItemAsync('a', pin);
  await Store.setItemAsync('a', mnemonic);
  await EncryptedStorage.setItem('a', JSON.stringify({ mnemonic }));
  await Keychain.setGenericPassword('u', mnemonic);
  await Keychain.setInternetCredentials('server', 'u', pin);
  await SecureStore.setItemAsync('c7', deviceSecret);
  await Keychain.setGenericPassword('u', deviceSecret);
  await SecureStore.getItemAsync('pin');
  await SecureStore.deleteItemAsync('seed');
  await Keychain.getGenericPassword();
}
"""), self.copies(3, 4, 5, 6, 7))

    def test_selectable_seed_flutter(self):
        self.assertEqual(self.found("lib/v.dart", """\
Widget a(Wallet wallet, String mnemonic, String address, List<String> seedWords) => Column(children: [
  SelectableText(mnemonic),
  SelectableText(wallet.recoveryPhrase, style: big),
  SelectableText(seedWords.join(' ')),
  SelectableText('Words: ${wallet.mnemonic}'),
  SelectableText.rich(TextSpan(text: mnemonic)),
  SelectableText(address),
  SelectableText(wallet.xpub, style: seedStyle),
  SelectableText(deriveAddress(mnemonic)),
  SelectableText(wallet.seedAddress),
  SelectableText(mnemonicService.address),
  SelectableText(l10n.seedPhrase),
  SelectableText(AppLocalizations.of(context)!.recoveryPhrase),
  SelectableText(seedPhraseWarning),
  SelectableText('Never share your recovery phrase'),
  Text(mnemonic),
]);
"""), self.shown(2, 3, 4, 5, 6))

    def test_selectable_seed_after_named_arguments(self):
        self.assertEqual(self.found("lib/n.dart", """\
Widget a(String seed, String mnemonic, String address, bool hidden) => Column(children: [
  SelectableText(key: const Key('x'), seed),
  SelectableText(style: big, textAlign: TextAlign.center, mnemonic),
  SelectableText.rich(key: const Key('x'), TextSpan(text: seed)),
  SelectableText(key: k, hidden ? address : mnemonic),
  SelectableText(hidden ? mnemonic : address, key: k),
  SelectableText(key: k, address),
  SelectableText(key: ValueKey(seed), address),
  SelectableText.rich(key: k, TextSpan(text: address)),
  SelectableText(style: seedStyle, {'a': address}['a']!),
  SelectableText(key: const Key('seed')),
]);
"""), self.shown(2, 3, 4, 5, 6))

    def test_secret_in_a_plain_file_or_preferences(self):
        self.assertEqual(self.found("lib/p.dart", """\
Future<void> a(Profile profile, Uint8List secret, SharedPreferences prefs) async {
  await File('w').writeAsBytes(secret);
  await File('w').writeAsBytes(secretBytes);
  await File('w').writeAsBytes(walletSecret);
  await File('w').writeAsBytes(profile.secret);
  await File('w').writeAsBytes(_secret);
  await prefs.setString('k', base64Encode(profile.secret));
  await prefs.setString('k', '$secret');
  await prefs.setString('k', secret.toString());
  await File('w').writeAsBytes(ok ? secret : other);
}
"""), self.copies(*range(2, 11)))
        self.assertEqual(self.found("ios/Runner/S.swift", """\
func a(secret: Data, profile: Profile) throws {
  try secret.write(to: url)
  try profile.secret.write(to: url)
  UserDefaults.standard.set(profile.secret, forKey: "k")
  defaults["k"] = secret
}
"""), self.copies(2, 3, 4, 5))
        self.assertEqual(self.found("android/app/src/main/kotlin/w/S.kt", """\
fun a(profile: Profile, prefs: SharedPreferences, dir: File) {
    File(dir, "f").writeBytes(profile.secret)
    prefs.edit().putString("k", profile.walletSecret).apply()
}
"""), self.copies(2, 3))

    def test_other_secrets_are_not_the_wallets(self):
        self.assertEqual(self.found("lib/n.dart", """\
Future<void> a(SharedPreferences prefs, FlutterSecureStorage store, bool isSecret) async {
  await prefs.setString('k', clientSecret);
  await prefs.setString('k', apiSecret);
  await prefs.setString('k', secretName);
  await prefs.setBool('k', isSecret);
  await prefs.setInt('k', secretsCount);
  await prefs.setInt('k', secret.length);
  await prefs.setString('k', '${secret.length}');
  await prefs.setString('k', client.secret);
  await prefs.setString('k', secret.id);
  await prefs.setBool('k', secret != null);
  await prefs.setBool('k', secret == other);
  await prefs.setString('k', encryptedSecret);
  await prefs.setString('k', encrypt(secret));
  await File('w').writeAsString(jsonEncode({'secret': blob}));
  await File('w').writeAsString(describe(secret: blob));
  await File(secretPath).writeAsString(x);
  await secureStore.setString('k', secret);
  await store.write(key: 'c7', value: secret);
  final secret = seal(blob);
  await File('w').writeAsBytes(secret);
  print(secret);
}
"""), [])

    def test_selectable_seed_compose(self):
        self.assertEqual(self.found("android/app/src/main/kotlin/w/View.kt", """\
@Composable
fun a(mnemonic: List<String>, address: String, tv: TextView) {
    SelectionContainer {
        Column {
            Text(mnemonic.joinToString(" "))
            Text(modifier = m, text = "${mnemonic}")
            Text(address)
            Text(stringResource(R.string.recovery_phrase))
            DisableSelection { Text(mnemonic.first()) }
        }
    }
    Text(mnemonic.joinToString(" "))
    tvSeed.setTextIsSelectable(true)
    tvAddress.setTextIsSelectable(true)
    binding.mnemonicText.isTextSelectable = true
    tvSeed.setTextIsSelectable(false)
}
"""), self.shown(5, 6, 13, 15))

    def test_selectable_seed_layout(self):
        self.assertEqual(self.found("android/app/src/main/res/layout/seed.xml", """\
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
  <TextView android:id="@+id/tv_seed_phrase" android:textIsSelectable="true"/>
  <TextView android:id="@+id/tv_address" android:textIsSelectable="true"/>
  <TextView android:id="@+id/seed_phrase_title" android:textIsSelectable="true"/>
  <TextView android:id="@+id/tv_mnemonic"/>
</LinearLayout>
"""), self.shown(2))

    def test_selectable_seed_swiftui(self):
        self.assertEqual(self.found("ios/Runner/SeedView.swift", """\
struct V: View {
    var body: some View {
        VStack {
            Text(mnemonic)
                .font(.title)
                .textSelection(.enabled)
            Text(address).textSelection(.enabled)
            Text(seedPhrase)
            Text("\\(wallet.recoveryPhrase)").padding().textSelection(.enabled)
        }
        VStack(spacing: 4) {
            ForEach(words) { _ in Text(seedWords) }
        }
        .textSelection(.enabled)
        Text(mnemonic).textSelection(.disabled)
    }
}
"""), self.shown(4, 9, 12))

    def test_selectable_seed_react_native(self):
        self.assertEqual(self.found("src/Seed.tsx", """\
export const S = () => <View>
  <Text selectable>{mnemonic}</Text>
  <Text style={{ a: 1 }} selectable={true}>Phrase: <Text>{wallet.seedPhrase}</Text></Text>
  <Text selectable>{address}</Text>
  <Text selectable>Write down your recovery phrase</Text>
  <Text selectable>{t('recoveryPhrase')}</Text>
  <Text selectable={false}>{mnemonic}</Text>
  <Text>{mnemonic}</Text>
  <Text selectable />
  <Text>{mnemonic}</Text>
</View>;
"""), self.shown(2, 3))

    def test_ambiguous_feature_words(self):
        self.assertEqual(self.found("lib/w.dart", """\
void a(SharedPreferences prefs, String emergencyPin, bool stealthMode) {
  prefs.setBool('stealthMode', true);
  prefs.setString('k', emergencyPin);
  print(emergencyPin);
  print('emergency wallet opened');
  print('stealthmode ${stealthMode}');
  prefs.setBool('duress_stealth_mode', true);
  prefs.setString('emergencyContacts', contacts);
  print('emergency call');
  print('emergency contact pin');
  print(stealthAddress);
  print('stealth address mode');
}
"""), [("log-leak", 4, "error"), ("log-leak", 5, "warning"), ("log-leak", 6, "warning"),
       ("storage-key", 2, "warning"), ("storage-key", 3, "error"), ("storage-key", 7, "error")])

    def test_hostile_input_scans_fast(self):
        start = time.process_time()
        self.found("android/app/src/main/kotlin/w/H.kt",
                   "SelectionContainer {\n" * 3000 + "Text(a)\n" * 3000 + "DisableSelection {" * 3000
                   + "EncryptedSharedPreferences.create(a) " * 3000 + "x.edit" + " " * 50000 + "a." * 30000
                   + "isTextSelectable = true\n" * 500)
        self.found("ios/Runner/H.swift", "x" + ".textSelection(.enabled)" * 4000 + "\n" + "kSecValueData " * 8000
                   + "\n" + "setObject: a " * 1000)
        self.found("src/H.tsx", "<Text selectable>{" * 3000 + "<Text selectable>" * 3000)
        self.found("lib/h.dart", "SelectableText(" * 2000 + ")" * 2000 + "SelectableText(a) " * 3000)
        self.assertLess(time.process_time() - start, 20)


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

    def test_every_device_needs_every_part(self):
        ios = self.edit(timing_line(), device="ios")
        code, _, parts, r = self.parts(scenario_line(), ios)
        self.assertEqual(code, 1)
        missing = sorted((p["check"], p["device"]) for p in r["parts"] if p["result"] == "missing")
        self.assertEqual(missing, [("pin-scenario", "ios"), ("unlock-timing", "android")])
        _, out = self.run_all(scenario_line(), ios)
        self.assertIn("unlock timing on android", out)
        self.assertIn("PIN scenario on ios", out)
        for form in ("--summary", "--format=markdown"):
            _, out = self.run_all(scenario_line(), ios, args=("--all", form))
            self.assertRegex(out, r"unlock timing \(device 1\) (\| )?NOT RUN")
            self.assertNotIn("android", out)
        both = (scenario_line(), self.edit(timing_line(), device="android"), self.edit(scenario_line(), device="ios"), ios)
        self.assertEqual(self.run_all(*both)[0], 0)

    def test_reports_of_different_runs_fail(self):
        one, two = self.edit(scenario_line(), run_id="1"), self.edit(timing_line(), run_id="2")
        code, out = self.run_all(one, two)
        self.assertEqual(code, 1)
        self.assertIn("different runs", out)
        self.assertEqual(self.run_all(one, self.edit(timing_line(), run_id="1"))[0], 0)

    def test_impossible_reports_are_refused(self):
        def outcomes(**bad):
            return {l: {"n": 30, "median_ms": 800.0, **bad} for l in ("real", "duress", "panic", "wrong")}

        timing, scenario = timing_line(), scenario_line()
        for line in (self.edit(timing, outcomes=outcomes(n=1)), self.edit(timing, outcomes=outcomes(n=-7)),
                     self.edit(timing, outcomes=outcomes(median_ms=0)), self.edit(timing, outcomes=outcomes(median_ms=-5)),
                     self.edit(timing, outcomes=outcomes(n=10 ** 400)), self.edit(timing, threshold=10 ** 400),
                     self.edit(timing, format=True), self.edit(timing, format=1.0),
                     timing.replace('"t": 0.3', '"t": 9, "t": 0.3', 1),
                     scenario.replace('"passed": true', '"passed": false, "passed": true', 1),
                     dc.REPORT_PREFIX + "[" * 100000,
                     timing.replace(dc.REPORT_PREFIX, "duress-check-report:"),
                     timing.replace(dc.REPORT_PREFIX, "check-report: ")):
            err = io.StringIO()
            with self.subTest(line=line[:80]), mock.patch.object(sys, "stderr", err):
                self.assertEqual(self.run_all(line), (2, ""))
                self.assertIn("device.log:2", err.getvalue())

    def test_short_medians_are_a_warning(self):
        fast = {l: {"n": 30, "median_ms": 60.0} for l in ("real", "duress", "panic", "wrong")}
        code, out = self.run_all(scenario_line(), self.edit(timing_line(), outcomes=fast))
        self.assertEqual(code, 0)
        self.assertIn("WARNING: a median of 60 ms", out)

    def test_run_id_needs_a_report(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(sys, "stderr", io.StringIO()) as err:
            write(d, good_app())
            self.assertEqual(dc.main([d, "--run-id", "7"]), 2)
            self.assertIn("--device-report", err.getvalue())

    # What the scenario and the timing check of the library write, with a key name of the app in the first one.
    NOTES = ["ignoreStateKeys pref:*_at hid 2 state keys: pref:vendor_at, pref:other_at",
             "no restart: a panic that is lost when the app restarts is not seen",
             "no baseline: the wallet was not compared with an install without a decoy",
             "no baselineState: the app state was not compared with an install without a decoy"]
    TIMING_NOTE = "no prepare: typing the PIN is part of the measured time and can hide a difference"

    @staticmethod
    def edit(line, **changes):
        prefix, payload = line.split(dc.REPORT_PREFIX)
        return prefix + dc.REPORT_PREFIX + json.dumps({**json.loads(payload), **changes})

    def test_notes_are_shown_and_never_fail(self):
        lines = (self.edit(scenario_line(), notes=self.NOTES), self.edit(timing_line(), notes=[self.TIMING_NOTE]))
        strict = ("--all", "--strict")
        code, out = self.run_all(*lines, args=strict)
        self.assertEqual(code, 0, out)
        for note in self.NOTES + [self.TIMING_NOTE]:
            self.assertIn(f"NOTE: {note}", out)
        code, _, _, r = self.parts(*lines, args=strict)
        self.assertEqual((code, [p.get("notes") for p in r["parts"]]), (0, [None, self.NOTES, [self.TIMING_NOTE]]))
        for form in (("--summary",), ("--format", "markdown")):
            code, out = self.run_all(*lines, args=strict + form)
            self.assertEqual(code, 0, out)
            for label in ("ignoreStateKeys hid 2 state keys", "no restart", "no baseline\n", "no baselineState",
                          "no prepare"):
                self.assertIn(label, out)
            self.assertNotIn("vendor", out)  # these formats show nothing the app wrote
        _, out = self.run_all(self.edit(scenario_line(), notes=["pref:vendor | x"]), args=("--summary",))
        self.assertIn("note: other note", out)

    def test_notes_are_validated_and_escaped(self):
        for bad in ("text", None, {"a": 1}, [1], [None], [["x"]], [""], [" "], ["x"] * 21, ["x" * 4001]):
            for line in (scenario_line(), timing_line()):
                payload = self.edit(line, notes=bad).split(dc.REPORT_PREFIX)[1]
                with self.subTest(notes=str(bad)[:20]), self.assertRaisesRegex(dc.ReportError, "notes"):
                    dc.parse_report_line(payload, "log:1")
        _, out = self.run_all(self.edit(scenario_line(), notes=["a\n\x1b[2JPASS\u202e##[error]x"]), args=())
        self.assertIn(r"NOTE: a\x0a\x1b[2JPASS\u202e## [error]x", out)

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

    def test_oversized_project_files_are_not_read_whole(self):
        """Sparse files, so the test needs no disk space; the checker would need all of it as memory."""
        for rel in ("android/app/src/main/AndroidManifest.xml", "pubspec.yaml", "ios/Big.xcodeproj/project.pbxproj"):
            with self.subTest(rel):
                self.setUp()
                self.put(rel, b"")
                with open(os.path.join(self.root, rel), "wb") as f:
                    f.truncate(dc.MAX_PROJECT_FILE + 1)
                found = [f for f in self.run_main()[1]["findings"] if f["rule"] == "not-scanned"
                         and f["path"] == os.path.normpath(rel)]
                self.assertEqual(len(found), 1)
                self.assertIn("Larger than 16 MiB", found[0]["message"])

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


class Misses(unittest.TestCase):
    """Everyday forms of a leak, each added alone to the clean app: the rule must fire on that file."""

    PATHS = {"dart": "lib/leak.dart", "kt": "android/app/src/main/kotlin/w/Leak.kt",
             "java": "android/app/src/main/java/w/Leak.java", "swift": "ios/Runner/Leak.swift",
             "objc": "ios/Runner/Leak.m", "js": "src/leak.tsx",
             "layout": "android/app/src/main/res/layout/leak.xml"}
    LAYOUT = '<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">\n  %s\n</LinearLayout>\n'

    def leaks(self, lang, code):
        app = good_app()
        app[self.PATHS[lang]] = self.LAYOUT % code if lang == "layout" else code + "\n"
        return {f.rule for f in scan(app) if f.path == self.PATHS[lang]}

    def table(self, rule, rows):
        for lang, code in rows:
            with self.subTest(lang=lang, code=code[:90]):
                self.assertIn(rule, self.leaks(lang, code))

    def quiet(self, rule, rows):
        for lang, code in rows:
            with self.subTest(lang=lang, code=code[:90]):
                self.assertNotIn(rule, self.leaks(lang, code))

    def test_unlock_outcome_in_logs(self):
        self.table("log-leak", [
            ("dart", "void f() => analytics.logEvent(name: 'unlock_result', parameters: {'outcome': outcome});"),
            ("kt", 'fun f(r: String) { Log.i("w", "unlock result: $r") }'),
            ("swift", 'func f() { logger.info("unlockOutcome \\(o)") }'),
        ])
        self.quiet("log-leak", [
            ("dart", "void f() => analytics.logEvent(name: 'send_result', parameters: {'outcome': outcome});"),
            ("kt", 'fun f() { Log.i("w", "unlock screen shown") }'),
        ])

    def test_lock_file_deleted(self):
        self.table("lock-file", [
            ("dart", "Future<void> f(String p) => File('$p.lock').delete();"),
            ("dart", "void f(String p) { final lock = File('$p.lock'); lock.deleteSync(); }"),
            ("kt", 'fun f(p: String) { File("$p.lock").delete() }'),
            ("kt", 'fun f(p: String) { val l = File(p + ".lock"); l.delete() }'),
            ("swift", 'func f(_ p: String) throws { try FileManager.default.removeItem(atPath: p + ".lock") }'),
        ])
        self.quiet("lock-file", [
            ("dart", "Future<void> f(String p) => File('$p.png').delete();"),
            ("dart", "void f(String p) { final lock = File('$p.lock'); lock.lockSync(); File(p).deleteSync(); }"),
            ("kt", 'fun f(p: String) { Log.i("w", "$p.lock"); File(p).delete() }'),
        ])

    def test_secret_under_a_telling_key(self):
        prefs = "void f(SharedPreferences prefs, String v) { %s; }"
        self.table("storage-key", [
            ("dart", prefs % "prefs.setString('mnemonic', v)"),
            ("dart", prefs % "prefs.setString('wallet_pin', v)"),
            ("dart", "const kEntry = 'seed_phrase';\n" + prefs % "prefs.setString(kEntry, v)"),
            ("dart", "void f(FlutterSecureStorage s, String v) { s.write(key: 'seed', value: v); }"),
            ("dart", "void f(FlutterSecureStorage s, String v) { s.write(value: v, key: 'seed'); }"),
            ("kt", 'fun f(p: SharedPreferences, v: String) { p.edit().putString("mnemonic", v).apply() }'),
            ("swift", 'func f(v: String) { UserDefaults.standard.set(v, forKey: "mnemonic") }'),
            ("js", "export const f = (v) => AsyncStorage.setItem('mnemonic', v);"),
        ])
        self.quiet("storage-key", [
            ("dart", prefs % "prefs.setString('currency', v)"),
            ("dart", prefs % "prefs.getString('mnemonic')"),
            ("dart", prefs % "prefs.remove('mnemonic')"),
            ("dart", prefs % "prefs.setString('mnemonic', '')"),
            ("dart", prefs % "prefs.setBool('mnemonic_backed_up', true)"),
            ("dart", prefs % "prefs.setString('seed_type', v)"),
            ("dart", prefs % "prefs.setString('encrypted_seed', v)"),
            ("dart", prefs % "prefs.setString('seed', encrypt(v))"),
            ("dart", "void f(SharedPreferences prefs, String v) { final c = seal(v); prefs.setString('seed', c); }"),
            ("dart", prefs % "prefs.setInt('pin_length', 6)"),
            ("dart", "void f(FlutterSecureStorage s, String v) { s.write(key: 'totp_secret_key', value: v); }"),
            ("dart", "void f(FlutterSecureStorage s, blob) { s.write(key: 'pin', value: blob); }"),
        ])

    def test_long_arguments_scan_fast(self):
        many = "'a" * 3000
        for code in (f"Clipboard.setData({many});", f"Share.share({many});", f"prefs.setString('seed', {many});",
                     "Directory(" + "a + " * 200 + "a).deleteSync(recursive: true);"):
            start = time.process_time()
            self.leaks("dart", f"void f() {{ {code} }}")
            self.assertLess(time.process_time() - start, 5, code[:40])

    def test_secrets_kept_by_swiftui_wrappers_and_react_native(self):
        self.table("storage-key", [
            ("swift", 'struct P: View { @AppStorage("pin") private var pin = "" }'),
            ("swift", 'struct P: View { @AppStorage("a") private var mnemonic = "" }'),
            ("swift", 'struct P: View { @AppStorage("wallet.mnemonic", store: .shared) var text = "" }'),
            ("swift", 'struct P: View { @SceneStorage("pin") private var pin = "" }'),
            ("swift", 'struct P: View { @SceneStorage("isDecoy") private var flag = false }'),
            ("js", "export const f = (mnemonic) => RNFS.writeFile(path, mnemonic, 'utf8');"),
            ("js", "export const f = (mnemonic) => RNFS.appendFile(path, mnemonic, 'utf8');"),
            ("js", "export const f = (mnemonic) => FileSystem.writeAsStringAsync(uri, mnemonic);"),
            ("js", "export const f = () => AsyncStorage.multiSet([['isDecoy', 'true']]);"),
            ("js", "export const f = () => AsyncStorage.multiMerge([['isDecoy', 'true']]);"),
        ])
        self.quiet("storage-key", [
            ("swift", 'struct P: View { @AppStorage("pinLength") var pinLength = 6 }'),
            ("swift", 'struct P: View { @AppStorage("hasSeed") var hasSeed = false }'),
            ("swift", 'struct P: View { @AppStorage("theme") var theme = "dark" }'),
            ("js", "export const f = (text) => RNFS.writeFile(path, text, 'utf8');"),
            ("js", "export const f = () => AsyncStorage.multiSet([['theme', 'dark']]);"),
            ("dart", "void f(SharedPreferences p, List<String> seedNodes) { p.setStringList('nodes', seedNodes); }"),
        ])

    def test_blocks_of_logging_calls_and_names_that_are_no_secret(self):
        self.table("log-leak", [
            ("kt", 'fun f(a: FirebaseAnalytics) { a.logEvent("open") { param("wallet", "decoy") } }'),
            ("kt", 'fun f(a: FirebaseAnalytics, pin: String) { a.logEvent("open") {\n param("p", pin) } }'),
            ("kt", 'fun f(walletPin: String) { Log.d("a", "x $walletPin") }'),
            ("kt", 'fun f(walletSeed: String) { Log.d("a", "x $walletSeed") }'),
        ])
        self.quiet("log-leak", [
            ("kt", 'fun f(a: FirebaseAnalytics) { a.logEvent("open") { param("screen", "home") } }'),
            ("kt", 'fun f(certificatePin: String) { Log.d("Tls", "mismatch $certificatePin") }'),
            ("kt", 'fun f(spkiPin: String) { Log.d("Tls", "mismatch $spkiPin") }'),
            ("kt", 'fun f(seedNode: String) { Log.d("P2P", "connecting to $seedNode") }'),
            ("kt", 'fun f(dnsSeed: String) { Log.d("P2P", "asking $dnsSeed") }'),
        ])

    def test_device_identifier_through_any_context(self):
        code = ("fun open(%s: Activity, path: String): Vault {\n"
                "    %s\n"
                "    return Vault.withFile(path, VaultConfig(deviceSecret = id)) }")
        read = "Settings.Secure.getString(%s.contentResolver, Settings.Secure.ANDROID_ID)"
        digest = 'MessageDigest.getInstance("SHA-256").digest(%s.toByteArray())'
        cases = [("kt", code % (who, "val id = " + digest % (read % who)))
                 for who in ("context", "activity", "appContext", "mContext", "app")]
        cases.append(("kt", code % ("activity", "val raw = " + read % "activity" + "\n    val id = " + digest % "raw")))
        self.table("device-secret", cases)
        self.quiet("device-secret", [
            ("kt", code % ("activity", "val raw = keystoreKey(activity)\n    val id = " + digest % "raw")),
        ])

    def test_seed_in_the_share_sheet(self):
        self.table("share-seed", [
            ("dart", "void f(List<String> mnemonic) { Share.share(mnemonic.join(' ')); }"),
            ("dart", "void f(List<String> words) { final text = words.join(' '); Share.share(text); }"),
            ("dart", "void f(String seed) { SharePlus.instance.share(ShareParams(text: 'My words: $seed')); }"),
            ("kt", "fun f(c: Context, mnemonic: String) { "
                   "c.startActivity(Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, mnemonic)) }"),
            ("kt", "fun f(a: Activity, mnemonic: String) { ShareCompat.IntentBuilder(a).setText(mnemonic).startChooser() }"),
            ("swift", "func f(mnemonic: String) { let v = UIActivityViewController(activityItems: [mnemonic], "
                      "applicationActivities: nil) }"),
            ("swift", "func f(mnemonic: String) -> some View { ShareLink(item: mnemonic) }"),
            ("js", "export const f = (mnemonic) => Share.share({ message: mnemonic });"),
        ])
        self.quiet("share-seed", [
            ("dart", "void f(String address) { Share.share(address); }"),
            ("dart", "void f(String inviteKey) { Share.share(inviteKey); }"),
            ("dart", "void f() { Share.share('Never share your seed phrase'); }"),
            ("dart", "void f(String mnemonic) { show(mnemonic); Share.share('hello'); }"),
            ("dart", "void f(String mnemonic) { sync.share(mnemonic.length); }"),
            ("kt", 'fun f(i: Intent, mnemonic: String) { i.putExtra("n", mnemonic.length) }'),
            ("kt", "fun f(i: Intent, address: String) { i.putExtra(Intent.EXTRA_TEXT, address) }"),
            ("swift", "func f(url: URL) { let v = UIActivityViewController(activityItems: [url], applicationActivities: nil) }"),
        ])

    def test_clipboard_text_made_from_words(self):
        copy = "Clipboard.setData(ClipboardData(text: %s));"
        self.table("clipboard-seed", [
            ("dart", "void f(List<String> words) { final text = words.join(' '); " + copy % "text" + " }"),
            ("dart", "void f(W w) { final text = w.words.join(' '); " + copy % "'$text'" + " }"),
            ("dart", "void f(List<String> words) { final a = words.join(' '); final b = a.trim(); " + copy % "b" + " }"),
            ("kt", 'fun f(words: List<String>) { val t = words.joinToString(" ")\n'
                   '  clipboard.setPrimaryClip(ClipData.newPlainText("x", t)) }'),
            ("swift", 'func f(words: [String]) { let t = words.joined(separator: " ")\n  UIPasteboard.general.string = t }'),
        ])
        self.quiet("clipboard-seed", [
            ("dart", "void f(List<String> parts) { final text = parts.join(' '); " + copy % "text" + " }"),
            ("dart", "void f(List<String> words) { final text = '${words.length}'; " + copy % "text" + " }"),
            ("dart", "void f(List<String> words) { final n = words.length; " + copy % "'$n'" + " }"),
            ("dart", "void f(W w) { final text = w.publicKey.toString(); " + copy % "text" + " }"),
            ("dart", "void f(List<String> words) { final ok = check(words); " + copy % "ok" + " }"),
            ("dart", "void f(List<String> words, String a) { final text = words.join(' '); show(text); " + copy % "a" + " }"),
            ("dart", "void a(List<String> words) { final t = words.join(' '); show(t); }\n"
                     "void f(List<String> tags) { final t = tags.join(' '); " + copy % "t" + " }"),
            ("dart", "void a(List<String> words) { final t = words.join(' '); show(t); }\n"
                     "void f(String t) { " + copy % "t" + " }"),
        ])

    def test_folder_of_the_vault_deleted(self):
        support = "final d = await getApplicationSupportDirectory();"
        # The app of good_app() keeps its vault in <application support>/c7.
        self.table("lock-file", [
            ("dart", f"Future<void> f() async {{ {support} Directory(d.path).deleteSync(recursive: true); }}"),
            ("dart", f"Future<void> f() async {{ {support} await d.delete(recursive: true); }}"),
            ("dart", "Future<void> f() async => File(await vaultPath()).parent.delete(recursive: true);"),
            ("kt", "fun f(c: Context) { c.filesDir.deleteRecursively() }"),
            ("kt", "fun f(c: Context) { val d = c.filesDir; d.deleteRecursively() }"),
            ("java", "class A { void f(Context c) { FileUtils.deleteDirectory(c.getFilesDir()); } }"),
            ("swift", "func f() throws { try FileManager.default.removeItem(at: URL.applicationSupportDirectory) }"),
        ])
        self.quiet("lock-file", [
            ("dart", f"Future<void> f() async {{ {support} Directory('${{d.path}}/img').deleteSync(recursive: true); }}"),
            ("dart", "Future<void> f() async { final d = await getTemporaryDirectory(); d.delete(recursive: true); }"),
            ("dart", "void f(Directory d) { d.deleteSync(recursive: true); }"),
            ("dart", f"Future<void> f() async {{ {support} d.deleteSync(); }}"),  # fails unless the folder is empty
            ("dart", "Future<void> f() async => File(await vaultPath()).delete(recursive: true);"),
            ("dart", f"Future<void> a() async {{ {support} d.path; }}\nvoid f(Directory d) => d.delete(recursive: true);"),
            ("kt", "fun f(c: Context) { c.cacheDir.deleteRecursively() }"),
            ("kt", "fun f(c: Context) { c.noBackupFilesDir.deleteRecursively() }"),
            ("kt", 'fun f(c: Context) { File(c.filesDir, "img").deleteRecursively() }'),
            ("kt", "fun a(c: Context) { val d = c.filesDir; d.path }\nfun f(c: Context) { val d = c.cacheDir; d.deleteRecursively() }"),
            ("swift", "func f(_ u: URL) throws { try FileManager.default.removeItem(at: u) }"),
        ])

    def test_folder_of_a_vault_that_is_never_backed_up(self):
        app = {"android/app/src/main/kotlin/w/V.kt":
               'fun open(c: Context) = Vault.withFile(File(c.noBackupFilesDir, "s/c7").path, config)\n'}
        for code, found in (('File(c.noBackupFilesDir, "s").deleteRecursively()', True),
                            ("c.noBackupFilesDir.deleteRecursively()", True),
                            ("c.cacheDir.deleteRecursively()", False),
                            ("c.filesDir.deleteRecursively()", False)):
            app["android/app/src/main/kotlin/w/R.kt"] = f"fun reset(c: Context) {{ {code} }}\n"
            self.assertEqual("lock-file" in {f.rule for f in scan(app)}, found, code)

    def test_lock_file_and_variables_of_the_same_name(self):
        lock, other = 'File("$p.lock")', 'File("$p.tmp")'
        self.table("lock-file", [
            ("kt", f"fun a(p: String) {{ val f = {other}; f.path }}\nfun b(p: String) {{ val f = {lock}; f.delete() }}"),
            ("kt", f"fun a(p: String) {{ val f = {other}; if (x) {{ val f = {lock}; f.delete() }} }}"),
            ("kt", f"class A(p: String) {{\n  fun a() {{ f.delete() }}\n  val f = {lock}\n}}"),
            ("kt", f"fun f(p: String) = {lock}\nfun b(p: String) {{ f(p).delete(); val g = {lock}; g.delete() }}"),
        ])
        self.quiet("lock-file", [
            ("kt", f"fun a(p: String) {{ val f = {lock}; f.path }}\nfun b(p: String) {{ val f = {other}; f.delete() }}"),
            ("kt", f"fun a(p: String) {{ val f = {lock}; f.path }}\nfun b(f: File) {{ f.delete() }}"),
            ("kt", f"class A(p: String) {{\n  val f = {lock}\n  fun a(f: File) {{ f.delete() }}\n}}"),
        ])

    def test_text_that_depends_on_the_profile(self):
        self.table("profile-text", [
            ("dart", "final w = Text(p.kind == ProfileKind.decoy ? 'Vault' : 'My Wallet');"),
            ("swift", 'func f() -> String { return session.isDecoy ? "Vault" : "Mine" }'),
            ("kt", 'fun f() = if (isDecoy) "Vault" else "My wallet"'),
            ("js", "export const f = (s) => s.isDecoy ? 'Vault' : 'Mine';"),
        ])
        self.quiet("profile-text", [
            ("dart", "final w = Text(p.isDecoy ? 'Wallet' : 'Wallet');"),
            ("dart", "final w = showDecoy(dark ? 'a' : 'b');"),
            ("dart", "final w = Text(\"isDecoy ? 'a' : 'b'\");"),
            ("kt", 'fun f(ok: Boolean) = if (ok) "Yes" else "No"'),
            ("kt", 'fun f(ok: Boolean) = showDecoy(if (ok) "a" else "b")'),
        ])

    def test_a_config_without_a_secret_that_allows_it_is_one_finding(self):
        found = scan(good_app() | {"lib/x.dart": "final c = VaultConfig(allowWithoutDeviceSecret: true);\n"})
        self.assertEqual([f.rule for f in found], ["device-secret"])

    def test_logs(self):
        self.table("log-leak", [
            ("dart", "void f() => FirebaseCrashlytics.instance.log('decoy opened');"),
            ("kt", 'fun f() { FirebaseCrashlytics.getInstance().log("decoy opened") }'),
            ("swift", 'func f() { Crashlytics.crashlytics().log("decoy opened") }'),
            ("js", "export const f = () => crashlytics().log('decoy opened');"),
            ("dart", "void f() => FirebaseAnalytics.instance.logScreenView(screenName: 'DuressPinSetup');"),
            ("swift", 'func f() { Mixpanel.mainInstance().track(event: "duress_unlock") }'),
            ("kt", 'fun f() { amplitude.track("duress_unlock") }'),
            ("dart", "void f() => Posthog().capture(eventName: 'duress_unlock');"),
            ("dart", "void f() => Sentry.configureScope((scope) => scope.setTag('profile', 'decoy'));"),
            ("js", "export const f = () => Bugsnag.leaveBreadcrumb('decoy opened');"),
            ("kt", 'fun f() { logger.info { "opened decoy profile" } }'),
            ("kt", 'fun f() { logger.error(e) { "opened decoy profile" } }'),
            ("kt", 'fun f() { Logger.withTag("Vault").i { "opened decoy profile" } }'),
            ("kt", 'fun f() { Napier.d("opened decoy profile") }'),
            ("kt", 'class A(private val appLogger: AppLogger) { fun f() { appLogger.debug("decoy opened") } }'),
            ("swift", 'func f() { Logger.vault.info("opened decoy profile") }'),
            ("swift", 'func f() { DDLogInfo("opened decoy profile") }'),
            ("swift", 'func f() { dump("decoy") }'),
            ("objc", 'void f(void) { os_log_info(OS_LOG_DEFAULT, "opened decoy profile"); }'),
            ("dart", "void f() => Logger().i('opened decoy profile');"),
            ("dart", "void f(WidgetRef ref) => ref.read(loggerProvider).i('opened decoy profile');"),
            ("dart", "void f() => getIt<Logger>().i('opened decoy profile');"),
            ("dart", "void f() => talker.info('opened decoy profile');"),
            ("dart", "void f() => stdout.writeln('opened decoy profile');"),
            ("js", "export const f = () => Reactotron.log('opened decoy profile');"),
            ("js", "export const f = () => walletLog.debug('opened decoy profile');"),
            ("js", "export const f = (pin: string) => console.log(pin);"),
            ("kt", 'fun f(admin: Admin) { Log.d("W", "loaded ${admin.profiles().size}") }'),
            ("dart", "void f(Admin admin) => debugPrint('n: ${admin.profiles().length}');"),
            ("kt", 'fun f() { Log.d("W", "openduresswallet") }'),
        ])

    def test_settings(self):
        self.table("storage-key", [
            ("dart", "Future<void> f() async { final box = Hive.box('s'); await box.put('isDecoy', true); }"),
            ("dart", "bool f() => Hive.box('s').get('duressEnabled', defaultValue: false);"),
            ("dart", "Box<Wallet> f() => Hive.box<Wallet>('decoy_wallets');"),
            ("dart", "Future<void> f(Box box, String mnemonic) => box.put('w', mnemonic);"),
            ("dart", "final _box = GetStorage();\nvoid f() => _box.write('duressEnabled', true);"),
            ("dart", "final kv = MMKV.defaultMMKV();\nvoid f() => kv.encodeBool('duressEnabled', true);"),
            ("dart", "Future<void> f(Database db) => db.insert('wallets', {'id': 1, 'is_decoy': 1});"),
            ("dart", "Future<void> f(Database db) => db.execute('ALTER TABLE wallets ADD COLUMN is_decoy INTEGER');"),
            ("dart", "Future<void> f(SharedPreferences p) => p.setBool('duressmode', true);"),
            ("kt", 'fun f(c: Context, k: MasterKey) = EncryptedSharedPreferences.create(c, "duress_prefs", k)'),
            ("kt", 'val Context.store by preferencesDataStore(name = "duress_settings")'),
            ("kt", 'fun f() { MMKV.defaultMMKV().encode("duress_enabled", true) }'),
            ("kt", 'val kv = MMKV.mmkvWithID("decoy")'),
            ("kt", 'class S(private val settings: Settings) { fun f() { settings["duress_enabled"] = true } }'),
            ("kt", 'class S(prefs: SharedPreferences) { var on by prefs.boolean("duress_enabled", false) }'),
            ("kt", "suspend fun f(c: Context, pin: String) { c.dataStore.edit { it[HASH] = pin } }"),
            ("kt", "suspend fun f(s: Store, mnemonic: String) = s.edit { prefs -> prefs[Keys.W] = mnemonic }"),
            ("kt", 'data class E(@ColumnInfo(name = "is_decoy") val flag: Boolean)'),
            ("kt", 'fun f(db: SQLiteDatabase) { db.insert("w", null, ContentValues().apply { put("is_decoy", 1) }) }'),
            ("swift", 'let d = UserDefaults(suiteName: "group.wallet.duress")!'),
            ("swift", 'func f() { UserDefaults.standard["duressEnabled"] = true }'),
            ("swift", 'extension Defaults.Keys { static let mode = Key<Bool>("duressEnabled", default: false) }'),
            ("swift", 'func f(_ pin: String) { keychain["duressPin"] = pin }'),
            ("swift", 'func f(t: TableDefinition) { t.column("is_decoy", .boolean) }'),
            ("swift", 'func f() { UserDefaults.standard.set(true, forKey: "fakepin") }'),
            ("objc", 'void f(void) { [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"duressEnabled"]; }'),
            ("js", "const storage = new MMKV();\nexport const f = () => storage.set('duressEnabled', true);"),
            ("js", "export const useDuress = () => useMMKVBoolean('duressEnabled');"),
            ("js", "export const f = (v: string) => SecureStore.setItemAsync('duressPin', v);"),
            ("js", "export const cfg = { key: 'duress', storage: AsyncStorage };"),
            ("js", "const KEYS = { MODE: 'duress_enabled' };\nexport const f = () => AsyncStorage.setItem(KEYS.MODE, '1');"),
            ("js", "export const f = (mnemonic: string) => AsyncStorage.setItem('w', mnemonic);"),
            ("js", "export const f = (db: DB) => db.executeSync('CREATE TABLE w (id TEXT, is_decoy INTEGER)');"),
        ])

    def test_plain_files(self):
        self.table("storage-key", [
            ("dart", "void f(File f, String mnemonic) => f.writeAsStringSync(mnemonic);"),
            ("dart", "void f(File f, String mnemonic) { final sink = f.openWrite(); sink.write(mnemonic); }"),
            ("kt", 'fun f(c: Context, seed: ByteArray) { c.openFileOutput("w", 0).use { it.write(seed) } }'),
            ("kt", "fun f(file: File, mnemonic: String) = file.bufferedWriter().use { it.write(mnemonic) }"),
            ("swift", "func f(p: String, seed: Data) { FileManager.default.createFile(atPath: p, contents: seed) }"),
            ("swift", "func f(h: FileHandle, seed: Data) throws { try h.write(contentsOf: seed) }"),
        ])

    def test_clipboard(self):
        self.table("clipboard-seed", [
            ("js", "export const f = (mnemonic: string) => Clipboard.setString(mnemonic);"),
            ("js", "export const f = async (mnemonic: string) => { await Clipboard.setStringAsync(mnemonic); };"),
            ("js", "export const f = (mnemonic: string) => navigator.clipboard.writeText(mnemonic);"),
            ("js", "const [, setString] = useClipboard();\nexport const f = (mnemonic: string) => setString(mnemonic);"),
            ("swift", 'func f(words: [String]) { UIPasteboard.general.string = words.joined(separator: " ") }'),
            ("swift", "func f(m: String) { let text = mnemonic; UIPasteboard.general.string = text }"),
            ("swift", "func f(mnemonic: String) { let pb = UIPasteboard.general\n  pb.string = mnemonic }"),
            ("swift", "func f(mnemonic: String) { UIPasteboard.general.setItems([[type: mnemonic]], options: [:]) }"),
            ("swift", "func f(pin: String) { UIPasteboard.general.string = pin }"),
            ("objc", "void f(NSString *mnemonic) { [UIPasteboard generalPasteboard].string = mnemonic; }"),
            ("objc", "void f(NSString *mnemonic) { [[UIPasteboard generalPasteboard] setString:mnemonic]; }"),
            ("kt", "suspend fun f(mnemonic: String) { clipboard.setClipEntry(mnemonic.toClipEntry()) }"),
            ("kt", "fun f(cm: ClipboardManager, label: String, words: List<String>) {\n"
                   '    cm.setPrimaryClip(ClipData.newPlainText(label, words.joinToString(" ")))\n}'),
            ("dart", "void f(String mnemonic) => FlutterClipboard.copy(mnemonic);"),
            ("dart", "void f(String mnemonic) => item.add(Formats.plainText(mnemonic));"),
        ])

    def test_file_names(self):
        self.table("file-name", [
            ("kt", 'fun f(c: Context) = c.getDatabasePath("decoywallet.db")'),
            ("kt", 'fun f(c: Context) = Connection("${c.filesDir}/decoy.sqlite")'),
            ("kt", 'fun f(c: Context) = AndroidSqliteDriver(WalletDb.Schema, c, "decoy_wallet")'),
            ("kt", 'fun f(c: Context) = c.openOrCreateDatabase("decoy_wallet", 0, null)'),
            ("kt", 'fun f(c: Context) = c.filesDir.toOkioPath() / "decoy"'),
            ("swift", 'func f() -> URL { URL.documentsDirectory.appending(path: "decoy") }'),
            ("swift", 'func f(d: String) throws -> Connection { try Connection("\\(d)/decoy.sqlite3") }'),
            ("swift", 'let container = NSPersistentContainer(name: "DecoyWallet")'),
            ("dart", "Database f(Directory dir) => sqlite3.open('${dir.path}/decoy.sqlite');"),
            ("dart", "QueryExecutor f() => driftDatabase(name: 'decoy_wallet');"),
            ("dart", "Future<Isar> f(Directory dir) => Isar.open([S], directory: dir.path, name: 'decoy');"),
            ("dart", "String f(Directory dir) => '${dir.path}/decoy_wallet';"),
            ("js", "export const f = (d: string) => RNFS.writeFile(`${RNFS.DocumentDirectoryPath}/decoy.json`, d);"),
            ("js", "export const f = () => SQLite.openDatabaseAsync('decoy');"),
        ])

    def test_names_built_from_a_profile(self):
        self.table("per-profile-name", [
            ("dart", "File f(Directory dir, S s) => File('${dir.path}/w_${session.profileId}.db');"),
            ("dart", "File f(Directory dir) => File('${dir.path}/w_${widget.profile.id}.db');"),
            ("dart", "Future<Box> f(S session) => Hive.openBox('w_${session.profileId}');"),
            ("kt", 'fun f(d: File, state: UiState) = File(d, "w_${state.profile.id}.db")'),
            ("kt", 'fun f(d: File, profileId: Int) = File(d, "w_%d.db".format(profileId))'),
            ("swift", 'func f(d: URL, s: S) -> URL { d.appendingPathComponent("w_\\(s.profileId).db") }'),
            ("js", "export const f = (s: S) => AsyncStorage.setItem(`w_${s.profile.id}`, '1');"),
        ])
        self.assertEqual(self.leaks("dart", "File f(D dir) => File('${dir.path}/${user.profileImageUrl}');"), set())

    def test_key_names(self):
        self.table("keystore-alias", [
            ("swift", 'func q() { query[kSecAttrAccount as String] = "decoy-key" }'),
            ("swift", 'private let account = "decoy-key"\nlet q: [String: Any] = [kSecAttrAccount as String: account]'),
            ("swift", 'enum K { static let service = "w.duress"\n  let q = [kSecAttrService as String: Self.service] }'),
            ("objc", 'void f(void) { query[(__bridge id)kSecAttrAccount] = @"decoy-key"; }'),
            ("kt", 'fun f(c: Context) = MasterKey.Builder(c, "duress_master_key").build()'),
            ("kt", 'fun f() = Builder("duress_key", KeyProperties.PURPOSE_SIGN).build()'),
            ("js", "export const f = (v: string) => Keychain.setInternetCredentials('duress.wallet', 'u', v);"),
            ("dart", "const s = FlutterSecureStorage(iOptions: IOSOptions(accountName: 'duress_wallet'));"),
        ])

    def test_input_fields(self):
        self.table("pin-keyboard", [
            ("dart", "Widget f(TextEditingController recoveryPhrase) => TextField(controller: recoveryPhrase);"),
            ("dart", "Widget f() => CupertinoTextFormFieldRow(obscureText: true);"),
            ("kt", "@Composable fun R(p: String) { OutlinedTextField(value = p, label = { Text(R.string.recovery_phrase) }) }"),
            ("swift", 'struct V: View { var body: some View { TextField("Recovery phrase", text: $phrase) } }'),
            ("swift", "struct V: View { var body: some View { TextEditor(text: $seed) } }"),
            ("js", 'export const R = () => <TextInput value={phrase} placeholder="Recovery phrase" />;'),
            ("js", "export const R = () => <BottomSheetTextInput value={mnemonic} />;"),
            ("layout", '<EditText android:id="@+id/seed_phrase" android:inputType="textMultiLine"/>'),
            ("layout", '<MultiAutoCompleteTextView android:id="@+id/mnemonic" android:inputType="text"/>'),
            ("layout", '<EditText android:id="@+id/pin_input" android:inputType="number"/>'),
        ])

    def test_automatic_submission(self):
        field = ("Widget f() => TextField(obscureText: true, enableSuggestions: false, autocorrect: false,\n"
                 "  enableIMEPersonalizedLearning: false, onChanged: (v) { %s });")
        self.table("pin-auto-submit", [
            ("dart", field % "if (v.length < 6) return; submit(v);"),
            ("dart", field % "if (6 == v.length) submit(v);"),
            ("dart", "void _onDigit(String d) { _entered += d; if (_entered.length == 6) _unlock(_entered); }"),
            ("dart", "void initState() { _pin.addListener(() { if (_pin.text.length == 6) _check(); }); }"),
            ("kt", "@Composable fun L(pin: String) { LaunchedEffect(pin) { if (pin.length == 6) check(pin) } }"),
            ("kt", "fun f(b: B) { b.pinInput.doAfterTextChanged { if (it?.length == 6) vm.unlock(it.toString()) } }"),
            ("java", "class W { public void afterTextChanged(Editable s) { if (s.length() == 6) unlock(s); } }"),
            ("swift", "let v = SecureField(\"PIN\", text: $pin).onChange(of: pin) { _, v in if v.count == 6 { go(v) } }"),
            ("js", "export const L = () => <TextInput secureTextEntry value={pin} "
                   "onChangeText={(t) => { if (t.length === 6) unlock(t); }} />;"),
            ("js", "useEffect(() => { if (pin.length === 6) check(pin); }, [pin]);"),
            ("js", "export const L = () => <OTPInputView onCodeFilled={(code) => check(code)} />;"),
        ])

    def test_vault_settings_outside_the_constructor(self):
        for rule, rows in (("unlock-padding", [
            ("kt", "fun f(c: VaultConfig) = c.copy(minUnlockMs = 0uL)"),
            ("kt", "fun f(s: ByteArray) { val c = VaultConfig(deviceSecret = s)\n    c.minUnlockMs = 0uL\n}"),
            ("kt", "fun f(s: ByteArray) = VaultConfig(deviceSecret = s).apply { minUnlockMs = 0uL }"),
            ("kt", "fun f(s: ByteArray) = VaultConfig(s, 0uL)"),
            ("swift", "func f(s: Data) { var c = VaultConfig(deviceSecret: s)\n  c.minUnlockMs = 0\n}"),
        ]), ("device-secret", [
            ("kt", "fun f(c: VaultConfig) = c.copy(allowWithoutDeviceSecret = true)"),
            ("kt", "fun f(s: ByteArray) = VaultConfig(deviceSecret = s).also { it.allowWithoutDeviceSecret = true }"),
            ("kt", "private const val ALLOW = true\n"
                   "fun f(s: ByteArray) = VaultConfig(deviceSecret = s, allowWithoutDeviceSecret = ALLOW)"),
            ("kt", "fun f() = VaultConfig(null)"),
            ("kt", "fun f() = VaultConfig(deviceSecret = ByteArray(32))"),
            ("kt", 'fun f() = VaultConfig(deviceSecret = "0123456789abcdef".toByteArray())'),
            ("swift", "func f() -> VaultConfig { VaultConfig(deviceSecret: Data(count: 32)) }"),
            ("dart", "VaultConfig f() => VaultConfig(deviceSecret: Uint8List(32));"),
            ("dart", "VaultConfig f() => VaultConfig(deviceSecret: utf8.encode('0123456789abcdef'));"),
        ]), ("weak-kdf", [
            ("kt", "fun f() = KdfConfig().copy(mCostKib = 8192u)"),
            ("kt", "fun f() = KdfConfig().apply { mCostKib = 8192u; tCost = 1u }"),
            ("kt", "fun f() = CreateConfig(KdfConfig(8192u, 1u, 1u))"),
            ("swift", "func f() { var k = KdfConfig()\n  k.mCostKib = 8192\n}"),
        ])):
            self.table(rule, rows)

    def test_ordinary_code_stays_clean(self):
        for lang, code in (
            ("dart", "Future<void> f(SharedPreferences p, bool seedBackedUp) => p.setBool('done', seedBackedUp);"),
            ("dart", "void f(bool hasSeed) => debugPrint('ready: $hasSeed');"),
            ("dart", "void f(int mnemonicLength) => debugPrint('creating a $mnemonicLength-word backup');"),
            ("dart", "Future<void> f(SharedPreferences p, Color seedColor) => p.setInt('theme', seedColor.toARGB32());"),
            ("dart", "void f(String address) { final seed = address.hashCode; debugPrint('identicon $seed'); }"),
            ("dart", "final o = MutationOptions(document: gql(tx), onCompleted: (d) => done(d));"),
            ("dart", "final w = IntroAnimation(asset: 'a.json', onCompleted: next);"),
            ("dart", "void onRustPanic(Object e) => debugPrint('rust panic in sync worker: $e');"),
            ("dart", "Future<void> f(SharedPreferences p, int n) => p.setInt('failed_pin_count', n);"),
            ("dart", "final b = FilledButton(onPressed: () { if (pin.length == 6) unlock(pin); });"),
            ("dart", "void f(ValueChanged<String>? onLog) { onLog?.call('decoy opened'); }"),
            ("kt", 'fun f(p: SharedPreferences, ok: Boolean) = p.edit().putBoolean("done", mnemonicVerified).apply()'),
            ("kt", 'fun f() { Log.w("Security", "fake GPS provider detected") }'),
            ("kt", 'fun f(encryptedSeed: String) = prefs.edit().putString("blob", encryptedSeed).apply()'),
            ("kt", "fun f(s: ByteArray) = VaultConfig().apply { deviceSecret = s }"),
            ("kt", "fun f(s: ByteArray) = VaultConfig().copy(deviceSecret = s)"),
            ("kt", "fun f(s: ByteArray): VaultConfig {\n    val c = VaultConfig()\n    c.deviceSecret = s\n    return c\n}"),
            ("swift", "func f(_ s: Data) -> VaultConfig {\n  var c = VaultConfig()\n  c.deviceSecret = s\n  return c\n}"),
            ("swift", "final class V {\n  let pinField = UITextField()\n  func setUp() {\n"
                      "    pinField.isSecureTextEntry = true\n  }\n}"),
            ("swift", "let v = List(rows).onChange(of: query) { _, q in if q.count >= 3 { search(q) } }"),
            ("js", "export const P = () => <TextInput value={pin} secureTextEntry={!visible} />;"),
            ("js", "export const f = (address: string) => Clipboard.setString(address);"),
        ):
            with self.subTest(lang=lang, code=code[:90]):
                self.assertEqual(self.leaks(lang, code), set())


class Lexer(unittest.TestCase):
    """A comment, string or regular expression must not swallow the code after it."""

    def table(self, rel, leak, rows):
        for text in rows:
            app = good_app()
            app[rel] = text + "\n" + leak
            with self.subTest(text=text):
                self.assertEqual({f.rule for f in scan(app)}, {"storage-key"})

    def test_java(self):
        self.table("android/app/src/main/java/w/L.java",
                   'class L { void f(SharedPreferences.Editor e) { e.putBoolean("decoy", true); } }\n',
                   ["// accepts image/*", "/* accepts image/* */", "/** Opens a picker for */* files. */"])

    def test_objc(self):
        self.table("ios/Runner/L.m", 'void f(void) { [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"decoy"]; }\n',
                   ["/* accepts image/* */"])

    def test_kotlin(self):
        self.table("android/app/src/main/kotlin/w/L.kt",
                   'fun f(e: SharedPreferences.Editor) { e.putBoolean("decoy", true) }\n',
                   ["/* outer /* inner */ still a comment */", 'val r = """a\\"""', 'val q = """say "hi""""',
                    'val s = "${map["a"] ?: "}"}"', "fun `it's a name`() {}"])

    def test_dart(self):
        self.table("lib/l.dart", "void f(SharedPreferences p) { p.setBool('decoy', true); }\n",
                   ["final a = '''it's \"open\"''';", "final p = r'C:\\';", "final s = '${m['a'] ?? '}'}';",
                    "/* outer /* inner */ still a comment */"])

    def test_js(self):
        self.table("src/l.tsx", "export const f = () => AsyncStorage.setItem('decoy', '1');\n",
                   ["/* src/**/", "const t = s.replace(/\\/*$/, '');", "const t = s.replace(/`/g, '');",
                    "const t = /[/*]/.test(s);", "const q = s.match(/['\"]/);", "// a comment\u2028const x = 1;",
                    "const V = () => <Text>I don't know</Text>;", "const x = (a + b) / 2; const y = c / d; // it's",
                    "const s = `${a ? `b${c}` : '}'}`;", "if (ok) /'/.test(s);", "const n = i++ / 2; const m = '/';"])

    def test_what_stays_open_is_reported(self):
        for rel, text, line in (("lib/open.dart", "int a = 1;\n/* never closed\nvoid f() {}\n", 2),
                                ("src/open.ts", "const a = `never closed\n;\n", 1),
                                ("ios/Runner/Open.swift", 'let a = """\nnever closed\n', 1)):
            app = good_app()
            app[rel] = text
            with self.subTest(rel=rel):
                self.assertEqual(rules(scan(app)), [("not-scanned", os.path.basename(rel), line)])


class Limits(unittest.TestCase):
    """Work limits: ordinary large files stay below them, and reaching one is reported."""

    def leak(self, before, inside=""):
        app = good_app()
        app["lib/big.dart"] = before + "void f(Uint8List s) { VaultConfig(deviceSecret: s," + inside + " minUnlockMs: 0); }\n"
        return rules(scan(app))

    def test_a_long_comment_inside_a_call(self):
        self.assertEqual([r[0] for r in self.leak("", "\n// " + "x" * 30000 + "\n")], ["unlock-padding"])

    def test_a_cut_call_is_reported(self):
        self.assertEqual([r[0] for r in self.leak("", " x: [" + "1," * 15000 + "],")], ["not-scanned"])

    def test_a_long_text_input(self):
        app = good_app()
        app["src/a.tsx"] = "const a = <TextInput value={pin} style={{" + "a: 1, " * 5000 + "}} />;\n"
        self.assertEqual([r[0] for r in rules(scan(app))], ["pin-keyboard"])
        app["src/a.tsx"] = "const a = <TextInput value={pin}\n" + "a " * 200000
        self.assertEqual([r[0] for r in rules(scan(app))], ["not-scanned"])

    def test_a_leak_after_many_functions(self):
        app = good_app()
        app["lib/big.dart"] = "".join(f"void f{i}(int a) {{ g(a); }}\n" for i in range(2500)) + (
            "String label() => 'decoy';\nvoid last() { debugPrint(label()); }\n")
        self.assertEqual([r[0] for r in rules(scan(app))], ["log-leak"])

    def test_a_leak_after_many_log_calls(self):
        app = good_app()
        app["lib/big.dart"] = "".join(f"void f{i}(int a) {{ debugPrint('x $state{i}'); }}\n// {'x' * 600}\n"
                                      for i in range(300)) + "String label() => 'decoy';\nvoid z() { debugPrint(label()); }\n"
        self.assertEqual([r[0] for r in rules(scan(app))], ["log-leak"])

    def test_flow_limit_is_reported(self):
        app = good_app()
        app["lib/big.dart"] = "void a(String m) { debugPrint(m); }\n" + "".join(
            f"void f{i}(String x{i}) {{ a(x{i}); }}\n" for i in range(50))
        with mock.patch.object(dc.Scanner, "FLOW_VISITS", 20):
            self.assertEqual([r[0] for r in rules(scan(app))], ["not-scanned"])
        with mock.patch.object(dc, "FLOW_FILE_WORK", 20):
            self.assertIn(("not-scanned", "big.dart"), [r[:2] for r in rules(scan(app))])
        self.assertEqual(scan(app), [])

    def test_repeated_text_is_not_cubic(self):
        for code in ("void f() { Clipboard.setData(ClipboardData(text: foo)); final" + " " * 3000 + "; }\n",
                     "void f() { File(" + "profile" * 400 + "); }\n"):
            app = good_app()
            app["lib/x.dart"] = code
            start = time.process_time()
            scan(app)
            with self.subTest(code=code[:60]):
                self.assertLess(time.process_time() - start, 5)

    def test_a_chain_written_one_member_per_line(self):
        # The receiver pattern took exponential time: eight members meant minutes.
        app = good_app()
        app["ios/Runner/B.swift"] = ("func p(_ dir: URL) {\n  var v = URLResourceValues()\n  v.isExcludedFromBackup = true\n"
                                     "  let c = theme" + "\n        .tone" * 40 + "\n}\n")
        start = time.process_time()
        scan(app)
        self.assertLess(time.process_time() - start, 5)


class IgnoreComments(unittest.TestCase):
    LINE = "void f(SharedPreferences p) { p.setBool('decoy', true); }"

    def found(self, code, **kw):
        app = good_app()
        app["lib/x.dart"] = code + "\n"
        return [r[0] for r in rules(scan(app, **kw))]

    def test_only_the_documented_forms_ignore(self):
        for comment in ("// duress-check: ignore", "// duress-check: ignore[storage-key]",
                        "// duress-check: ignore [storage-key]", "/* duress-check: ignore */",
                        "// duress-check: ignore[log-leak, storage-key] -- reviewed",
                        "// reviewed, see #12. duress-check: ignore"):
            with self.subTest(comment=comment):
                self.assertEqual(self.found(f"{self.LINE} {comment}"), [])
                self.assertEqual(self.found(f"{comment}\n{self.LINE}"), [])

    def test_anything_else_keeps_the_finding_and_warns(self):
        for comment in ("// duress-check: ignore: log-leak",
                        "// duress-check: ignored elsewhere, see #12", "// duress-check: ignore[storage-keys]",
                        "// duress-check: ignore[]", "// duress-check: ignore this"):
            with self.subTest(comment=comment):
                self.assertEqual(self.found(f"{self.LINE} {comment}"), ["ignore-comment", "storage-key"])
        # A valid comment for another rule hides nothing.
        self.assertEqual(self.found(f"{self.LINE} // duress-check: ignore[log-leak]"), ["storage-key"])

    def test_the_words_in_a_string_ignore_nothing(self):
        self.assertEqual(self.found("void f(SharedPreferences p) { p.setString('decoy', 'duress-check: ignore'); }"),
                         ["storage-key"])
        self.assertEqual(self.found(f"const a = '''\n// duress-check: ignore'''; {self.LINE}"), ["storage-key"])

    def test_jsx_and_xml_comments(self):
        app = good_app()
        app["src/q.tsx"] = ("export const Q = () => (\n  <View>\n    {/* duress-check: ignore[pin-keyboard] */}\n"
                            "    <TextInput value={pin} />\n  </View>\n);\n")
        app["android/app/src/main/res/layout/a.xml"] = Misses.LAYOUT % (
            '<!-- duress-check: ignore[pin-keyboard] -->\n  <EditText android:id="@+id/pin" android:inputType="number"/>')
        self.assertEqual(scan(app), [])

    def test_counts_in_every_format(self):
        app = good_app()
        app["lib/x.dart"] = "\n".join([self.LINE + " // duress-check: ignore"] * 5) + "\n"
        app["lib/y.dart"] = "void f() { print('decoy'); }\n"
        with tempfile.TemporaryDirectory() as d:
            write(d, app)

            def run(*args):
                out = io.StringIO()
                with redirect_stdout(out):
                    return dc.main([d, "--strict", *args]), out.getvalue()

            for form in ((), ("--summary",), ("--format", "markdown")):
                code, out = run("--ignore", "log-leak", "--exclude", "secret_dir", *form)
                with self.subTest(form=form):
                    self.assertEqual(code, 0, out)
                    self.assertIn("5 finding(s) ignored by comments (storage-key x5)", out)
                    self.assertIn("1 finding(s) ignored by --ignore (log-leak x1)", out)
                    self.assertIn("1 --exclude pattern(s)", out)
                    self.assertNotIn("secret_dir", out)
            report = json.loads(run("--ignore", "log-leak", "--json")[1])
            self.assertEqual(report["ignored"], {"comments": {"storage-key": 5}, "options": {"log-leak": 1}})
            self.assertEqual(report["options"]["ignore"], ["log-leak"])
            code, out = run("--no-inline-ignore", "--summary")
            self.assertEqual(code, 1)
            self.assertIn("storage-key x5", out)


class Scope(unittest.TestCase):
    """What was looked at: a scan that saw nothing, or no platform project, must not pass."""

    def cli(self, files, *args, sub="app"):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, sub)
            os.makedirs(root)
            write(root, files)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), mock.patch.object(sys, "stderr", err):
                return dc.main([root, "--strict", "--summary", *args]), out.getvalue(), err.getvalue()

    def test_the_place_of_the_checkout_does_not_matter(self):
        app = good_app()
        app["android/app/src/main/AndroidManifest.xml"] = GOOD_MANIFEST.replace('allowBackup="false"', 'allowBackup="true"')
        for parent in ("test", "debug", "profile", "androidTest", "src/debug"):
            with self.subTest(parent=parent):
                code, out, _ = self.cli(app, sub=parent + "/wallet")
                self.assertEqual(code, 1)
                self.assertIn("ERROR android-backup", out)

    def test_an_empty_scan_is_a_usage_error(self):
        for files in ({}, {"README.md": "x"}, {"src/test/a.kt": "fun f() {}"}):
            for args in ((), ("--all",)):
                with self.subTest(files=files, args=args):
                    code, out, err = self.cli(files, *args)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("nothing was checked", err)

    def test_code_without_its_platform_project(self):
        for files in ({"pubspec.yaml": "name: w\n", "lib/main.dart": "void main() {}\n"},
                      {"App.tsx": "export default function App() { return null; }\n"},
                      {"app/src/main/kotlin/A.kt": "fun f() {}\n"},
                      {"project.yml": "name: W\n", "Wallet/A.swift": "import UIKit\n"},
                      {"Wallet/A.swift": "import UIKit\n", "Wallet.xcodeproj/x": ""}):
            with self.subTest(files=sorted(files)):
                self.assertEqual({(f.rule, f.severity) for f in scan(files)}, {("not-scanned", "warning")})
                self.assertEqual(self.cli(files)[0], 1)

    def test_ios_settings_in_an_xcconfig(self):
        app = good_app()
        app["ios/Runner.xcodeproj/project.pbxproj"] = "{ buildSettings = { PRODUCT_NAME = W; }; }\n"
        app["ios/Config/Base.xcconfig"] = "SDKROOT = iphoneos\n"
        app["ios/Runner/SceneDelegate.swift"] = "import UIKit\n"
        self.assertEqual({f.rule for f in scan(app)}, {"ios-backup", "ios-snapshot"})

    def test_platforms_are_named(self):
        app = {k: v for k, v in good_app().items() if not k.startswith("ios/")}
        self.assertIn("Android app: yes, iOS app: no", self.cli(app)[1])
        self.assertIn("Android app: yes, iOS app: yes", self.cli(good_app())[1])

    def test_launcher_is_read_from_the_xml(self):
        app = good_app()
        name = "android/app/src/main/AndroidManifest.xml"
        self.assertIn("LAUNCHER", GOOD_MANIFEST)
        app[name] = GOOD_MANIFEST.replace("LAUNCHER", "L&#65;UNCHER").replace('allowBackup="false"', 'allowBackup="true"')
        self.assertEqual({f.rule for f in scan(app)}, {"android-backup"})

    def test_backup_of_a_flavour_and_a_bool_resource(self):
        app = good_app()
        app["android/app/src/prod/AndroidManifest.xml"] = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
            '  <application android:allowBackup="true"/>\n</manifest>\n')
        self.assertEqual([(f.rule, f.severity, f.path, f.line) for f in scan(app)],
                         [("android-backup", "error", "android/app/src/prod/AndroidManifest.xml", 2)])
        app = good_app()
        name = "android/app/src/main/AndroidManifest.xml"
        app[name] = GOOD_MANIFEST.replace('allowBackup="false"', 'allowBackup="@bool/b"')
        values = "android/app/src/main/res/values/b.xml"
        app[values] = '<resources><bool name="b">false</bool></resources>'
        self.assertEqual(scan(app), [])
        app[values] = '<resources><bool name="b">true</bool></resources>'
        self.assertEqual({f.rule for f in scan(app)}, {"android-backup"})

    def test_folders_and_extensions_that_ship(self):
        leak = {"dart": "void f(SharedPreferences p) { p.setBool('decoy', true); }\n",
                "kt": 'fun f(e: Editor) { e.putBoolean("decoy", true) }\n',
                "js": "export const f = () => AsyncStorage.setItem('decoy', '1');\n"}
        main = "android/app/src/main/kotlin/w/"
        for lang, rel, found in (
                ("dart", "lib/test/a.dart", True), ("dart", "lib/e2e/a.dart", True), ("dart", "lib/build/a.dart", True),
                ("dart", "lib/a.DART", True), ("kt", main + "test/A.kt", True), ("kt", main + "build/A.kt", True),
                ("kt", main + "ConnectionTest.kt", True), ("js", "src/a.mjs", True), ("js", "src/a.cjs", True),
                ("js", "src/a.mts", True), ("js", "src/a.cts", True),
                ("dart", "test/a.dart", False), ("dart", "lib/a_test.dart", False), ("dart", "build/a.dart", False),
                ("js", "node_modules/a.js", False), ("js", "src/a.spec.ts", False),
                ("kt", "shared/src/commonTest/kotlin/A.kt", False), ("kt", "app/src/testFixtures/kotlin/A.kt", False)):
            app = good_app()
            app[rel] = leak[lang]
            with self.subTest(rel=rel):
                self.assertEqual({f.rule for f in scan(app)}, {"storage-key"} if found else set())

    def test_link_into_a_skipped_folder(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {**good_app(), "build/gen/a.dart": "void f() { print('decoy'); }\n"})
            try:
                os.symlink(os.path.join("..", "build", "gen"), os.path.join(d, "lib", "gen"))
                os.symlink("kotlin", os.path.join(d, "android", "app", "src", "main", "again"))
            except (OSError, NotImplementedError):
                self.skipTest("cannot create symlinks here")
            self.assertEqual([(f.rule, f.path) for f in dc.Scanner(d).run()], [("not-scanned", os.path.join("lib", "gen"))])

    def test_evidence_that_proves_nothing(self):
        kotlin = "android/app/src/main/kotlin/w/MainActivity.kt"
        plain = "class MainActivity : FlutterActivity() { fun f() { %s } }\n"
        for code in ("import android.view.WindowManager.LayoutParams.FLAG_SECURE\n" + plain % "",
                     plain % "window.clearFlags(\n        WindowManager.LayoutParams.FLAG_SECURE\n    )"):
            with self.subTest(code=code):
                self.assertEqual({f.rule for f in scan({**good_app(), kotlin: code})}, {"android-recents"})
        delegate = "ios/Runner/SceneDelegate.swift"
        excluded = GOOD_SWIFT[GOOD_SWIFT.index("func protect"):]
        for code, rule in (
                ("import UIKit\nfinal class Card: UIView { let b = UIVisualEffectView(effect: UIBlurEffect(style: .dark)) }\n"
                 + excluded, "ios-snapshot"),
                ("struct B: View { var body: some View { Text(balance).privacySensitive() } }\n" + excluded, "ios-snapshot"),
                (GOOD_SWIFT[:GOOD_SWIFT.index("func protect")] + "func r(_ u: URL) throws -> Bool {\n"
                 "  let v = try u.resourceValues(forKeys: [.isExcludedFromBackupKey])\n"
                 "  return v.isExcludedFromBackup ?? false\n}\n", "ios-backup")):
            with self.subTest(code=code[:60]):
                self.assertEqual({f.rule for f in scan({**good_app(), delegate: code})}, {rule})

    def test_covers_without_a_blur_view(self):
        excluded = GOOD_SWIFT[GOOD_SWIFT.index("func protect"):]
        for code in ("struct A: App { var body: some Scene { WindowGroup { RootView()\n"
                     "  .overlay { if scenePhase != .active { Color(.systemBackground) } } } } }\n",
                     "struct A: App { var body: some Scene { WindowGroup {\n"
                     "  RootView().blur(radius: scenePhase == .active ? 0 : 30) } } }\n",
                     "class S { func sceneWillResignActive(_ s: UIScene) { window?.addSubview(privacyView) } }\n"):
            with self.subTest(code=code[:60]):
                self.assertEqual(scan({**good_app(), "ios/Runner/SceneDelegate.swift": code + excluded}), [])

    def test_vault_on_external_storage(self):
        app = good_app()
        app["android/app/src/main/kotlin/w/V.kt"] = (
            "class V(c: Context, s: ByteArray) {\n"
            '    val v = Vault.withFile(File(c.getExternalFilesDir(null), "s/c7").path, VaultConfig(deviceSecret = s))\n}\n')
        self.assertEqual({f.rule for f in scan(app)}, {"android-backup"})


class HostileText(unittest.TestCase):
    """Names, source lines and report fields of the scanned project cannot forge the output."""

    def test_control_characters_are_escaped(self):
        self.assertEqual(dc.clean("a\tb\x1b[2J\r\n\x9b\u202e\u2028\ud800é##[error]"),
                         "a b\\x1b[2J\\x0d\\x0a\\x9b\\u202e\\u2028\\ud800é## [error]")
        app = good_app()
        app["lib/x.dart"] = "void f() { print('decoy \x1b[2J\x1b[H \u202e'); }\n"
        app["lib/a\nPASS: 0 error(s), 0 warning(s)\x1b[8m.dart"] = "void f() { print('decoy'); }\n"
        with tempfile.TemporaryDirectory() as d:
            try:
                write(d, app)
            except OSError:
                self.skipTest("this file system refuses such names")
            for args in ((), ("--summary",), ("--format", "markdown"), ("--json",)):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(dc.main([d, *args]), 1)
                with self.subTest(args=args):
                    self.assertFalse([c for c in out.getvalue() if c != "\n" and not c.isprintable()])
                    self.assertNotIn("\nPASS: 0 error(s)", out.getvalue())

    def test_paths_in_error_messages(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.assertEqual(dc.main(["/nonexistent\x1b[2J"]), 2)
        self.assertNotIn("\x1b", err.getvalue())


class StoredSecretsEncodersAndTextViews(unittest.TestCase):
    """The PIN or the seed in a database row, strings an `encode(to:)` writes, and more kinds of selectable text."""

    def found(self, rel, text, rule):
        app = good_app()
        app[rel] = textwrap.dedent(text)
        return [f for f in scan(app) if f.rule == rule and f.path == rel]

    def test_secret_fields_of_stored_classes(self):
        for rel, text, lines in (
            ("android/app/src/main/kotlin/w/Row.kt", """\
                @Entity(tableName = "w")
                data class Row(
                    @PrimaryKey val id: Int,
                    val seedPhrase: String,
                    val pin: String,
                    val userPinCode: String?,
                    val encryptedSeed: ByteArray,
                    val pinHash: String,
                    val pinLength: Int,
                    val pin2: Boolean,
                    val hasPin: Boolean,
                    val mnemonic: Boolean,
                    val seedLabel: String,
                    val pinColor: String,
                )
                data class Form(val pin: String, val mnemonic: String)
                """, [4, 5, 6]),
            ("lib/row.dart", """\
                @HiveType(typeId: 1)
                class Row {
                  @HiveField(0) late String mnemonic;
                  @HiveField(1)
                  String? pin;
                  @HiveField(2) bool hasPin = false;
                  @HiveField(3) String address = '';
                }
                class Notes extends Table {
                  TextColumn get recoveryPhrase => text()();
                }
                """, [3, 5, 10]),
            ("ios/Runner/Row.swift", """\
                @Model final class Row {
                  var mnemonic: String = ""
                  var address: String = ""
                  var pinAttempts: Int = 0
                }
                """, [2]),
        ):
            with self.subTest(rel):
                found = self.found(rel, text, "storage-key")
                self.assertEqual([f.line for f in found], lines)
                self.assertEqual({f.severity for f in found}, {"warning"})

    def test_numeric_pins_private_keys_and_passphrases_of_stored_classes(self):
        for rel, text, lines in (
            ("android/app/src/main/kotlin/w/Row.kt", """\
                @Entity
                data class Row(
                    val pin: Int,
                    val userPin: Long?,
                    val privateKey: String,
                    val privateKeyHex: String,
                    val passphrase: String,
                    val xprv: String,
                    val spendKey: ByteArray,
                    val isPin: Boolean,
                    val pinLength: Int,
                    val seed: Long,
                    val publicKey: String,
                    val xpub: String,
                    val encryptedPrivateKey: ByteArray,
                    val privateKeyPath: String,
                    val hasPassphrase: Boolean,
                    val passphraseHint: String,
                )
                """, [3, 4, 5, 6, 7, 8, 9]),
            ("lib/row.dart", """\
                @HiveType(typeId: 1)
                class Row {
                  @HiveField(0) int pin = 0;
                  @HiveField(1) String privateKey = '';
                  @HiveField(2) int pinLength = 6;
                }
                """, [3, 4]),
            ("ios/Runner/Row.swift", """\
                @Model final class Row {
                  var pin: Int = 0
                  var passphrase: String = ""
                  var pinAttempts: Int = 0
                }
                """, [2, 3]),
        ):
            with self.subTest(rel):
                found = self.found(rel, text, "storage-key")
                self.assertEqual([f.line for f in found], lines)
                self.assertEqual({f.severity for f in found}, {"warning"})

    def test_annotation_on_the_line_of_a_dart_field(self):
        found = self.found("lib/row.dart", """\
            @HiveType(typeId: 1)
            class Row {
              @HiveField(0) bool isDecoy = false;
            }
            """, "storage-key")
        self.assertEqual([(f.line, f.severity) for f in found], [(3, "error")])

    def test_strings_of_a_swift_encoder(self):
        found = self.found("ios/Runner/State.swift", """\
            struct State: Encodable {
              var flag: Bool
              enum CodingKeys: String, CodingKey {
                case flag = "decoy_mode"
                case name = "wallet_name"
              }
              func encode(to encoder: Encoder) throws {
                var box = encoder.container(keyedBy: CodingKeys.self)
                try box.encode(flag, forKey: .flag)
                try box.encode("duress", forKey: .name)
                var list = encoder.unkeyedContainer()
                try list.encode("decoy")
                try list.encode("Never share a duress code")
                print("done")
              }
            }
            """, "storage-key")
        self.assertEqual(sorted(f.line for f in found), [4, 10, 12])

    def test_keys_that_are_only_decoded_pass(self):
        self.assertEqual(self.found("ios/Runner/Reply.swift", """\
            struct Reply: Decodable {
              enum CodingKeys: String, CodingKey { case flag = "decoy_mode" }
            }
            """, "storage-key"), [])

    def test_selection_area(self):
        found = self.found("lib/words.dart", """\
            Widget a() => SelectionArea(
              child: Column(children: [
                Text(mnemonic),
                Text.rich(TextSpan(text: mnemonic)),
                Text(address),
                SelectionContainer.disabled(child: Text(mnemonic)),
              ]),
            );
            Widget b() => Text(mnemonic);
            """, "clipboard-seed")
        self.assertEqual([(f.line, f.severity) for f in found], [(3, "warning"), (4, "warning")])

    def test_text_view(self):
        found = self.found("ios/Runner/Words.swift", """\
            final class Words: UIViewController {
              let open = UITextView()
              @IBOutlet weak var outlet: UITextView!
              let closed = UITextView()
              let made: UITextView = {
                let v = UITextView()
                v.isSelectable = false
                return v
              }()
              let label = UILabel()
              func show(mnemonic: String, address: String) {
                closed.isSelectable = false
                open.text = mnemonic
                outlet.attributedText = NSAttributedString(string: mnemonic)
                open.text = address
                closed.text = mnemonic
                made.text = mnemonic
                label.text = mnemonic
              }
            }
            """, "clipboard-seed")
        self.assertEqual([(f.line, f.severity) for f in found], [(13, "warning"), (14, "warning")])

    def test_large_inputs_stay_fast(self):
        for rel, text in (
            ("ios/Runner/A.swift", "struct A: Codable {}\n" + "enum K: String, CodingKey { case a = \"b\" }\n" * 8000),
            ("ios/Runner/B.swift", "struct A: Codable { func encode(to e: Encoder) throws {\n"
                                   + "try c.encode(\"a\", forKey: .b)\n" * 8000 + "} }\n"),
            ("ios/Runner/C.swift", "let v = UITextView()\nv.text = a\nv.isSelectable = false\n" * 8000),
            ("lib/a.dart", "final w = SelectionArea(child: Text(a));\n" * 8000),
            ("lib/b.dart", "@HiveType(typeId: 1)\nclass W {\n" + "@a " * 20000 + "\n}\n"),
        ):
            with self.subTest(rel):
                app = good_app()
                app[rel] = text
                start = time.monotonic()
                scan(app)
                self.assertLess(time.monotonic() - start, 10)


class PinCheckAndMoreStores(unittest.TestCase):
    """`addPanic` without `checkPins`, and secrets or flags in Java entities, SQL and WatermelonDB."""
    JAVA = "android/app/src/main/java/w/Row.java"
    KT = "android/app/src/main/kotlin/w/W.kt"

    def found(self, files, rule="storage-key"):
        app = good_app()
        app.update({rel: textwrap.dedent(text) for rel, text in files.items()})
        return [(f.line, f.severity) for f in scan(app) if f.rule == rule and f.path in files]

    def test_add_panic_without_check_pins(self):
        dart = "import 'package:duress/duress.dart';\nvoid f(Admin a) {\n  a.addPanic(pin: p, opens: d, alsoWipe: []);\n}\n"
        kt = "import io.duress.*\nfun f(a: Admin) {\n    a.addPanic(p, d, emptyList())\n}\n"
        swift = "import Duress\nfunc f(a: Admin) throws {\n  try a.addPanic(pin: p, opens: d, alsoWipe: [])\n}\n"
        chained = "import io.duress.*\nfun f(v: Vault) {\n    v.openAdmin(p)\n        .addPanic(q, d, emptyList())\n}\n"
        for rel, text, line in (("lib/a.dart", dart, 3), (self.KT, kt, 3), ("ios/Runner/A.swift", swift, 3),
                                (self.KT, chained, 4)):
            with self.subTest(text):
                self.assertEqual(self.found({rel: text}, "pin-check"), [(line, "warning")])
                # A comment, an import and a declaration of the app's own are no check.
                for idle in ("// checkPins(a, b)\n", "import io.duress.checkPins\n", "fun checkPins(a: Int) = 1\n"):
                    self.assertEqual(self.found({rel: text, "android/app/src/main/kotlin/w/I.kt": idle}, "pin-check"),
                                     [(line, "warning")], idle)
                self.assertEqual(self.found({rel: text, "lib/pins.dart": "bool ok() => checkPins(walletPins: w, "
                                             "panicPins: p).isEmpty;\n"}, "pin-check"), [])
        # Not the library's method.
        self.assertEqual(self.found({"lib/main.dart": "void f(Alarm a) { a.addPanic(p); }\n"}, "pin-check"), [])
        self.assertEqual(self.found({self.KT: "import io.duress.*\nfun addPanic(p: Int) {}\n"}, "pin-check"), [])

    def test_v2_upgrade_of_a_session(self):
        dart, kt = "import 'package:duress/duress.dart';\n", "import io.duress.*\n"
        java, swift = "import io.duress.*;\n", "import Duress\n"
        for rel, text, expected in (
            ("lib/a.dart", dart + "void f(Vault v) { v.unlock(pin: p).upgradeToV2(); }\n", True),
            ("lib/a.dart", dart + "void f(Vault v) {\n  final s = v.unlock(pin: p);\n  s.upgradeToV2();\n}\n", True),
            ("lib/a.dart", dart + "class W { Session? _open; void f() { _open!.upgradeToV2(); } }\n", True),
            (self.KT, kt + "fun f(s: Session) = s.upgradeToV2()\n", True),
            (self.KT, kt + "fun f(v: Vault) {\n    val s = try { v.unlock(p) } finally { done() }\n    s.upgradeToV2()\n}\n", True),
            (self.JAVA, java + "class W { void f(Session s) { s.upgradeToV2(); } }\n", True),
            ("ios/Runner/A.swift", swift + "func f(v: Vault) throws { try v.unlock(pin: p).upgradeToV2() }\n", True),
            # The way the guide shows, and a setup that is finished after a crash.
            ("lib/a.dart", dart + "void f(Vault v) { final a = v.create(config: c, primaryPin: p, profile: q); a.upgradeToV2(); }\n", False),
            (self.KT, kt + "fun f(v: Vault) = v.openAdmin(p).use { it.upgradeToV2() }\n", False),
            (self.KT, kt + "fun f(v: Vault) { val a = v.openAdmin(p); a.upgradeToV2() }\n", False),
            ("lib/main.dart", "void f(Db v) { v.unlock(p).upgradeToV2(); }\n", False),  # not the library
        ):
            with self.subTest(text):
                self.assertEqual([s for _, s in self.found({rel: text}, "v2-upgrade")], ["error"] if expected else [])

    def test_v2_answers_of_a_pin_change(self):
        dart, kt = "import 'package:duress/duress.dart';\n", "import io.duress.*\n"
        java, swift = "import io.duress.*;\n", "import Duress\n"
        bad, good = ["warning"], []
        for rel, text, expected in (
            ("lib/a.dart", dart + "void f(Session s) { try { s.changePin(newPin: n); }\n"
             " on PinChangeLimitDuressException { show('Too many changes'); }\n"
             " on PinInUseDuressException catch (e) { show('In use'); } }\n", bad),
            ("lib/a.dart", dart + "void f(Session s) { try { s.changePin(newPin: n); }\n"
             " on PinChangeLimitDuressException { show('Not now'); }\n"
             " on PinInUseDuressException catch (e) { show( 'Not now' ); } }\n", good),
            ("lib/a.dart", dart + "String t(Object e) => switch (e) {\n  PinInUseDuressException() => 'In use',\n"
             "  PinChangeLimitDuressException() => 'Limit',\n  _ => 'Error',\n};\n", bad),
            ("lib/a.dart", dart + "String t(Object e) => switch (e) {\n"
             "  PinInUseDuressException() || PinChangeLimitDuressException() => 'Not now',\n  _ => 'Error',\n};\n", good),
            ("lib/a.dart", dart + "String t(Object e) => e is PinChangeLimitDuressException ? 'Limit' : 'Error';\n", bad),
            (self.KT, kt + "fun t(e: DuressException) = when (e) {\n    is DuressException.PinInUse -> R.string.used\n"
             "    is DuressException.PinChangeLimit -> R.string.limit\n    else -> R.string.error\n}\n", bad),
            (self.KT, kt + "fun t(e: DuressException) = when (e) {\n    is DuressException.PinInUse,\n"
             "    is DuressException.PinChangeLimit -> R.string.not_now\n    else -> R.string.error\n}\n", good),
            (self.KT, kt + "fun f(s: Session) = try { s.changePin(n) } catch (e: DuressException.PinChangeLimit) { limit() }"
             " catch (e: DuressException.PinInUse) { used() }\n", bad),
            (self.KT, kt + "fun f(s: Session) = try { s.changePin(n) } catch (e: DuressException.PinChangeLimit) { no() }"
             " catch (e: DuressException.PinInUse) { no() }\n", good),
            (self.JAVA, java + "class W { void f(Session s) { try { s.changePin(n); }\n"
             " catch (DuressException.PinInUse | DuressException.PinChangeLimit e) { refuse(); } } }\n", good),
            ("ios/Runner/A.swift", swift + "func t(e: DuressError) -> String {\n  switch e {\n  case .PinInUse: return \"used\"\n"
             "  case .PinChangeLimit: return \"limit\"\n  default: return \"error\"\n  }\n}\n", bad),
            ("ios/Runner/A.swift", swift + "func t(e: DuressError) -> String {\n  switch e {\n"
             "  case .PinInUse, .PinChangeLimit: return \"not now\"\n  default: return \"error\"\n  }\n}\n", good),
            # The limit falls through to the general message.
            (self.KT, kt + "fun f(s: Session) = try { s.changePin(n) } catch (e: DuressException.PinInUse) { used() }"
             " catch (e: DuressException) { failed() }\n", bad),
            (self.KT, kt + "fun f(s: Session) = try { s.changePin(n) } catch (e: DuressException.PinInUse) { refused() }"
             " catch (e: DuressException) { refused() }\n", good),
            # An admin call may say that the PIN is in use; passing the error on says nothing.
            (self.KT, kt + "fun f(a: Admin) = try { a.addDecoy(n, p) } catch (e: DuressException.PinInUse) { used() }\n", good),
            (self.KT, kt + "fun f(s: Session) = try { s.changePin(n) } catch (e: DuressException.PinChangeLimit) { throw e }\n", good),
            (self.KT, kt + "fun left(n: Int) = maxSessionRotations().toInt() - n\n", bad),
            (self.KT, "import io.duress.DuressException.PinChangeLimit\nfun f() { go() }\n", good),
        ):
            with self.subTest(text):
                self.assertEqual([s for _, s in self.found({rel: text}, "v2-pin-change")], expected)

    def test_v2_rules_stay_fast(self):
        head = "import 'package:duress/duress.dart';\n"
        for text in ("on PinChangeLimitDuressException { a(); }\n" * 8000, "PinChangeLimitDuressException " * 20000,
                     "s.upgradeToV2();\n" * 3000, "PinInUseDuressException || PinChangeLimitDuressException ? " * 8000,
                     "s.changePin(a);\n" + "on PinInUseDuressException { b(); }\n" * 8000):
            with self.subTest(text[:40]):
                start = time.monotonic()
                self.found({"lib/a.dart": head + text}, "v2-pin-change")
                self.assertLess(time.monotonic() - start, 10)

    def test_java_entities(self):
        self.assertEqual(self.found({self.JAVA: """\
            @Entity(tableName = "w", indices = {@Index("address")})
            public class Row {
                public static final String PIN = "c7";
                @PrimaryKey public int id;
                @NonNull private String mnemonic;
                public String pin;
                public boolean hasPin;
                public boolean isDecoy;
                @Ignore public String seed;
                private transient String passphrase;
                public List<String> labels = new ArrayList<>();
                public String getPin() {
                    String pin = this.pin;
                    return pin;
                }
            }
            class Form { String pin; String mnemonic; boolean isDecoy; }
            """}), [(8, "error"), (5, "warning"), (6, "warning")])
        self.assertEqual(self.found({self.JAVA: "public class Row extends RealmObject {\n  private byte[] privateKey;\n}\n"}),
                         [(2, "warning")])

    def test_sql_columns(self):
        for rel, text, lines in (
            ("lib/a.dart", "final a = 'CREATE TABLE w (id INTEGER PRIMARY KEY, pin TEXT, seed TEXT)';\n", [1]),
            ("lib/a.dart", "final a = 'ALTER TABLE w ADD COLUMN mnemonic TEXT';\n", [1]),
            ("lib/a.dart", "final a = 'create table if not exists ${t.name} (address TEXT, xprv BLOB)';\n", [1]),
            (self.JAVA, 'class A { String s = "CREATE TABLE w (\\"pin\\" TEXT)"; }\n', [1]),
            ("ios/Runner/A.swift", 'let s = """\n  CREATE TABLE w (\n    id INTEGER, -- the (row\n    `seed_phrase` TEXT,\n'
                                   '    amount DECIMAL(10, 2),\n    pin INTEGER\n  )\n  """\n', [4, 6]),
            ("lib/a.dart", "final a = 'CREATE TABLE w (pin_hash TEXT, has_pin INTEGER, seed_backed_up INTEGER, pin BOOLEAN, "
                           "address TEXT, PRIMARY KEY (address))';\n", []),
            ("lib/a.dart", "final a = 'SELECT pin FROM boards';\nfinal b = 'Create table for the seed (soon)';\n", []),
        ):
            with self.subTest(text):
                self.assertEqual(self.found({rel: text}), [(n, "warning") for n in lines])

    def test_watermelon_secrets(self):
        self.assertEqual(self.found({"src/db.ts": """\
            import { Model, tableSchema } from '@nozbe/watermelondb';
            import { field, text } from '@nozbe/watermelondb/decorators';
            export const t = tableSchema({
              name: 'seed',
              columns: [
                { name: 'mnemonic', type: 'string' },
                { type: 'string', name: 'pin' },
                { name: 'passphrase', type: 'boolean' },
                { name: 'pin_hash', type: 'string' },
                { name: 'address', type: 'string' },
              ],
            });
            class W extends Model {
              @text('private_key') key!: string;
              @field('pin') locked!: boolean;
              @field('address') address!: string;
            }
            """}), [(6, "warning"), (7, "warning"), (14, "warning")])

    def test_text_view_of_another_file(self):
        base = """\
            class Base: UIViewController {
              let phraseView = UITextView()
              let closedView = UITextView()
              private let hiddenView = UITextView()
              func setUp() { closedView.isSelectable = false }
            }
            """
        use = """\
            class Backup: Base {
              func show() {
                phraseView.text = mnemonic
                self.phraseView.text = mnemonic
                phraseView.text = address
                closedView.text = mnemonic
                hiddenView.text = mnemonic
                cell.phraseView.text = mnemonic
              }
            }
            """
        files = {"ios/Runner/Base.swift": base, "ios/Runner/Backup.swift": use}
        self.assertEqual(self.found(files, "clipboard-seed"), [(3, "warning"), (4, "warning")])
        files["ios/Runner/Backup.swift"] = use.replace("class Backup: Base", "extension Base")
        self.assertEqual(self.found(files, "clipboard-seed"), [(3, "warning"), (4, "warning")])
        for other in (use.replace("Backup: Base", "Backup: UIViewController"),
                      use.replace("func show() {", "let phraseView = UILabel(); func show() {"),
                      use.replace("func show()", "func show(phraseView: UILabel)")):
            files["ios/Runner/Backup.swift"] = other
            self.assertEqual(self.found(files, "clipboard-seed"), [], other)

    def test_large_inputs_stay_fast(self):
        for rel, text in (
            ("lib/a.dart", "final a = 'CREATE TABLE w (" + "a (b, " * 3000 + ")';\n" * 1
                           + "final b = 'ALTER TABLE w ADD " + " " * 15000 + "';\n"),
            ("lib/b.dart", "final a = 'CREATE TABLE w (id TEXT, c TEXT)';\n" * 8000),
            (self.JAVA, "@Entity\nclass A {\n" + "private String a;\n" * 20000 + "@a " * 20000 + "}\n"),
            (self.KT, "@A(b) @A(b) class W\n" * 8000),
            ("ios/Runner/A.swift", "class A: B {\n" + "box.text = mnemonic\n" * 8000 + "}\n"),
        ):
            with self.subTest(rel):
                app = good_app()
                app[rel] = text
                app["ios/Runner/B.swift"] = "class B {\n  let box = UITextView()\n}\n"
                start = time.monotonic()
                scan(app)
                self.assertLess(time.monotonic() - start, 10)


class JoinedSqlRecordsAndStoryboards(unittest.TestCase):
    """SQL joined from several strings, Java records, SQLDelight files, text views of another object, storyboards."""
    JAVA = "android/app/src/main/java/w/Row.java"
    KT = "android/app/src/main/kotlin/w/W.kt"
    SQ = "shared/src/commonMain/sqldelight/w/Wallet.sq"
    BOARD = "ios/Runner/Base.lproj/Main.storyboard"
    found = PinCheckAndMoreStores.found

    def test_joined_sql(self):
        for rel, text, lines in (
            (self.JAVA, """\
                class Db {
                  static final String S = "CREATE TABLE w (" +
                      "id INTEGER PRIMARY KEY,\\n" +  // the pin
                      "pin TEXT,\\n" +
                      "address TEXT, seed TEXT)";
                }
                """, [4, 5]),
            (self.JAVA, """\
                class Db {
                  static final String COL_PIN = "c7";
                  static final String COL_2 = "mnemonic";
                  static final String COL_3 = "address";
                  static final String S = "CREATE TABLE " + TABLE + " (" +
                      COL_PIN + " TEXT, " +
                      Cols.COL_2 + " TEXT, " +
                      COL_3 + " TEXT)";
                }
                """, [6, 7]),
            (self.KT, 'val s = "ALTER TABLE w " +\n    "ADD COLUMN mnemonic TEXT"\n', [2]),
            (self.KT, 'val s = "CREATE TABLE w ($COL_PIN TEXT, ${Cols.ADDRESS} TEXT)"\n', [1]),
            ("ios/Runner/A.swift", 'let s = "CREATE TABLE w (id INTEGER, " +\n  "\\(Cols.pin) TEXT)"\n', [2]),
            ("lib/a.dart", "final s = 'CREATE TABLE w ('\n    'id INTEGER, '\n    'xprv TEXT)';\n", [3]),
            ("ios/Runner/A.m", 'NSString *s = @"CREATE TABLE w ("\n  @"pin TEXT)";\n', [2]),
            # Not one statement, not SQL, or not the secret itself.
            (self.KT, 'val s = listOf("CREATE TABLE w (id TEXT", "pin TEXT)")\n', []),
            (self.KT, 'val s = "CREATE TABLE w (id TEXT)"\nval t = "pin TEXT"\n', []),
            (self.KT, 'val s = "Create " +\n    "a pin, then a seed"\n', []),
            (self.KT, 'val s = "CREATE TABLE w (" +\n  "pin_hash TEXT, " +\n  "has_pin INTEGER, pin BOOLEAN)"\n', []),
        ):
            with self.subTest(text):
                self.assertEqual(self.found({rel: text}), [(n, "warning") for n in lines])
        # A column that names a profile, in a string after the first one.
        self.assertEqual(self.found({self.KT: 'val s = "CREATE TABLE w (" +\n    "is_decoy INTEGER)"\n'}), [(2, "error")])

    def test_java_records(self):
        self.assertEqual(self.found({self.JAVA: """\
            @Entity(tableName = "w")
            public record Row(
                @PrimaryKey int id,
                @ColumnInfo(name = "m") @NonNull String mnemonic,
                Map<String, String> labels,
                boolean pin,
                boolean isDecoy,
                byte[] privateKey) {
              static String pin = "x";
              String seed() { return mnemonic; }
            }
            record Form(String pin, String mnemonic, boolean isDecoy) {}
            """}), [(7, "error"), (4, "warning"), (8, "warning")])
        # Only Java has records.
        self.assertEqual(self.found({self.KT: "@Entity\nfun a() = record Row(val pin: String)\n"}), [])

    def test_sqldelight(self):
        text = """\
            import kotlin.Boolean;
            -- CREATE TABLE old (pin TEXT);
            CREATE TABLE wallet (
              id INTEGER NOT NULL PRIMARY KEY, -- the seed, later
              mnemonic TEXT NOT NULL,
              pin_hash TEXT,
              pin INTEGER AS Boolean,
              is_decoy INTEGER,
              address TEXT DEFAULT 'a -- b'
            );
            /* ALTER TABLE wallet ADD COLUMN pin TEXT; */
            selectDecoy:
            SELECT * FROM wallet WHERE pin = ?;
            """
        self.assertEqual(self.found({self.SQ: text}), [(8, "error"), (5, "warning")])
        self.assertEqual(self.found({self.SQ[:-2] + "sqm": "ALTER TABLE wallet ADD COLUMN pin TEXT;\n"}), [(1, "warning")])
        self.assertEqual(self.found({self.SQ: "CREATE TABLE decoy_wallet (id INTEGER);\n"}), [(1, "error")])
        # Ignore comments are SQL comments.
        for comment, left in (("-- duress-check: ignore[storage-key]", []), ("-- duress-check: ignore[log-leak]", [(2, "warning")])):
            self.assertEqual(self.found({self.SQ: f"CREATE TABLE w (\n  pin TEXT {comment}\n);\n"}), left)

    def test_text_view_of_another_object(self):
        cell = "class WordCell: UITableViewCell {\n  let phraseView = UITextView()\n  private let own = UITextView()\n}\n"
        use = """\
            class Backup: UIViewController {
              func show(cell: WordCell) {
                cell.phraseView.text = mnemonic
                cell.phraseView.text = address
                cell.own.text = mnemonic
                other.phraseView.text = mnemonic
              }
            }
            """
        rel = "ios/Runner/Backup.swift"
        cast = use.replace("(cell: WordCell) {", "() { let cell = t.dequeue(for: i) as! WordCell")
        member = use.replace("func show(cell: WordCell) {", "let cell = WordCell(); func show() {").replace(
            "    cell.phraseView.text = m", "    self.cell.phraseView.text = m")
        for text in (use, cast, member):
            with self.subTest(text):
                self.assertEqual(self.found({"ios/Runner/Cell.swift": cell, rel: text}, "clipboard-seed"), [(3, "warning")])
        closed = cell.replace("private", "func f() { phraseView.isSelectable = false }; private")
        for files in ({"ios/Runner/Cell.swift": closed, rel: use},
                      {"ios/Runner/Cell.swift": cell, rel: use.replace("cell: WordCell", "cell: OtherCell")},
                      {"ios/Runner/Cell.swift": cell.replace("UITextView", "UILabel"), rel: use}):
            self.assertEqual(self.found(files, "clipboard-seed"), [], files)

    def board(self, field="", view="", kind="Backup"):
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" targetRuntime="iOS.CocoaTouch">
<scenes><scene><objects><viewController id="c1" customClass="{kind}"><view><subviews>
{field}
{view}
</subviews></view><connections>
<outlet property="pinField" destination="f1"/>
<outlet property="phraseView" destination="v1"/>
</connections></viewController></objects></scene></scenes></document>
"""

    def test_storyboard_fields(self):
        def field(traits="", attrs='placeholder="Code"', ident="f1"):
            return f'<textField {attrs} id="{ident}"><textInputTraits key="textInputTraits" {traits}/></textField>'
        swift = "class Backup: UIViewController {\n  @IBOutlet weak var pinField: UITextField!\n%s}\n"
        for board, code, want in (
            (field(), "", [(4, "warning")]),
            (field('secureTextEntry="YES"'), "", []),
            (field(), "  func f() { pinField.isSecureTextEntry = true }\n", []),
            (field(attrs='placeholder="Recovery phrase"', ident="f2"), "", [(4, "warning")]),
            (field('autocorrectionType="no"', 'placeholder="Recovery phrase"', "f2"), "", []),
            (field(attrs='placeholder="Amount"', ident="f2"), "", []),
            (field(attrs='customClass="PinBox"'), "}\nclass PinBox: UITextField {\n  func f() { isSecureTextEntry = true }\n", []),
            (field() + "<!-- duress-check: ignore[pin-keyboard] -->", "", []),
        ):
            with self.subTest((board, code)):
                files = {self.BOARD: self.board(board), "ios/Runner/Backup.swift": swift % code}
                self.assertEqual(self.found(files, "pin-keyboard"), want)
        mac = self.board(field()).replace("iOS.CocoaTouch", "MacOSX.Cocoa")
        self.assertEqual(self.found({self.BOARD: mac}, "pin-keyboard"), [])
        self.assertEqual(self.found({self.BOARD: "<document>"}, "not-scanned"), [(1, "warning")])

    def test_storyboard_text_view(self):
        swift = """\
            class Backup: UIViewController {
              @IBOutlet weak var phraseView: UITextView!
              func show() { phraseView.text = mnemonic }
            }
            """
        for attrs, kind, want in (("", "Backup", [(3, "warning")]), ('editable="NO"', "Backup", [(3, "warning")]),
                                  ('selectable="NO"', "Backup", []), ('userInteractionEnabled="NO"', "Backup", []),
                                  ('selectable="NO"', "Other", [(3, "warning")])):
            with self.subTest((attrs, kind)):
                files = {self.BOARD: self.board(view=f'<textView {attrs} id="v1"/>', kind=kind),
                         "ios/Runner/Backup.swift": swift}
                self.assertEqual(self.found(files, "clipboard-seed"), want)
        # Two screens with the same class: one of them leaves the selection on.
        files = {self.BOARD: self.board(view='<textView selectable="NO" id="v1"/>'),
                 "ios/Runner/Second.xib": self.board(view='<textView id="v1"/>'), "ios/Runner/Backup.swift": swift}
        self.assertEqual(self.found(files, "clipboard-seed"), [(3, "warning")])

    def test_large_inputs_stay_fast(self):
        for rel, text in (
            (self.KT, 'val s = "CREATE TABLE w (" +\n' + '"a TEXT, " +\n' * 20000 + '"b TEXT)"\n'),
            (self.KT, 'val s = "CREATE TABLE w (" +\n' + 'A + B + C + "a TEXT, " +\n' * 8000 + '"b TEXT)"\n'),
            ("lib/a.dart", "final a = 'CREATE TABLE w (';\n" * 8000 + "final b = " + "'alter ' " * 8000 + ";\n"),
            (self.JAVA, "@Entity\nrecord A(" + "String a, " * 20000 + "String b) {}\n"),
            (self.SQ, "CREATE TABLE w (a TEXT);\n" * 8000 + "create " * 8000 + "/*" * 8000),
            ("ios/Runner/A.swift", "class A {\n" + "cell.box.text = mnemonic\n" * 8000 + "}\n"),
            (self.BOARD, self.board('<textField placeholder="PIN" id="f1"/>' * 8000)),
        ):
            with self.subTest(rel):
                app = good_app()
                app[rel] = text
                app["ios/Runner/B.swift"] = "class B {\n  let box = UITextView()\n}\n"
                start = time.monotonic()
                scan(app)
                self.assertLess(time.monotonic() - start, 10)


class GrownSqlModelsAndSharing(unittest.TestCase):
    """SQL from a builder, a growing variable or a joined list, elements of an array, DataStore schemas, Core Data
    models, a shared Documents folder."""
    JAVA, KT = JoinedSqlRecordsAndStoryboards.JAVA, JoinedSqlRecordsAndStoryboards.KT
    MODEL = "ios/Runner/W.xcdatamodeld/%s.xcdatamodel/contents"
    PROTO = "android/app/src/main/proto/w.proto"
    found = PinCheckAndMoreStores.found

    def test_sql_put_together_in_steps(self):
        for rel, text, lines in (
            (self.JAVA, """\
                class Db { void f() {
                  StringBuilder sb = new StringBuilder("CREATE TABLE w (");
                  sb.append("id INTEGER, ");
                  sb.append("pin TEXT, ").append(COL_SEED).append(" TEXT)");
                } }
                """, [4]),
            (self.JAVA, """\
                class Db { void f() {
                  sb.append("CREATE TABLE ").append(TABLE).append(" (id INTEGER, ")
                    .append(COL_SEED)
                    .append(" TEXT)");
                } }
                """, [3]),
            (self.KT, 'val s = buildString {\n  append("CREATE TABLE w (")\n  append("mnemonic TEXT)")\n}\n', [3]),
            (self.KT, 'var s = "CREATE TABLE w ("\ns += "id TEXT, "\ns += "pin TEXT)"\n', [3]),
            (self.JAVA, 'class D { void f() {\nString s = "CREATE TABLE w (";\ns = s + "pin TEXT)";\n} }\n', [3]),
            ("ios/Runner/A.swift", 'var s: String = "CREATE TABLE w ("\ns += "xprv TEXT)"\n', [2]),
            ("lib/a.dart", "final b = StringBuffer('CREATE TABLE w (');\nb.write('pin TEXT)');\n", [2]),
            (self.KT, 'val s = listOf(\n  "CREATE TABLE w (id TEXT",\n  "pin TEXT)"\n).joinToString()\n', [3]),
            ("src/a.js", "const s = ['CREATE TABLE w (id TEXT, ', C.SEED, 'TEXT)'].join(' ');\n", [1]),
            ("src/a.js", "const s = [\n  'CREATE TABLE w (id TEXT',\n  'pin TEXT)'].join();\n", [3]),
            ("ios/Runner/A.swift", 'let s = ["CREATE TABLE w (id TEXT,",\n  "pin TEXT)"].joined(separator: " ")\n', [2]),
            (self.JAVA, 'class D { String s = String.join(", ", "CREATE TABLE w (id TEXT",\n  "pin TEXT)"); }\n', [2]),
            # Another variable, no list that is joined, or not the secret itself.
            (self.KT, 'sb.append("CREATE TABLE w (id TEXT, ")\nlog.append("pin TEXT)")\n', []),
            (self.KT, 'var s = "CREATE TABLE w (id TEXT, "\nt += "pin TEXT)"\n', []),
            (self.KT, 'var s = "CREATE TABLE w (id TEXT, "\nval t = "pin TEXT)"\n', []),
            ("src/a.js", "const s = ['CREATE TABLE w (id TEXT, ', 'pin TEXT)'].map(run);\n", []),
            (self.KT, 'sb.append("CREATE TABLE w (").append("pin_hash TEXT, ").append("has_pin INTEGER)")\n', []),
        ):
            with self.subTest(text):
                self.assertEqual(self.found({rel: text}), [(n, "warning") for n in lines])

    def test_text_view_of_an_element(self):
        cell = "class WordCell: UITableViewCell {\n  let phraseView = UITextView()\n}\n"
        for decl, use, want in (
            ("var cells: [WordCell] = []", "cells[0].phraseView", True),
            ("var cells = [WordCell]()", "self.cells[i + 1].phraseView", True),
            ("var cells: Array<WordCell>", "cells[0].phraseView", True),
            ("var cells: [Int: WordCell] = [:]", "cells[0]?.phraseView", True),
            ("var cells: [OtherCell] = []", "cells[0].phraseView", False),
            ("var cells: [WordCell] = []", "other.cells[0].phraseView", False),
        ):
            with self.subTest((decl, use)):
                text = f"class Backup: UIViewController {{\n  {decl}\n  func show() {{ {use}.text = mnemonic }}\n}}\n"
                files = {"ios/Runner/Cell.swift": cell, "ios/Runner/Backup.swift": text}
                self.assertEqual(self.found(files, "clipboard-seed"), [(3, "warning")] if want else [])

    def test_datastore_schema(self):
        proto = """\
            syntax = "proto3";
            message Prefs {
              string theme = 1; // string pin = 9;
              optional bytes mnemonic = 2;
              bool pin = 3;
              bool is_decoy = 4;
              repeated string pin_code = 5; // duress-check: ignore[storage-key]
              enum Kind { PIN = 0; }
            }
            """
        store = "import androidx.datastore.core.Serializer\nobject S : Serializer<Prefs> {}\n"
        self.assertEqual(self.found({self.PROTO: proto, self.KT: store}), [(6, "error"), (4, "warning")])
        # A network format, or the schema of something else.
        self.assertEqual(self.found({self.PROTO: proto}), [])
        self.assertEqual(self.found({self.PROTO: proto, self.KT: store.replace("Prefs", "Other")}), [])

    def test_core_data_model(self):
        model = """\
            <?xml version="1.0" encoding="UTF-8"?>
            <model type="com.apple.IDECoreDataModeler.DataModel">
              <entity name="Wallet" representedClassName="Wallet">
                <attribute name="mnemonic" optional="YES" attributeType="String"/>
                <attribute name="pin" attributeType="Boolean"/>
                <attribute name="privateKey" transient="YES" attributeType="Binary"/>
                <attribute name="address" attributeType="String"/>
                <!-- <attribute name="seed" attributeType="String"/> -->
              </entity>
              <entity name="DecoyWallet"/>
            </model>
            """
        want = [(10, "error"), (4, "warning")]
        self.assertEqual(self.found({self.MODEL % "W": model}), want)
        # Only the version in use.
        current = '<?xml version="1.0"?><plist version="1.0"><dict><key>_XCCurrentVersionName</key>' \
                  "<string>W 2.xcdatamodel</string></dict></plist>"
        files = {self.MODEL % "W": model, self.MODEL % "W 2": "<model/>",
                 "ios/Runner/W.xcdatamodeld/.xccurrentversion": current}
        self.assertEqual(self.found(files), [])
        files[self.MODEL % "W 2"] = model
        self.assertEqual(self.found(files), want)
        files["ios/Runner/W.xcdatamodeld/.xccurrentversion"] = "<plist"
        self.assertEqual(self.found(files), sorted(want * 2, key=lambda f: f[1]))

    def test_shared_documents(self):
        def plist(key, value="<true/>"):
            return f'<?xml version="1.0"?>\n<plist version="1.0"><dict>\n<key>{key}</key>{value}\n</dict></plist>\n'
        rel, main = "ios/Runner/Info.plist", "lib/main.dart"
        shared = {main: GOOD_DART.replace("getApplicationSupport", "getApplicationDocuments")}

        def found(files, rule):
            app = {**good_app(), **files}
            return [(f.line, f.severity) for f in scan(app) if f.rule == rule and f.path in files and f.path != main]
        for text, want in ((plist("UIFileSharingEnabled"), [(3, "warning")]),
                           (plist("LSSupportsOpeningDocumentsInPlace"), [(3, "warning")]),
                           (plist("UIFileSharingEnabled", "<false/>"), []), (plist("UILaunchStoryboardName"), [])):
            with self.subTest(text):
                self.assertEqual(found({rel: text, **shared}, "ios-backup"), want)
        self.assertEqual(found({rel: "<plist", **shared}, "not-scanned"), [(None, "warning")])
        # The vault is in Application Support.
        self.assertEqual(found({rel: plist("UIFileSharingEnabled")}, "ios-backup"), [])
        pbx = "ios/Runner.xcodeproj/project.pbxproj"
        text = PBXPROJ + "\nINFOPLIST_KEY_UIFileSharingEnabled = YES;\n"
        self.assertEqual([s for _, s in found({pbx: text, **shared}, "ios-backup")], ["warning"])

    def test_large_inputs_stay_fast(self):
        for rel, text in (
            (self.KT, 'sb.append("CREATE TABLE w (")\n' + 'sb.append("a TEXT, ")\n' * 20000),
            (self.KT, 'val s = "CREATE TABLE w ("' + (" " * 290 + '"a"') * 5000),
            ("src/a.js", "const s = ['CREATE TABLE w (', " + "A, 'a TEXT, ', " * 20000 + "'b TEXT)'].join('');\n"),
            ("src/a.js", "['CREATE TABLE w (a TEXT)'].join();\n" * 8000),
            ("ios/Runner/A.swift", "class A {\n" + "cells[0].box.text = mnemonic\n" * 8000 + "}\n"),
            (self.MODEL % "W", '<attribute name="a"' * 20000),
            (self.PROTO, "message Prefs {" + "string a = 1;" * 20000 + "map<" * 8000),
        ):
            with self.subTest(rel):
                app = good_app()
                app[rel] = text
                app["ios/Runner/B.swift"] = "class B {\n  let box = UITextView()\n}\n"
                app["android/app/src/main/kotlin/w/S.kt"] = "import androidx.datastore.core.Serializer\nobject S : Serializer<Prefs>\n"
                start = time.monotonic()
                scan(app)
                self.assertLess(time.monotonic() - start, 10)


class BranchesImportsAndBuildFiles(unittest.TestCase):
    """SQL with a condition or a loop between its pieces, imported protobuf messages, Gradle files, file protection."""
    JAVA, KT = JoinedSqlRecordsAndStoryboards.JAVA, JoinedSqlRecordsAndStoryboards.KT
    PROTO = "android/app/src/main/proto/%s.proto"
    GRADLE = "android/app/build.gradle"
    MANIFEST = "android/app/src/main/AndroidManifest.xml"
    STORE = "import androidx.datastore.core.Serializer\nobject S : Serializer<Prefs> {}\n"
    found = PinCheckAndMoreStores.found

    def test_sql_around_other_code(self):
        for rel, text, lines in (
            (self.JAVA, """\
                class Db { void f(boolean x) {
                  StringBuilder sb = new StringBuilder("CREATE TABLE w (id TEXT, ");
                  if (x) {
                    sb.append("pin TEXT, ");
                  } else {
                    sb.append(COL_SEED).append(" TEXT, ");
                  }
                  log("mnemonic");
                  sb.append("address TEXT)");
                  sb.append("xprv TEXT");
                } }
                """, [4, 6]),
            (self.JAVA, """\
                class Db { void f() {
                  sb.append("CREATE TABLE w (id TEXT, ");
                  for (String c : names) sb.append(c).append(" TEXT, ");
                  sb.append(COL_PIN);
                  sb.append(" TEXT)");
                } }
                """, [4]),
            (self.KT, 'fun f() {\n  var s = "CREATE TABLE w (id TEXT, "\n  if (x) s += "pin TEXT, "\n  s += "a TEXT)"\n}\n', [3]),
            (self.KT, 'val s = buildString {\n  append("CREATE TABLE w (id TEXT, ")\n  if (x) {\n    append("seed TEXT")\n  }\n  append(")")\n}\n', [4]),
            ("lib/a.dart", "void f() {\n  final b = StringBuffer('CREATE TABLE w (id TEXT, ');\n  if (x) b.write('pin TEXT, ');\n  b.write('a TEXT)');\n}\n", [3]),
            # A new value, another variable, another function, a finished statement, prose.
            (self.KT, 'fun f() {\n  var s = "CREATE TABLE w (id TEXT, "\n  run(s)\n  s = "x"\n  s += "pin TEXT)"\n}\n', []),
            (self.KT, 'fun f() {\n  var s = "CREATE TABLE w (id TEXT, "\n  if (x) t += "pin TEXT)"\n}\n', []),
            (self.KT, 'fun f() {\n  var s = "CREATE TABLE w (id TEXT, "\n}\nfun g() {\n  s += "pin TEXT)"\n}\n', []),
            (self.KT, 'fun f() {\n  var s = "CREATE TABLE w (id TEXT)"\n  if (x) s += "pin TEXT)"\n}\n', []),
            (self.KT, 'fun f() {\n  var s = "Create a wallet"\n  if (x) s += ", pin TEXT)"\n}\n', []),
        ):
            with self.subTest(text):
                self.assertEqual(self.found({rel: text}), [(n, "warning") for n in lines])

    def test_imported_messages(self):
        prefs = 'import "proto/keys.proto";\nmessage Prefs {\n  w.Keys keys = 1;\n  map<string, Row> rows = 2;\n}\n' \
                "message Request {\n  string pin = 1;\n}\n"
        keys = "message Keys {\n  string mnemonic = 1;\n  Keys next = 2;\n}\nmessage Row { string a = 1; }\n" \
               "message Reply {\n  string seed = 1;\n}\n"
        files = {self.PROTO % "prefs": prefs, self.PROTO % "keys": keys, self.KT: self.STORE}
        self.assertEqual(self.found(files), [(2, "warning")])
        self.assertEqual(self.found({**files, self.PROTO % "prefs": prefs.replace("keys.proto", "other.proto")}), [])
        self.assertEqual(self.found({**files, self.KT: "class A\n"}), [])

    def test_backup_placeholder(self):
        manifest = GOOD_MANIFEST.replace('allowBackup="false"', 'allowBackup="${backup}"').replace(
            ' android:dataExtractionRules="@xml/extraction"', "")
        plain = GOOD_MANIFEST.replace(' android:dataExtractionRules="@xml/extraction"', "")

        def backup(gradle, name="build.gradle", text=manifest):
            app = {**good_app(), self.MANIFEST: text, f"android/app/{name}": gradle}
            return [(f.severity, f.message) for f in scan(app) if f.rule == "android-backup"]
        off = backup("", text=plain)
        for name, gradle in (
            ("build.gradle", 'android { defaultConfig { manifestPlaceholders = [backup: "false", b: "x"] } }'),
            ("build.gradle", 'manifestPlaceholders = [backup: false]\nbuildTypes { debug { manifestPlaceholders = [backup: true] } }'),
            ("build.gradle.kts", 'manifestPlaceholders["backup"] = "false"\n'
                                 'getByName("debug") { manifestPlaceholders["backup"] = "true" }'),
            ("build.gradle.kts", 'manifestPlaceholders += mapOf("backup" to "false")'),
        ):
            with self.subTest(gradle):
                self.assertEqual(backup(gradle, name), off)
        for gradle in ("", 'manifestPlaceholders = [backup: "true"]', "// manifestPlaceholders = [backup: false]",
                       'manifestPlaceholders = [backup: "false"]\nrelease { manifestPlaceholders = [backup: "true"] }'):
            with self.subTest(gradle):
                self.assertNotEqual(backup(gradle), off)

    def test_secrets_in_the_build(self):
        gradle = """\
            android {
              defaultConfig {
                buildConfigField "String", "DEVICE_SECRET", "\\"00ff\\""
                buildConfigField("String", "LAPP_URL", quote("https://a.b"))
                resValue "string", "test_mnemonic", "abandon about"
                buildConfigField "boolean", "HAS_PIN", "true"
                buildConfigField "int", "PIN", "6"
                // buildConfigField "String", "DEVICE_SECRET", "x"
              }
              buildTypes { debug { buildConfigField "String", "DEVICE_SECRET", "x" } }
            }
            """
        self.assertEqual(self.found({self.GRADLE: gradle}, "device-secret"), [(3, "error")])
        self.assertEqual(self.found({self.GRADLE: gradle}), [(5, "warning")])
        kts = 'android {\n  buildConfigField("String", "deviceSecret", "\\"00ff\\"")\n}\n'
        self.assertEqual(self.found({self.GRADLE + ".kts": kts}, "device-secret"), [(2, "error")])
        quiet = gradle.replace('"\\"00ff\\""', '"x" // duress-check: ignore[device-secret]')
        self.assertEqual(self.found({self.GRADLE: quiet}, "device-secret"), [])
        # A build file alone is no app.
        self.assertTrue(self.alone({"build.gradle": "a"}))

    @staticmethod
    def alone(files):
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            scanner = dc.Scanner(d)
            scanner.discover()
            return scanner.nothing_found()

    def test_file_protection(self):
        def rights(value):
            return '<?xml version="1.0"?>\n<plist version="1.0"><dict>\n<key>com.apple.developer.default-data-protection</key>' \
                   f"<string>{value}</string>\n</dict></plist>\n"
        rel = "ios/Runner/Runner.entitlements"
        self.assertEqual(self.found({rel: rights("NSFileProtectionNone")}, "ios-protection"), [(3, "warning")])
        self.assertEqual(self.found({rel: rights("NSFileProtectionComplete")}, "ios-protection"), [])
        self.assertEqual(self.found({rel: "<plist"}, "not-scanned"), [(None, "warning")])
        swift = """\
            func f() {
              try d.write(to: url, options: .noFileProtection)
              try m.setAttributes([.protectionKey: FileProtectionType.none], ofItemAtPath: p)
              try m.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: p)
              if kind == FileProtectionType.none { warn() }
            }
            """
        self.assertEqual(self.found({"ios/Runner/A.swift": swift}, "ios-protection"), [(2, "warning"), (3, "warning")])

    def test_large_inputs_stay_fast(self):
        for rel, text in (
            (self.KT, "fun f() {\n" + 'var s = "CREATE TABLE w ("\nif (x) s += "a TEXT, "\n' * 8000 + "}\n"),
            (self.KT, 'fun f() {\nvar s = "CREATE TABLE w ("\n' + 'if (x) s += "a TEXT, "\n' * 20000 + "}\n"),
            (self.KT, "fun f() {\n" + 'sb.append("CREATE TABLE w (")\nif (x) y()\n' * 8000 + "}\n"),
            (self.PROTO % "w", "message Prefs {" * 8000 + "Prefs a = 1;" * 8000),
            (self.PROTO % "w", "message Prefs {" + "".join(f"M{i} a = 1; message M{i} {{ Prefs b = 1; }}" for i in range(4000)) + "}"),
            (self.GRADLE, "debug {" * 8000 + 'resValue "string", "a", "b"\n' * 8000),
        ):
            with self.subTest(text[:60]):
                app = good_app()
                app[rel] = text
                app["android/app/src/main/kotlin/w/S.kt"] = self.STORE
                start = time.monotonic()
                scan(app)
                self.assertLess(time.monotonic() - start, 10)


if __name__ == "__main__":
    unittest.main()
