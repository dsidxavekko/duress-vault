// Duress demo: one PIN screen, three PINs.
//   real PIN   -> the real wallet
//   duress PIN -> a decoy wallet that looks exactly the same
//   panic PIN  -> the same decoy, and the real wallet is silently wiped
//
// DEMO ONLY: "wallets" here are a name and a made-up balance; no keys, no network.
//
// The vault is bound to this phone with a device secret from the platform (Android Keystore / iOS Secure
// Enclave, see MainActivity.kt and AppDelegate.swift, docs/INTEGRATION.md §1): a copied vault file cannot be
// opened, or brute-forced, anywhere else.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:duress/duress.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider/path_provider.dart';

import 'setup_files.dart';

void main() => runApp(const DemoApp());

class WalletView {
  final String name;
  final String balance;
  const WalletView(this.name, this.balance);
}

Uint8List _bytes(String s) => Uint8List.fromList(utf8.encode(s));

/// Overwrites byte arrays once the vault has its own copies (docs/INTEGRATION.md §2). The `String`s the text fields
/// hold cannot be wiped; a wallet should keep a PIN as bytes from the keypad on.
void _wipe(List<Uint8List> arrays) {
  for (final a in arrays) {
    a.fillRange(0, a.length, 0);
  }
}

Profile _profile(String name, String balance) => Profile(
  secret: _bytes('demo-secret:$name'),
  settings: _bytes(jsonEncode({'name': name, 'balance': balance})),
);

/// Neutral file name: nothing in it hints at duress or at the number of profiles.
///
/// The vault lives in a directory of its own that never leaves the device: a backup restored after a panic would
/// bring the real profile back (docs/INTEGRATION.md §4). The library replaces the file by rename on every write, so
/// a backup flag on the file itself would be lost after the first unlock; the directory is excluded instead (iOS:
/// isExcludedFromBackup via the platform channel; Android: res/xml/data_extraction_rules.xml and
/// allowBackup="false"). It also holds the library's `.tmp` and `.lock` files.
Future<String> vaultPath() async {
  final dir = Directory('${(await getApplicationSupportDirectory()).path}/s');
  if (!dir.existsSync()) dir.createSync(recursive: true);
  if (Platform.isIOS) {
    await _device.invokeMethod<void>('excludeFromBackup', dir.path);
  }
  return '${dir.path}/c7';
}

/// Deletes the demo vault and then the device key (used by the integration test and the "reset demo" action).
///
/// The key goes last, once no file sealed to it is left: without it every older copy of the vault, in flash memory or
/// in an image taken earlier, stays closed for good. A failure in between leaves an unused key, never a vault without
/// its key. The empty lock file stays: deleting it could give two holders the same lock.
Future<void> resetDemo() async {
  final path = await vaultPath();
  final files = SetupFiles(path)..discardDraft();
  // Waits for a running operation and also removes a temporary file left by an interrupted write. Needs no secret.
  // duress-check: ignore[device-secret]
  final vault = Vault.withFile(path: path, config: VaultConfig());
  try {
    vault.delete();
  } finally {
    vault.dispose();
  }
  if (files.state != SetupState.empty) {
    throw const FileSystemException('vault files are still there');
  }
  await _device.invokeMethod<void>('deleteDeviceSecret');
}

const _device = MethodChannel('duress/device');

/// The platform's error code for "a vault exists, but its key is gone". Every other error may pass, so it says "try again" and
/// must never lead to a new key or to deleting the vault.
const deviceSecretMissing = 'device_secret_missing';

/// The platform's error code for "the vault was made with an earlier device-secret recipe" (iOS). No PIN opens it, so the
/// app says so before it asks for one. That is the same for every profile and says nothing about decoys.
const deviceSecretOutdated = 'device_secret_outdated';

/// The codes above: the vault stays closed whatever PIN is typed.
const _vaultClosed = {deviceSecretMissing, deviceSecretOutdated};

/// 32 bytes from the platform's hardware-backed key store; the same for every profile.
///
/// The platform gets the path of the vault file and generates a key only while that file does not exist: a new key
/// over an existing vault closes it forever.
///
/// Returns a copy the caller owns and can wipe: the bytes the platform channel delivers may be a read-only view of
/// the message, which the Dart runtime frees on its own.
Future<Uint8List> deviceSecret(String vaultFile) async {
  final secret = await _device.invokeMethod<Uint8List>(
    'deviceSecret',
    vaultFile,
  );
  if (secret == null || secret.length != 32) {
    throw StateError('device secret unavailable');
  }
  return Uint8List.fromList(secret);
}

// Vault work (Argon2id, 64 MiB) runs in a background isolate so the UI never freezes; only plain data
// crosses the isolate boundary.
//
// The device secret is fetched for each operation and never kept in widget state: the main isolate wipes its copy
// once the work is done, and the background isolate wipes the copy it received. The isolate also disposes of the
// Vault, which holds keys derived from the secret: a finaliser may never run once the isolate has ended. The copy in the message between the
// isolates is the Dart runtime's and cannot be wiped (docs/INTEGRATION.md §2).

/// Runs [work] with a freshly fetched device secret and wipes this isolate's copy afterwards.
Future<T> _withSecret<T>(
  String path,
  Future<T> Function(Uint8List secret) work,
) async {
  final secret = await deviceSecret(path);
  try {
    return await work(secret);
  } finally {
    _wipe([secret]);
  }
}

Future<void> _setup(String path, Map<String, String> v) => _withSecret(
  path,
  (secret) => Isolate.run(() {
    final realPin = _bytes(v['realPin']!);
    final decoyPin = _bytes(v['decoyPin']!);
    final panicPin = _bytes(v['panicPin']!);
    final real = _profile(v['realName']!, v['realBalance']!);
    final fake = _profile(v['decoyName']!, v['decoyBalance']!);
    try {
      final limit = maxProfileDataLen();
      for (final profile in [real, fake]) {
        if (profile.secret.length + profile.settings.length > limit) {
          throw ArgumentError('Wallet name or balance is too long.');
        }
      }
      // The library creates the lock file on first use. Let it do so under the final name now: otherwise the file would
      // appear with the first unlock and show that the wallet has been opened since setup.
      final published = Vault.withFile(
        path: path,
        config: VaultConfig(deviceSecret: secret),
      );
      try {
        published.isInitialized();
      } finally {
        published.dispose();
      }
      SetupFiles(path).create((draft) {
        final vault = Vault.withFile(
          path: draft,
          config: VaultConfig(deviceSecret: secret),
        );
        try {
          final admin = vault.create(
            config: CreateConfig(kdf: KdfConfig()),
            primaryPin: realPin,
            profile: real,
          );
          try {
            final decoy = admin.addDecoy(pin: decoyPin, profile: fake);
            // DEMO ONLY: a wallet must not add a panic PIN here. It is off by default and is added only after a
            // legal warning and a check of some words of the real recovery phrase: this PIN destroys the real
            // profile, and without a backup the money is gone (docs/INTEGRATION.md §6).
            admin.addPanic(pin: panicPin, opens: decoy, alsoWipe: []);
          } finally {
            admin.wipe(); // wipe the real profile and the directory on the Rust side now, not at finalisation
            admin.dispose();
          }
        } finally {
          vault.dispose();
        }
      });
    } finally {
      _wipe([
        secret,
        realPin,
        decoyPin,
        panicPin,
        real.secret,
        real.settings,
        fake.secret,
        fake.settings,
      ]);
    }
  }),
);

class UnlockOutcome {
  final WalletView? wallet; // null: wrong PIN
  final bool unreadable; // the file cannot be opened on this device (other device secret, or damaged)
  final bool
  newer; // a newer version of the app wrote the file; nothing is damaged
  const UnlockOutcome(
    this.wallet, {
    this.unreadable = false,
    this.newer = false,
  });
}

/// Opens whichever profile the PIN belongs to. Never says which kind of profile was opened.
Future<UnlockOutcome> _unlock(String path, String pin) => _withSecret(
  path,
  (secret) => Isolate.run(() {
    final pinBytes = _bytes(pin);
    Vault? vault;
    try {
      vault = Vault.withFile(
        path: path,
        config: VaultConfig(deviceSecret: secret),
      );
      final session = vault.unlock(pin: pinBytes);
      final Profile p;
      try {
        p = session.profile();
      } finally {
        session.wipe(); // the demo keeps only what it shows, so the session is not needed any longer
        session.dispose();
      }
      try {
        final s = jsonDecode(utf8.decode(p.settings)) as Map<String, dynamic>;
        return UnlockOutcome(
          WalletView(s['name'] as String, s['balance'] as String),
        );
      } finally {
        _wipe([p.secret, p.settings]);
      }
    } on InvalidPinDuressException {
      return const UnlockOutcome(null);
    } on CorruptDuressException {
      return const UnlockOutcome(null, unreadable: true);
    } on UnsupportedVersionDuressException {
      return const UnlockOutcome(null, newer: true);
    } finally {
      vault?.dispose();
      _wipe([secret, pinBytes]);
    }
  }),
);

class DemoApp extends StatelessWidget {
  const DemoApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Duress demo',
    theme: ThemeData(colorSchemeSeed: Colors.indigo, useMaterial3: true),
    home: const Root(),
  );
}

class Root extends StatefulWidget {
  const Root({super.key});

  @override
  State<Root> createState() => _RootState();
}

/// An open wallet, or a PIN typed halfway, is locked after this time without a touch.
const idleLock = Duration(minutes: 2);

/// The lock rule, the same for every profile and never dependent on which one is open: the wallet locks when the app
/// leaves the screen and after [idleLock]. Whoever opens the app next has to enter a PIN.
class _RootState extends State<Root> {
  String? _path;
  SetupState? _setupState;
  String? _loadError;
  bool _unreadable = false;
  String? _keyError; // one of [_vaultClosed]
  WalletView? _open;
  int _locks = 0; // counts every lock, so that an unlock knows whether the app was locked while it ran
  Timer? _idle;
  late final AppLifecycleListener _lifecycle;
  bool _working = false; // an unlock, a setup or a reset is running
  int _loads = 0; // counts loads and resets: a load publishes only while its number is still the last one

  /// Runs unlock, setup and reset one at a time: a reset must never delete the files while another one reads or writes
  /// them.
  Future<T> _exclusive<T>(Future<T> Function() work) async {
    if (_working) throw StateError('another action is in progress');
    _working = true;
    try {
      return await work();
    } finally {
      _working = false;
    }
  }

  /// Closes the wallet, menus and dialogs, and clears what was typed. An unlock that is still running finishes (a panic
  /// must not be cut short), but its result is dropped.
  void _lock() {
    _idle?.cancel();
    if (!mounted) return;
    Navigator.of(context).popUntil((route) => route.isFirst);
    setState(() {
      _locks++;
      _open = null;
      _unreadable = false;
    });
  }

  /// Hidden, not inactive: a system dialog, the notification shade or a look at the app switcher makes the app
  /// inactive while its owner still holds the phone, and the platform covers the picture (FLAG_SECURE, the blur on
  /// iOS). Every way out of the app goes through hidden.
  void _onHide() {
    _lock();
    // No ordinary frame is drawn while the app is hidden. Draw the lock screen now, so that the old picture is not
    // what the app shows first when it comes back.
    SchedulerBinding.instance.scheduleForcedFrame();
  }

  void _restartIdle() {
    _idle?.cancel();
    _idle = Timer(idleLock, () {
      if (_setupState == SetupState.ready) _lock();
    });
  }

  /// Deletes the demo vault, then shows the screen that matches the files left behind.
  Future<void> _reset() async {
    if (_working) return;
    try {
      await _exclusive(() async {
        _loads++; // what a load that is still running has read is about to be deleted
        try {
          await resetDemo();
        } finally {
          if (mounted) {
            setState(() {
              _unreadable = false;
              _keyError = null;
              _setupState = SetupFiles(_path!).state;
            });
          }
        }
      });
    } catch (e) {
      if (mounted) setState(() => _loadError = 'Could not reset the demo: $e');
    }
  }

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(onHide: _onHide);
    _load();
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _idle?.cancel();
    super.dispose();
  }

  /// Reads the files and checks the device key. Only the latest load publishes, and none that a reset has overtaken.
  Future<void> _load() async {
    // A reset shows the new state itself. A load beside it would read files that are being deleted.
    if (_working) return;
    final load = ++_loads;
    // Only on a retry: setState is not allowed while initState runs.
    if (_loadError != null) setState(() => _loadError = null);
    try {
      final path = await vaultPath();
      // The files first: an unfinished setup is sealed to the key as well, so ask for no key while one is there.
      final state = SetupFiles(path).state;
      String? keyError;
      if (state != SetupState.interrupted) {
        try {
          // Only checks that the platform can provide the secret; each vault operation fetches its own copy.
          _wipe([await deviceSecret(path)]);
        } on PlatformException catch (e) {
          if (!_vaultClosed.contains(e.code)) rethrow;
          keyError = e.code;
        }
      }
      if (!mounted || load != _loads) return;
      setState(() {
        _path = path;
        _setupState = state;
        _keyError = keyError;
      });
    } catch (e) {
      // Without the device secret the vault cannot be opened or created: say so instead of spinning forever. The
      // error may pass, so nothing is deleted and no reset is offered.
      if (mounted && load == _loads) {
        setState(
          () => _loadError =
              'Could not get the device secret. Nothing was changed. Try again, or restart the phone.\n$e',
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) => Listener(
    behavior: HitTestBehavior.translucent,
    onPointerDown: (_) => _restartIdle(),
    child: _screen(),
  );

  Widget _screen() {
    if (_loadError != null) {
      return Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(_loadError!, textAlign: TextAlign.center),
                const SizedBox(height: 16),
                FilledButton(
                  key: const Key('retry'),
                  onPressed: _load,
                  child: const Text('Try again'),
                ),
              ],
            ),
          ),
        ),
      );
    }
    if (_setupState == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_setupState == SetupState.interrupted) {
      return Scaffold(
        body: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Demo setup was interrupted.'),
              OutlinedButton(
                onPressed: () async {
                  try {
                    SetupFiles(_path!).discardDraft();
                    await _load();
                  } on FileSystemException {
                    if (!mounted) return;
                    setState(() {
                      _loadError = 'Could not discard unfinished setup.';
                    });
                  }
                },
                child: const Text('Discard unfinished setup'),
              ),
            ],
          ),
        ),
      );
    }
    if (_keyError != null) {
      return UnreadableScreen(
        keyError: _keyError,
        onRetry: _load,
        onReset: _reset,
      );
    }
    if (_setupState == SetupState.empty) {
      return SetupScreen(
        locks: _locks,
        onCreate: (values) => _exclusive(() async {
          try {
            await _setup(_path!, values);
          } finally {
            if (mounted) {
              setState(() => _setupState = SetupFiles(_path!).state);
            }
          }
        }),
      );
    }
    if (_open != null) {
      return WalletScreen(wallet: _open!, onLock: _lock);
    }
    if (_unreadable) {
      return UnreadableScreen(
        onRetry: () => setState(() => _unreadable = false),
        onReset: _reset,
      );
    }
    return LockScreen(
      locks: _locks,
      onUnlock: (pin) => _exclusive(() async {
        final locks = _locks;
        final UnlockOutcome r;
        try {
          r = await _unlock(_path!, pin);
        } on PlatformException catch (e) {
          if (!_vaultClosed.contains(e.code)) rethrow;
          if (mounted && locks == _locks) setState(() => _keyError = e.code);
          return false;
        }
        // Locked while the check ran: drop the result, whatever it was.
        if (mounted && locks == _locks) {
          _restartIdle();
          setState(() {
            _open = r.wallet;
            _unreadable = r.unreadable;
            if (r.newer) {
              _loadError = 'A newer version of this app wrote this vault. Update the app. Nothing has been deleted.';
            }
          });
        }
        return r.wallet != null;
      }),
      onReset: _reset,
    );
  }
}

/// Turns off everything that could keep typed text outside the app: autofill, suggestions and the keyboard's learned
/// words (docs/INTEGRATION.md §3). Used for PINs and for the text of a profile, because a learned wallet name could be
/// suggested later in the decoy. [password] also tells the keyboard and the system that a numeric field is a secret;
/// `obscureText` alone does not.
TextField _privateField({
  required Key key,
  required TextEditingController controller,
  required String label,
  required bool pin,
  FocusNode? focusNode,
  bool readOnly = false,
  TextAlign textAlign = TextAlign.start,
  ValueChanged<String>? onChanged,
  ValueChanged<String>? onSubmitted,
}) => TextField(
  key: key,
  controller: controller,
  focusNode: focusNode,
  readOnly: readOnly,
  obscureText: pin,
  keyboardType: pin
      ? const TextInputType.numberWithOptions(password: true)
      : TextInputType.text,
  autofillHints: null,
  enableSuggestions: false,
  autocorrect: false,
  enableIMEPersonalizedLearning: false,
  textAlign: textAlign,
  onChanged: onChanged,
  onSubmitted: onSubmitted,
  decoration: InputDecoration(
    labelText: label,
    border: const OutlineInputBorder(),
  ),
);

/// A new, empty controller in place of [old]. Clearing the text is not enough: the field keeps an undo history, and an
/// undo (a shake on iOS, Ctrl+Z on a keyboard) would bring the PIN back. The field that shows the controller must be
/// built under `ObjectKey(controller)`, so that it starts again without a history.
TextEditingController _replace(TextEditingController old) {
  // The old field still listens until the next frame has removed it.
  WidgetsBinding.instance.addPostFrameCallback((_) => old.dispose());
  return TextEditingController();
}

class SetupScreen extends StatefulWidget {
  final Future<void> Function(Map<String, String>) onCreate;

  /// Changes when the app is locked: the form is emptied then, because it holds every PIN.
  final int locks;
  const SetupScreen({super.key, required this.onCreate, this.locks = 0});

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

class _SetupScreenState extends State<SetupScreen> {
  final _c = {
    for (final k in [
      'realPin',
      'realPinRepeat',
      'realName',
      'realBalance',
      'decoyPin',
      'decoyPinRepeat',
      'decoyName',
      'decoyBalance',
      'panicPin',
      'panicPinRepeat',
    ])
      k: TextEditingController(),
  };
  bool _busy = false;
  String? _error;

  @override
  void didUpdateWidget(SetupScreen old) {
    super.didUpdateWidget(old);
    // Values that are being saved are not affected: they were read when "Create vault" was tapped.
    if (old.locks != widget.locks) _c.updateAll((_, c) => _replace(c));
  }

  @override
  void dispose() {
    for (final c in _c.values) {
      c.dispose();
    }
    super.dispose();
  }

  Widget _field(String key, String label, {bool pin = false}) => Padding(
    key: ObjectKey(_c[key]),
    padding: const EdgeInsets.only(bottom: 12),
    child: _privateField(
      key: Key(key),
      controller: _c[key]!,
      label: label,
      pin: pin,
      // Frozen while the vault is being created: the values on screen are the ones being saved. Read-only rather
      // than disabled: on Android a field that is disabled and enabled again loses its input connection, and the
      // next text sent to it after a failed attempt is dropped.
      readOnly: _busy,
    ),
  );

  /// Every new PIN is typed twice: a hidden typing error in a panic PIN could never be found by trying it.
  List<Widget> _newPin(String key, String label) => [
    _field(key, label, pin: true),
    _field('${key}Repeat', 'Repeat $label', pin: true),
  ];

  Future<void> _submit() async {
    if (_busy) return;
    const pinKeys = ['realPin', 'decoyPin', 'panicPin'];
    final repeats = [for (final k in pinKeys) _c['${k}Repeat']!.text];
    // PINs are used exactly as typed (the lock screen does not trim either); other fields are trimmed.
    final v = {
      for (final e in _c.entries)
        if (!e.key.endsWith('Repeat'))
          e.key: pinKeys.contains(e.key) ? e.value.text : e.value.text.trim(),
    };
    final pins = [for (final k in pinKeys) v[k]!];
    if ([...v.values, ...repeats].any((s) => s.isEmpty)) {
      return setState(() => _error = 'Fill in every field');
    }
    if (pins.any((p) => p.contains(RegExp(r'\s')))) {
      return setState(() => _error = 'PINs must not contain spaces');
    }
    if (pins.any((p) => p.contains(RegExp(r'\D')))) {
      return setState(() => _error = 'PINs must contain digits only');
    }
    // The library's rules (docs/INTEGRATION.md §3). It does not apply them itself: `create` takes any PIN.
    final problems = checkPins(
      walletPins: [for (final p in pins.take(2)) utf8.encode(p)],
      panicPins: [utf8.encode(pins[2])],
    );
    bool breaks(PinRule rule) => problems.any((p) => p.rule == rule);
    // At least 6 digits: online guessing through the app costs ≥ 750 ms per try (docs/SPEC.md §10.2).
    if (breaks(PinRule.tooShort)) {
      return setState(() => _error = 'PINs must have at least 6 digits');
    }
    if (breaks(PinRule.repeated)) {
      return setState(() => _error = 'The three PINs must differ');
    }
    for (var i = 0; i < pins.length; i++) {
      if (pins[i] != repeats[i]) {
        return setState(
          () => _error =
              'The ${const ['Real', 'Duress', 'Panic'][i]} PIN and its repeat are not the same',
        );
      }
    }
    // Mistyping the real or the duress PIN must not wipe the real wallet.
    if (breaks(PinRule.panicTooClose) || breaks(PinRule.panicPrefix)) {
      return setState(
        () => _error =
            'The panic PIN is too close to another PIN: a typing error could wipe the real wallet. '
            'Change at least 3 digits, and do not begin one PIN with the other',
      );
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onCreate(v);
    } catch (e) {
      // On success this screen is replaced; on failure let the user see why and try again.
      if (mounted) {
        setState(() {
          _busy = false;
          _error = 'Could not create the vault: $e';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Set up demo vault')),
    body: SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('Real wallet', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 8),
          ..._newPin('realPin', 'Real PIN'),
          _field('realName', 'Wallet name'),
          _field('realBalance', 'Balance'),
          Text(
            'Decoy wallet (duress PIN)',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          ..._newPin('decoyPin', 'Duress PIN'),
          _field('decoyName', 'Wallet name'),
          _field('decoyBalance', 'Balance'),
          Text(
            'Panic PIN: opens the decoy and wipes the real wallet',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          ..._newPin('panicPin', 'Panic PIN'),
          if (_error != null)
            Text(
              _error!,
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          const SizedBox(height: 8),
          FilledButton(
            key: const Key('create'),
            onPressed: _busy ? null : _submit,
            child: _busy ? const Text('Creating…') : const Text('Create vault'),
          ),
        ],
      ),
    ),
  );
}

/// Asks before a reset. The same words everywhere: they say nothing about the profiles.
Future<bool> confirmReset(BuildContext context) async =>
    await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Reset demo?'),
        content: const Text(
          'Every wallet in this app is deleted, together with the key that opens its file. '
          'This cannot be undone.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          TextButton(
            key: const Key('confirmReset'),
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Delete everything'),
          ),
        ],
      ),
    ) ??
    false;

class LockScreen extends StatefulWidget {
  final Future<bool> Function(String pin) onUnlock;
  final Future<void> Function() onReset;

  /// Changes when the app is locked: a PIN typed halfway is cleared then, and the result of an unlock that is still
  /// running is not shown.
  final int locks;
  const LockScreen({
    super.key,
    required this.onUnlock,
    required this.onReset,
    this.locks = 0,
  });

  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  var _pin = TextEditingController();
  final _focus = FocusNode();
  bool _busy = false; // an unlock or a reset is running
  bool _wrong = false;
  bool _failed = false; // the check itself failed (storage or platform), which says nothing about the PIN

  @override
  void didUpdateWidget(LockScreen old) {
    super.didUpdateWidget(old);
    if (old.locks != widget.locks) {
      _pin = _replace(_pin);
      _wrong = false;
      _failed = false;
    }
  }

  @override
  void dispose() {
    _pin.dispose();
    _focus.dispose();
    super.dispose();
  }

  /// Empties the field and its undo history. The new field takes over the keyboard if the old one had it.
  void _clearPin() {
    final focused = _focus.hasFocus;
    _pin = _replace(_pin);
    if (!focused) return;
    final locks = widget.locks;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || locks != widget.locks) return;
      // The focus node never lost the focus, so asking for focus again would not open the keyboard.
      _focus.context
          ?.findAncestorStateOfType<EditableTextState>()
          ?.requestKeyboard();
    });
  }

  // Manual confirmation (no auto-submit on the N-th digit), so PIN length reveals nothing (R14).
  Future<void> _submit() async {
    final pin = _pin.text;
    if (pin.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      // Now, not together with the result: a new field makes that frame slower, and only a refused PIN shows it.
      _clearPin();
      _wrong = false;
      _failed = false;
    });
    final locks = widget.locks;
    bool? ok;
    try {
      ok = await widget.onUnlock(pin);
    } catch (_) {
      // No automatic retry: the attempt may already be counted. The user decides when to try again
      // (docs/API.md, "Recovery after an I/O error").
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (locks != widget.locks) return; // locked meanwhile: the field is already new and the result is dropped
      _wrong = ok == false;
      _failed = ok == null;
    });
  }

  Future<void> _reset() async {
    if (_busy || !await confirmReset(context) || !mounted || _busy) return;
    setState(() => _busy = true);
    try {
      await widget.onReset();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('Wallet'),
      actions: [
        PopupMenuButton<String>(
          key: const Key('menu'),
          enabled: !_busy,
          onSelected: (_) => _reset(),
          itemBuilder: (_) => [
            const PopupMenuItem(value: 'reset', child: Text('Reset demo')),
          ],
        ),
      ],
    ),
    // Scrolls when the keyboard or a large text size leaves too little room, so Unlock stays reachable.
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.lock_outline, size: 48),
            const SizedBox(height: 16),
            KeyedSubtree(
              key: ObjectKey(_pin),
              child: _privateField(
                key: const Key('pinField'),
                controller: _pin,
                focusNode: _focus,
                label: 'PIN',
                pin: true,
                textAlign: TextAlign.center,
                // Erased by hand: drop the undo history as well. Text typed while a check or a reset runs is dropped.
                onChanged: (text) {
                  if (text.isEmpty || _busy) setState(_clearPin);
                },
                onSubmitted: (_) => _submit(),
              ),
            ),
            const SizedBox(height: 12),
            FilledButton(
              key: const Key('unlock'),
              onPressed: _busy ? null : _submit,
              child: Text(_busy ? 'Checking…' : 'Unlock'),
            ),
            const SizedBox(height: 12),
            if (_wrong)
              Text(
                'Wrong PIN',
                key: const Key('wrongPin'),
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            if (_failed)
              Text(
                'Could not check the PIN. Try again.',
                key: const Key('unlockFailed'),
                textAlign: TextAlign.center,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
          ],
        ),
      ),
    ),
  );
}

/// Identical for the real wallet and every decoy (R7, R14).
class WalletScreen extends StatelessWidget {
  final WalletView wallet;
  final VoidCallback onLock;
  const WalletScreen({super.key, required this.wallet, required this.onLock});

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(wallet.name, key: const Key('walletName'))),
    // A long balance scrolls instead of pushing Lock off the screen.
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text('Balance', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            Text(
              wallet.balance,
              key: const Key('balance'),
              style: Theme.of(context).textTheme.displaySmall,
            ),
            const SizedBox(height: 32),
            OutlinedButton.icon(
              key: const Key('lock'),
              onPressed: onLock,
              icon: const Icon(Icons.lock),
              label: const Text('Lock'),
            ),
          ],
        ),
      ),
    ),
  );
}

/// Shown when the vault file cannot be opened on this device, e.g. a file from another phone or from an older
/// demo build without the device secret. Never shown for a wrong PIN. `Corrupt` says nothing about profiles: the whole
/// file or the slot of the typed PIN is damaged, whatever kind it is, so a separate screen for it is safe. It does not say
/// that a panic PIN wiped anything (docs/API.md, "Errors"). Never vary the wrong-PIN path by which PIN was typed.
///
/// With [keyError] the platform says why. After an update that replaced the device-secret recipe retrying cannot help, so
/// it is not offered; otherwise it comes first. The reset asks before it deletes anything: the file may be healthy.
class UnreadableScreen extends StatelessWidget {
  final String? keyError;
  final VoidCallback onRetry;
  final Future<void> Function() onReset;
  const UnreadableScreen({
    super.key,
    this.keyError,
    required this.onRetry,
    required this.onReset,
  });

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Wallet')),
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              switch (keyError) {
                deviceSecretMissing =>
                  'The key that opens this vault is missing from this device. Restart the phone and try again. '
                      'If that does not help, a wallet has to be restored from its recovery phrase.',
                deviceSecretOutdated =>
                  'This version of the app protects the vault with a new key, so the vault of the earlier version '
                      'cannot be opened any more, whatever the PIN. A wallet has to be restored from its recovery '
                      'phrase. Nothing has been deleted. Reset the demo to start again.',
                _ =>
                  'This vault cannot be opened on this device. It may come from another phone or from an earlier '
                      'version of this demo. Nothing has been deleted. Reset the demo to start again.',
              },
              key: Key(switch (keyError) {
                deviceSecretMissing => 'keyLost',
                deviceSecretOutdated => 'keyOutdated',
                _ => 'unreadable',
              }),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 16),
            if (keyError != deviceSecretOutdated) ...[
              FilledButton(
                key: const Key('tryAgain'),
                onPressed: onRetry,
                child: const Text('Try again'),
              ),
              const SizedBox(height: 8),
            ],
            OutlinedButton(
              onPressed: () async {
                if (await confirmReset(context)) await onReset();
              },
              child: const Text('Reset demo'),
            ),
          ],
        ),
      ),
    ),
  );
}
