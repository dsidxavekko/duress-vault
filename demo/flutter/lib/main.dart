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
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:duress/duress.dart';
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

/// Deletes the demo vault (used by the integration test and the "reset demo" action).
Future<void> resetDemo() async {
  final path = await vaultPath();
  SetupFiles(path).discardDraft();
  // The vault, its lock file and a temporary file left by an interrupted write.
  for (final name in [path, '$path.lock', '$path.tmp']) {
    final f = File(name);
    if (f.existsSync()) f.deleteSync();
  }
}

const _device = MethodChannel('duress/device');

/// 32 bytes from the platform's hardware-backed key store; the same for every profile.
///
/// Returns a copy the caller owns and can wipe: the bytes the platform channel delivers may be a read-only view of
/// the message, which the Dart runtime frees on its own.
Future<Uint8List> deviceSecret() async {
  final secret = await _device.invokeMethod<Uint8List>('deviceSecret');
  if (secret == null || secret.length != 32) {
    throw StateError('device secret unavailable');
  }
  return Uint8List.fromList(secret);
}

// Vault work (Argon2id, 64 MiB) runs in a background isolate so the UI never freezes; only plain data
// crosses the isolate boundary.
//
// The device secret is fetched for each operation and never kept in widget state: the main isolate wipes its copy
// once the work is done, and the background isolate wipes the copy it received. The copy in the message between the
// isolates is the Dart runtime's and cannot be wiped (docs/INTEGRATION.md §2).

/// Runs [work] with a freshly fetched device secret and wipes this isolate's copy afterwards.
Future<T> _withSecret<T>(Future<T> Function(Uint8List secret) work) async {
  final secret = await deviceSecret();
  try {
    return await work(secret);
  } finally {
    _wipe([secret]);
  }
}

Future<void> _setup(String path, Map<String, String> v) => _withSecret(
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
      SetupFiles(path).create((draft) {
        final vault = Vault.withFile(
          path: draft,
          config: VaultConfig(deviceSecret: secret),
        );
        final admin = vault.create(
          config: CreateConfig(kdf: KdfConfig()),
          primaryPin: realPin,
          profile: real,
        );
        try {
          final decoy = admin.addDecoy(pin: decoyPin, profile: fake);
          admin.addPanic(pin: panicPin, opens: decoy, alsoWipe: []);
        } finally {
          admin.wipe(); // wipe the real profile and the directory on the Rust side now, not at finalisation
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
  const UnlockOutcome(this.wallet, {this.unreadable = false});
}

/// Opens whichever profile the PIN belongs to. Never says which kind of profile was opened.
Future<UnlockOutcome> _unlock(String path, String pin) => _withSecret(
  (secret) => Isolate.run(() {
    final pinBytes = _bytes(pin);
    try {
      final session = Vault.withFile(
        path: path,
        config: VaultConfig(deviceSecret: secret),
      ).unlock(pin: pinBytes);
      final Profile p;
      try {
        p = session.profile();
      } finally {
        session.wipe(); // the demo keeps only what it shows, so the session is not needed any longer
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
    } finally {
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

class _RootState extends State<Root> {
  String? _path;
  SetupState? _setupState;
  String? _loadError;
  bool _unreadable = false;
  WalletView? _open;
  bool _working = false; // an unlock or a reset is running

  /// Runs unlock and reset one at a time: a reset must never delete the files while an unlock reads or writes them.
  Future<T> _exclusive<T>(Future<T> Function() work) async {
    if (_working) throw StateError('another action is in progress');
    _working = true;
    try {
      return await work();
    } finally {
      _working = false;
    }
  }

  /// Deletes the demo vault, then shows the screen that matches the files left behind.
  Future<void> _reset() async {
    try {
      await _exclusive(() async {
        try {
          await resetDemo();
        } finally {
          if (mounted) {
            setState(() {
              _unreadable = false;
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
    _load();
  }

  Future<void> _load() async {
    // Only on a retry: setState is not allowed while initState runs.
    if (_loadError != null) setState(() => _loadError = null);
    try {
      final path = await vaultPath();
      // Only checks that the platform can provide the secret; each vault operation fetches its own copy.
      _wipe([await deviceSecret()]);
      if (!mounted) return;
      setState(() {
        _path = path;
        _setupState = SetupFiles(path).state;
      });
    } catch (e) {
      // Without the device secret the vault cannot be opened or created: say so instead of spinning forever.
      if (mounted) {
        setState(() => _loadError = 'Could not get the device secret: $e');
      }
    }
  }

  @override
  Widget build(BuildContext context) {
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
    if (_setupState == SetupState.empty) {
      return SetupScreen(
        onCreate: (values) async {
          try {
            await _setup(_path!, values);
          } finally {
            if (mounted) {
              setState(() => _setupState = SetupFiles(_path!).state);
            }
          }
        },
      );
    }
    if (_open != null) {
      return WalletScreen(
        wallet: _open!,
        onLock: () => setState(() => _open = null),
      );
    }
    if (_unreadable) {
      return UnreadableScreen(onReset: _reset);
    }
    return LockScreen(
      onUnlock: (pin) => _exclusive(() async {
        final r = await _unlock(_path!, pin);
        if (mounted) {
          setState(() {
            _open = r.wallet;
            _unreadable = r.unreadable;
          });
        }
        return r.wallet != null;
      }),
      onReset: _reset,
    );
  }
}

class SetupScreen extends StatefulWidget {
  final Future<void> Function(Map<String, String>) onCreate;
  const SetupScreen({super.key, required this.onCreate});

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

class _SetupScreenState extends State<SetupScreen> {
  final _c = {
    for (final k in [
      'realPin',
      'realName',
      'realBalance',
      'decoyPin',
      'decoyName',
      'decoyBalance',
      'panicPin',
    ])
      k: TextEditingController(),
  };
  bool _busy = false;
  String? _error;

  Widget _field(String key, String label, {bool pin = false}) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      key: Key(key),
      controller: _c[key],
      // Frozen while the vault is being created: the values on screen are the ones being saved. Read-only rather
      // than disabled: on Android a field that is disabled and enabled again loses its input connection, and the
      // next text sent to it after a failed attempt is dropped.
      readOnly: _busy,
      obscureText: pin,
      keyboardType: pin ? TextInputType.number : TextInputType.text,
      // Keep PINs out of the keyboard's learned words and suggestions (docs/INTEGRATION.md §3).
      enableSuggestions: !pin,
      autocorrect: !pin,
      enableIMEPersonalizedLearning: !pin,
      decoration: InputDecoration(
        labelText: label,
        border: const OutlineInputBorder(),
      ),
    ),
  );

  Future<void> _submit() async {
    if (_busy) return;
    // PINs are used exactly as typed (the lock screen does not trim either); other fields are trimmed.
    final v = {
      for (final e in _c.entries)
        e.key: e.key.endsWith('Pin') ? e.value.text : e.value.text.trim(),
    };
    final pins = [v['realPin']!, v['decoyPin']!, v['panicPin']!];
    if (v.values.any((s) => s.isEmpty)) {
      return setState(() => _error = 'Fill in every field');
    }
    if (pins.any((p) => p.contains(RegExp(r'\s')))) {
      return setState(() => _error = 'PINs must not contain spaces');
    }
    // At least 6 digits: online guessing through the app costs ≥ 750 ms per try (docs/SPEC.md §10.2).
    if (pins.any((p) => !RegExp(r'^\d{6,}$').hasMatch(p))) {
      return setState(() => _error = 'PINs must have at least 6 digits');
    }
    if (pins.toSet().length != 3) {
      return setState(() => _error = 'The three PINs must differ');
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
          _field('realPin', 'Real PIN', pin: true),
          _field('realName', 'Wallet name'),
          _field('realBalance', 'Balance'),
          Text(
            'Decoy wallet (duress PIN)',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          _field('decoyPin', 'Duress PIN', pin: true),
          _field('decoyName', 'Wallet name'),
          _field('decoyBalance', 'Balance'),
          Text(
            'Panic PIN: opens the decoy and wipes the real wallet',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          _field('panicPin', 'Panic PIN', pin: true),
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

class LockScreen extends StatefulWidget {
  final Future<bool> Function(String pin) onUnlock;
  final Future<void> Function() onReset;
  const LockScreen({super.key, required this.onUnlock, required this.onReset});

  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  final _pin = TextEditingController();
  bool _busy = false; // an unlock or a reset is running
  bool _wrong = false;
  bool _failed = false; // the check itself failed (storage or platform), which says nothing about the PIN

  @override
  void dispose() {
    _pin.dispose();
    super.dispose();
  }

  // Manual confirmation (no auto-submit on the N-th digit), so PIN length reveals nothing (R14).
  Future<void> _submit() async {
    if (_pin.text.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _wrong = false;
      _failed = false;
    });
    bool? ok;
    try {
      ok = await widget.onUnlock(_pin.text);
    } catch (_) {
      // No automatic retry: the attempt may already be counted. The user decides when to try again
      // (docs/API.md, "Recovery after an I/O error").
    }
    if (!mounted) return;
    _pin.clear();
    setState(() {
      _busy = false;
      _wrong = ok == false;
      _failed = ok == null;
    });
  }

  Future<void> _reset() async {
    if (_busy) return;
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
            TextField(
              key: const Key('pinField'),
              controller: _pin,
              obscureText: true,
              keyboardType: TextInputType.number,
              textAlign: TextAlign.center,
              enableSuggestions: false,
              autocorrect: false,
              enableIMEPersonalizedLearning: false,
              onSubmitted: (_) => _submit(),
              decoration: const InputDecoration(
                labelText: 'PIN',
                border: OutlineInputBorder(),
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
/// demo build without the device secret. Never shown for a wrong PIN. `Corrupt` says nothing about profiles: it
/// comes from the file (or a damaged panic slot, after its wipe), so a separate screen for it is safe; never vary the
/// wrong-PIN path by which PIN was typed.
class UnreadableScreen extends StatelessWidget {
  final Future<void> Function() onReset;
  const UnreadableScreen({super.key, required this.onReset});

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Wallet')),
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'This vault cannot be opened on this device.',
              key: Key('unreadable'),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 16),
            OutlinedButton(onPressed: onReset, child: const Text('Reset demo')),
          ],
        ),
      ),
    ),
  );
}
