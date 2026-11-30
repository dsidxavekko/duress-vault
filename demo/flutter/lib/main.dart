// Duress demo: one PIN screen, three PINs.
//   real PIN   -> the real wallet
//   duress PIN -> a decoy wallet that looks exactly the same
//   panic PIN  -> the same decoy, and the real wallet is silently wiped
//
// DEMO ONLY: "wallets" here are a name and a made-up balance; no keys, no network. The device secret
// (Android Keystore / Secure Enclave, see docs/INTEGRATION.md) is not wired in, so a copied vault file
// could be brute-forced offline.
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:duress/duress.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider/path_provider.dart';

void main() => runApp(const DemoApp());

class WalletView {
  final String name;
  final String balance;
  const WalletView(this.name, this.balance);
}

Uint8List _bytes(String s) => Uint8List.fromList(utf8.encode(s));

Profile _profile(String name, String balance) => Profile(
  secret: _bytes('demo-secret:$name'),
  settings: _bytes(jsonEncode({'name': name, 'balance': balance})),
);

/// Neutral file name: nothing in it hints at duress or at the number of profiles.
Future<String> vaultPath() async =>
    '${(await getApplicationSupportDirectory()).path}/c7';

/// Deletes the demo vault (used by the integration test and the "reset demo" action).
Future<void> resetDemo() async {
  final f = File(await vaultPath());
  if (f.existsSync()) f.deleteSync();
}

// Vault work (Argon2id, 64 MiB) runs in a background isolate so the UI never freezes; only plain data
// crosses the isolate boundary.

Future<void> _setup(String path, Map<String, String> v) => Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig());
  final admin = vault.create(
    config: CreateConfig(kdf: KdfConfig()),
    primaryPin: _bytes(v['realPin']!),
    profile: _profile(v['realName']!, v['realBalance']!),
  );
  final decoy = admin.addDecoy(
    pin: _bytes(v['decoyPin']!),
    profile: _profile(v['decoyName']!, v['decoyBalance']!),
  );
  admin.addPanic(pin: _bytes(v['panicPin']!), opens: decoy, alsoWipe: []);
});

/// Returns the opened wallet, or null for a wrong PIN. Never says which kind of profile was opened.
Future<WalletView?> _unlock(String path, String pin) => Isolate.run(() {
  try {
    final p = Vault.withFile(
      path: path,
      config: VaultConfig(),
    ).unlock(pin: _bytes(pin)).profile();
    final s = jsonDecode(utf8.decode(p.settings)) as Map<String, dynamic>;
    return WalletView(s['name'] as String, s['balance'] as String);
  } on InvalidPinDuressException {
    return null;
  }
});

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
  bool? _exists;
  WalletView? _open;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final path = await vaultPath();
    setState(() {
      _path = path;
      _exists = File(path).existsSync();
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_exists == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (!_exists!) {
      return SetupScreen(
        onCreate: (values) async {
          await _setup(_path!, values);
          setState(() => _exists = true);
        },
      );
    }
    if (_open != null) {
      return WalletScreen(
        wallet: _open!,
        onLock: () => setState(() => _open = null),
      );
    }
    return LockScreen(
      onUnlock: (pin) async {
        final w = await _unlock(_path!, pin);
        if (w != null) setState(() => _open = w);
        return w != null;
      },
      onReset: () async {
        await resetDemo();
        setState(() => _exists = false);
      },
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
    final v = {for (final e in _c.entries) e.key: e.value.text.trim()};
    final pins = [v['realPin']!, v['decoyPin']!, v['panicPin']!];
    if (v.values.any((s) => s.isEmpty)) {
      return setState(() => _error = 'Fill in every field');
    }
    if (pins.toSet().length != 3) {
      return setState(() => _error = 'The three PINs must differ');
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    await widget.onCreate(v);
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
  bool _busy = false;
  bool _wrong = false;

  // Manual confirmation (no auto-submit on the N-th digit), so PIN length reveals nothing (R14).
  Future<void> _submit() async {
    if (_pin.text.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _wrong = false;
    });
    final ok = await widget.onUnlock(_pin.text);
    if (!mounted) return;
    _pin.clear();
    setState(() {
      _busy = false;
      _wrong = !ok;
    });
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('Wallet'),
      actions: [
        PopupMenuButton<String>(
          onSelected: (_) => widget.onReset(),
          itemBuilder: (_) => [
            const PopupMenuItem(value: 'reset', child: Text('Reset demo')),
          ],
        ),
      ],
    ),
    body: Padding(
      padding: const EdgeInsets.all(24),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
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
        ],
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
    body: Center(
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
  );
}
