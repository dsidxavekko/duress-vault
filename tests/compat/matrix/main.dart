import 'dart:typed_data';

import 'package:duress/duress.dart';

void main(List<String> args) {
  final vault = Vault.withFile(
    path: args[1],
    config: VaultConfig(
      deviceSecret: Uint8List.fromList(List.filled(32, 42)),
      minUnlockMs: 0,
    ),
  );
  final pin = Uint8List.fromList('482915'.codeUnits);
  final profile = Profile(
    secret: Uint8List.fromList([0, 128, 255]),
    settings: Uint8List.fromList(args[2].codeUnits),
  );
  if (args[0] == 'write') {
    vault
        .create(
          config: CreateConfig(
            kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1),
          ),
          primaryPin: pin,
          profile: profile,
        )
        .wipe();
  } else {
    final actual = vault.unlock(pin: pin).profile();
    if (actual.secret.join(',') != profile.secret.join(',') ||
        String.fromCharCodes(actual.settings) != args[2]) {
      throw StateError('Unexpected profile');
    }
  }
}
