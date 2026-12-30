import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:duress/duress.dart';
import 'package:test/test.dart';

Uint8List b(String s) => Uint8List.fromList(utf8.encode(s));
String s(Uint8List b) => utf8.decode(b);
Profile prof(String secret) => Profile(secret: b(secret), settings: b('{}'));

final fast = CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1));
final noDelay = VaultConfig(minUnlockMs: 0, allowWithoutDeviceSecret: true);

/// Storage implemented in Dart and called back from Rust.
class MemStorage implements VaultStorage {
  Uint8List? data;
  int stores = 0;

  @override
  Uint8List? load() => data;

  @override
  void store(Uint8List bytes) {
    stores++;
    data = Uint8List.fromList(bytes);
  }

  @override
  void delete() => data = null;
}

class ForgetfulStorage extends MemStorage {
  @override
  void store(Uint8List bytes) {}
}

void main() {
  late MemStorage st;
  late Vault v;
  late int decoy;

  setUp(() {
    st = MemStorage();
    v = Vault.withStorage(storage: st, config: noDelay);
    final admin = v.create(
      config: fast,
      primaryPin: b('482915'),
      profile: prof('real'),
    );
    decoy = admin.addDecoy(pin: b('1379'), profile: prof('decoy'));
    admin.addPanic(pin: b('0000'), opens: decoy, alsoWipe: []);
  });

  String secretOf(String pin) => s(v.unlock(pin: b(pin)).profile().secret);

  test('primary, decoy and wrong PIN', () {
    expect(secretOf('482915'), 'real');
    expect(secretOf('1379'), 'decoy');
    expect(
      () => v.unlock(pin: b('9999')),
      throwsA(isA<InvalidPinDuressException>()),
    );
    expect(st.data!.length, vaultFileLen());
  });

  test('delete erases the vault in the app storage', () {
    v.delete();
    expect(st.data, isNull);
    expect(v.isInitialized(), isFalse);
    v.delete(); // nothing there is not an error
  });

  test('panic wipes the real profile and opens the decoy', () {
    expect(secretOf('0000'), 'decoy');
    expect(
      () => v.unlock(pin: b('482915')),
      throwsA(isA<InvalidPinDuressException>()),
    );
    expect(secretOf('1379'), 'decoy');
  });

  test('same number of writes for decoy and panic', () {
    final before = st.stores;
    v.unlock(pin: b('1379'));
    final decoyWrites = st.stores - before;
    final mid = st.stores;
    v.unlock(pin: b('0000'));
    expect(st.stores - mid, decoyWrites);
  });

  test('management only with the primary PIN', () {
    expect(
      () => v.openAdmin(pin: b('1379')),
      throwsA(isA<InvalidPinDuressException>()),
    );
    final infos = v.openAdmin(pin: b('482915')).profiles();
    expect(infos.map((i) => i.kind).toSet(), {
      ProfileKind.decoy,
      ProfileKind.panic,
    });
    expect(infos.firstWhere((i) => i.kind == ProfileKind.panic).opens, decoy);
  });

  test('session writes only its own profile', () {
    final older = v.unlock(pin: b('1379'));
    v.unlock(pin: b('1379')).save(profile: prof('decoy-2'));
    older.setSettings(settings: b('updated'));
    expect(s(older.profile().secret), 'decoy-2');
    expect(s(v.unlock(pin: b('1379')).profile().settings), 'updated');
    expect(secretOf('1379'), 'decoy-2');
    expect(secretOf('482915'), 'real');
    expect(v.unlock(pin: b('1379')).blobName(logical: 'bdk.sqlite').length, 32);
  });

  test('conditional save refuses a stale view', () {
    final stale = v.unlock(pin: b('1379'));
    v.unlock(pin: b('1379')).setSettings(settings: b('other'));
    expect(stale.saveIfUnchanged(profile: prof('lost')), isFalse);
    expect(secretOf('1379'), 'decoy');
    expect(s(stale.profile().settings), 'other');
    expect(stale.saveIfUnchanged(profile: prof('merged')), isTrue);
    expect(secretOf('1379'), 'merged');
  });

  test('v2 migration and a session changing its own PIN', () {
    var decoySession = v.unlock(pin: b('1379'));
    decoySession.setSettings(settings: b('{"fiat":"EUR"}'));
    final key = decoySession.blobKey();
    final name = decoySession.blobName(logical: 'wallet.db');
    // Only the primary migrates, and v1 has no session PIN change.
    expect(decoySession.upgradeToV2, throwsA(isA<DuressException>()));
    expect(
      () => decoySession.changePin(newPin: b('2468')),
      throwsA(isA<DuressException>()),
    );
    expect(st.data!.length, vaultFileLen());

    v.unlock(pin: b('482915')).upgradeToV2();
    expect(st.data!.length, vaultV2FileLen());

    decoySession = v.unlock(pin: b('1379'));
    for (final taken in ['482915', '0000', '1379']) {
      expect(
        () => decoySession.changePin(newPin: b(taken)),
        throwsA(isA<PinInUseDuressException>()),
        reason: taken,
      );
    }
    decoySession.changePin(newPin: b('2468'));
    expect(
      () => v.unlock(pin: b('1379')),
      throwsA(isA<InvalidPinDuressException>()),
    );
    final reopened = Vault.withStorage(
      storage: st,
      config: noDelay,
    ).unlock(pin: b('2468'));
    expect(s(reopened.profile().settings), '{"fiat":"EUR"}');
    expect(reopened.blobKey(), key);
    expect(reopened.blobName(logical: 'wallet.db'), name);
    expect(secretOf('0000'), 'decoy'); // the panic PIN still opens the decoy
  });

  test('session PIN changes are limited until a primary unlock', () {
    final st = MemStorage();
    final v = Vault.withStorage(storage: st, config: noDelay);
    v
        .create(
          config: CreateConfig(kdf: fast.kdf, maxAttempts: 3),
          primaryPin: b('482915'),
          profile: prof('real'),
        )
        .addDecoy(pin: b('1379'), profile: prof('decoy'));
    v.unlock(pin: b('482915')).upgradeToV2();
    final limit = maxSessionRotations();
    expect(limit, 5);
    final atLimit = throwsA(isA<PinChangeLimitDuressException>());

    // The session's own PIN is "in use": it uses up the limit but never
    // counts toward auto-wipe.
    var decoySession = v.unlock(pin: b('1379'));
    for (var i = 0; i < limit; i++) {
      expect(
        () => decoySession.changePin(newPin: b('1379')),
        throwsA(isA<PinInUseDuressException>()),
      );
    }
    final before = Uint8List.fromList(st.data!);
    expect(() => decoySession.changePin(newPin: b('2000')), atLimit);
    expect(st.data, before);
    // A decoy unlock does not reset the limit.
    expect(
      () => v.unlock(pin: b('1379')).changePin(newPin: b('2000')),
      atLimit,
    );

    // Nothing was wiped; the primary unlock resets the limit.
    expect(s(v.unlock(pin: b('482915')).profile().secret), 'real');
    decoySession = v.unlock(pin: b('1379'));
    for (var i = 0; i < limit; i++) {
      decoySession.changePin(newPin: b('200$i'));
    }
    expect(() => decoySession.changePin(newPin: b('3000')), atLimit);
    v.unlock(pin: b('482915'));
    decoySession.changePin(newPin: b('3000'));
    expect(s(v.unlock(pin: b('3000')).profile().secret), 'decoy');
  });

  test('device secret binds the file; bad input is rejected', () {
    final dir = Directory.systemTemp.createTempSync('duress');
    addTearDown(() => dir.deleteSync(recursive: true));
    final path = '${dir.path}/c7';
    final secret = Uint8List(32)..fillRange(0, 32, 7);
    Vault.withFile(
      path: path,
      config: VaultConfig(deviceSecret: secret, minUnlockMs: 0),
    ).create(config: fast, primaryPin: b('1'), profile: prof('x'));
    expect(
      () => Vault.withFile(path: path, config: noDelay).unlock(pin: b('1')),
      throwsA(isA<CorruptDuressException>()),
    );
    expect(
      () => Vault.withFile(
        path: path,
        config: VaultConfig(deviceSecret: Uint8List(5)),
      ),
      throwsA(isA<InvalidArgumentDuressException>()),
    );
  });

  test('a storage that keeps nothing is an error, not a success', () {
    final forgetful = Vault.withStorage(
      storage: ForgetfulStorage(),
      config: noDelay,
    );
    expect(
      () => forgetful.create(
        config: fast,
        primaryPin: b('1'),
        profile: prof('x'),
      ),
      throwsA(isA<IoDuressException>()),
    );
  });

  test('a device secret of zeros is refused', () {
    final zeros = Vault.withStorage(
      storage: MemStorage(),
      config: VaultConfig(deviceSecret: Uint8List(32), minUnlockMs: 0),
    );
    expect(
      () => zeros.create(config: fast, primaryPin: b('1'), profile: prof('x')),
      throwsA(isA<InvalidArgumentDuressException>()),
    );
  });

  test('a wiped vault refuses calls, its open session does not', () {
    final session = v.unlock(pin: b('1379'));
    v.wipe();
    expect(
      () => v.unlock(pin: b('1379')),
      throwsA(isA<WipedDuressException>()),
    );
    expect(s(session.profile().secret), 'decoy');
  });

  test('wipe clears the handle; mnemonic as bytes', () {
    final v = Vault.withStorage(storage: MemStorage(), config: noDelay);
    v.create(config: fast, primaryPin: b('1'), profile: prof('x'));
    final s = v.unlock(pin: b('1'));
    s.wipe();
    expect(() => s.profile(), throwsA(isA<WipedDuressException>()));
    final admin = v.openAdmin(pin: b('1'));
    admin.wipe();
    expect(() => admin.profiles(), throwsA(isA<WipedDuressException>()));
    final seed = Uint8List(64)..fillRange(0, 64, 0x42);
    expect(
      bip85MnemonicBytesFromSeed(seed: seed, words: 12, index: 1),
      utf8.encode(bip85MnemonicFromSeed(seed: seed, words: 12, index: 1)),
    );
    expect(heapWipingEnabled(), isTrue);
  });

  test('checkPins finds a panic PIN one typing error away', () {
    expect(
      checkPins(
        walletPins: [b('482915'), b('135791')],
        panicPins: [b('246802')],
      ),
      isEmpty,
    );
    final found = checkPins(
      walletPins: [b('482915'), b('111111')],
      panicPins: [b('482916')],
    );
    expect(
      [for (final p in found) (p.rule, p.blocking, p.panic, p.index)],
      [
        (PinRule.predictable, false, false, 1),
        (PinRule.panicTooClose, true, true, 0),
      ],
    );
  });

  test('decoys need a device secret unless allowed', () {
    final strict = Vault.withStorage(
      storage: MemStorage(),
      config: VaultConfig(minUnlockMs: 0),
    );
    final admin = strict.create(
      config: fast,
      primaryPin: b('1'),
      profile: prof('x'),
    );
    expect(
      () => admin.addDecoy(pin: b('2'), profile: prof('decoy')),
      throwsA(isA<InvalidArgumentDuressException>()),
    );
  });

  test('minimum unlock time', () {
    final slow = Vault.withStorage(
      storage: MemStorage(),
      config: VaultConfig(minUnlockMs: 100),
    );
    slow.create(config: fast, primaryPin: b('1'), profile: prof('x'));
    final sw = Stopwatch()..start();
    expect(
      () => slow.unlock(pin: b('2')),
      throwsA(isA<InvalidPinDuressException>()),
    );
    expect(sw.elapsedMilliseconds, greaterThanOrEqualTo(100));
  });

  test('storage with a lock file', () {
    final dir = Directory.systemTemp.createTempSync('c7');
    addTearDown(() => dir.deleteSync(recursive: true));
    final lock = '${dir.path}/c7.lock';
    final storage = MemStorage();
    final lv = Vault.withStorageAndLockFile(
      storage: storage,
      lockPath: lock,
      config: noDelay,
    );
    lv.create(config: fast, primaryPin: b('482915'), profile: prof('real'));
    // The bytes stay in the app's storage; the lock file holds no data.
    expect(storage.data!.length, vaultFileLen());
    expect(File(lock).lengthSync(), 0);
    expect(s(lv.unlock(pin: b('482915')).profile().secret), 'real');
    expect(
      () => lv.unlock(pin: b('999999')),
      throwsA(isA<InvalidPinDuressException>()),
    );

    // A symlink in place of the lock file is refused, not followed.
    final other = Directory('${dir.path}/other')..createSync();
    Link('${other.path}/c7.lock').createSync('${dir.path}/elsewhere');
    final linked = Vault.withStorageAndLockFile(
      storage: storage,
      lockPath: '${other.path}/c7.lock',
      config: noDelay,
    );
    expect(
      () => linked.unlock(pin: b('482915')),
      throwsA(isA<IoDuressException>()),
    );
    expect(File('${dir.path}/elsewhere').existsSync(), isFalse);
  });

  test('BIP-85', () {
    expect(coldcardDecoyIndex(words: 24, n: 1), 1001);
    expect(
      bip85MnemonicFromSeed(
        seed: Uint8List(64),
        words: 12,
        index: 0,
      ).split(' ').length,
      12,
    );
  });

  test('storage checks run on Dart storage on its own thread only', () {
    final storage = MemStorage();
    final checks = checkStorage(
      storage: storage,
      reopen: storage,
      lockPath: null,
    );
    expect(checks, hasLength(9));
    for (final c in checks) {
      final expected = c.name == 'whole_files_while_writing'
          ? CheckOutcome.skipped
          : CheckOutcome.passed;
      expect(c.outcome, expected, reason: '${c.name}: ${c.detail}');
    }
    final again = checkStorage(storage: storage, reopen: null, lockPath: null);
    expect(again.single.name, 'starts_empty');
    expect(again.single.outcome, CheckOutcome.failed);
  });
}
