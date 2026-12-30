// App-supplied storage and native handles belong to one isolate. UniFFI's callback table is shared by the whole
// process, so without the routing in crates/duress-ffi/src/dart_isolates.rs these tests end the process (SIGABRT)
// instead of failing.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:duress/duress.dart';
import 'package:test/test.dart';

Uint8List b(String s) => Uint8List.fromList(utf8.encode(s));

VaultConfig get config =>
    VaultConfig(minUnlockMs: 0, allowWithoutDeviceSecret: true);

class FileBytes implements VaultStorage {
  final File file;
  FileBytes(String path) : file = File(path);

  @override
  Uint8List? load() => file.existsSync() ? file.readAsBytesSync() : null;

  @override
  void store(Uint8List bytes) {
    final next = File('${file.path}.new')..writeAsBytesSync(bytes, flush: true);
    next.renameSync(file.path);
  }

  @override
  void delete() {
    if (file.existsSync()) file.deleteSync();
  }
}

Vault open(String path) =>
    Vault.withStorage(storage: FileBytes(path), config: config);

String secretOf(Vault vault, String pin) {
  final session = vault.unlock(pin: b(pin));
  try {
    return utf8.decode(session.profile().secret);
  } finally {
    session.wipe();
    session.dispose();
  }
}

Future<Object?> next(StreamIterator<Object?> messages) async {
  expect(await messages.moveNext(), isTrue);
  return messages.current;
}

/// The recommended one-shot unlock. A function of its own: a closure made next to a `Vault` variable can take the
/// vault along, and a vault cannot leave its isolate.
Future<String> unlockInNewIsolate(String path, String pin) =>
    Isolate.run(() => secretOf(open(path), pin));

/// Opens the vault, says so, and unlocks again each time it is asked to.
void worker((String, SendPort) args) {
  final (path, out) = args;
  final vault = open(path);
  final requests = ReceivePort();
  out.send((secretOf(vault, '1379'), requests.sendPort));
  requests.listen((more) {
    if (more == true) {
      out.send(secretOf(vault, '1379'));
    } else {
      vault.dispose();
      requests.close();
    }
  });
}

void main() {
  late Directory dir;
  late String path;
  late Vault vault;

  setUp(() {
    dir = Directory.systemTemp.createTempSync('duress');
    path = '${dir.path}/c7';
    vault = open(path);
    final admin = vault.create(
      config: CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1)),
      primaryPin: b('482915'),
      profile: Profile(secret: b('real'), settings: b('{}')),
    );
    admin.addDecoy(
      pin: b('1379'),
      profile: Profile(secret: b('decoy'), settings: b('{}')),
    );
    admin.wipe();
  });

  tearDown(() => dir.deleteSync(recursive: true));

  test(
    'an isolate that has ended does not take the callbacks with it',
    () async {
      for (var i = 0; i < 3; i++) {
        expect(await unlockInNewIsolate(path, '1379'), 'decoy');
        expect(secretOf(vault, '482915'), 'real');
      }
      expect(secretOf(open(path), '482915'), 'real');
      vault.dispose(); // frees the storage through this isolate's callbacks
      expect(() => vault.isInitialized(), throwsStateError);
    },
  );

  test('two isolates, each with its own vault, work side by side', () async {
    final inbox = ReceivePort();
    final messages = StreamIterator<Object?>(inbox);
    await Isolate.spawn(worker, (path, inbox.sendPort));
    final (first, requests) = await next(messages) as (String, SendPort);
    expect(first, 'decoy');
    for (var i = 0; i < 5; i++) {
      requests.send(true);
      expect(secretOf(vault, '482915'), 'real');
      expect(await next(messages), 'decoy');
    }
    requests.send(false);
    await messages.cancel();
  });

  test('a vault, session or admin handle cannot be sent away', () async {
    final session = vault.unlock(pin: b('1379'));
    final admin = vault.openAdmin(pin: b('482915'));
    final port = ReceivePort();
    addTearDown(port.close);
    for (final handle in <Object>[vault, session, admin]) {
      expect(() => port.sendPort.send(handle), throwsArgumentError);
    }
    final v = vault;
    await expectLater(
      Isolate.run(() => v.isInitialized()),
      throwsArgumentError,
    );
    // The refused handles still work here.
    expect(utf8.decode(session.profile().secret), 'decoy');
    expect(admin.profiles(), hasLength(1));
    expect(vault.isInitialized(), isTrue);
  });

  test('a call that names another isolate gets an exception', () {
    // What a handle smuggled past the check above would do: the storage carries this isolate's number, and the
    // calling isolate has another one. The library must refuse the callback, not run it.
    final other = duress_ffi_dart_new_isolate();
    final pointer = vault.uniffiClonePointer();
    expect(
      () => rustCall((status) {
        duress_ffi_dart_enter(other, vaultStorageVTable);
        final result = uniffi_duress_ffi_fn_method_vault_is_initialized(
          pointer,
          status,
        );
        checkCallStatus(duressExceptionErrorHandler, status);
        return result;
      }, duressExceptionErrorHandler),
      throwsA(
        isA<IoDuressException>().having(
          (e) => e.msg,
          'msg',
          contains('another isolate'),
        ),
      ),
    );
    expect(vault.isInitialized(), isTrue);
  });
}
