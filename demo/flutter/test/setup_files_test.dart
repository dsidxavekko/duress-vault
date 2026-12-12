import 'dart:io';

import 'package:duress_demo/setup_files.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory dir;
  late SetupFiles files;

  setUp(() {
    dir = Directory.systemTemp.createTempSync();
    files = SetupFiles('${dir.path}/c7');
  });
  tearDown(() => dir.deleteSync(recursive: true));

  for (final step in ['create', 'addDecoy', 'addPanic']) {
    test('interruption after $step leaves no active vault', () {
      expect(
        () => files.create((draft) {
          for (final operation in ['create', 'addDecoy', 'addPanic']) {
            File(draft).writeAsStringSync(operation);
            if (operation == step) throw StateError('interrupted');
          }
        }),
        throwsStateError,
      );
      final restart = SetupFiles(files.path);
      expect(restart.state, SetupState.interrupted);
      expect(() => restart.create((_) {}), throwsStateError);
      restart.discardDraft();
      restart.create((draft) => File(draft).writeAsStringSync('complete'));
      expect(File(files.path).readAsStringSync(), 'complete');
      expect(restart.state, SetupState.ready);
    });
  }

  test('an existing vault survives setup and draft cleanup', () {
    File(files.path).writeAsStringSync('original');
    expect(() => files.create((_) {}), throwsStateError);
    files.discardDraft();
    expect(File(files.path).readAsStringSync(), 'original');
  });
}
