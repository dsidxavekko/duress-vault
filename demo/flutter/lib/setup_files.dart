import 'dart:io';

enum SetupState { empty, interrupted, ready }

/// The demo has one setup screen and one writer. Publish the completed vault by
/// renaming within the same private, backup-excluded directory.
class SetupFiles {
  final String path;
  const SetupFiles(this.path);

  String get _draft => '$path.new';

  SetupState get state {
    if (File(path).existsSync()) return SetupState.ready;
    if (File(_draft).existsSync() || File('$_draft.tmp').existsSync()) {
      return SetupState.interrupted;
    }
    return SetupState.empty;
  }

  void create(void Function(String) build) {
    if (state != SetupState.empty) {
      throw StateError('A vault or unfinished setup already exists.');
    }
    build(_draft);
    if (state == SetupState.ready) throw StateError('A vault already exists.');
    // The Rust handles hold no file locks between calls. Remove only the
    // draft's empty lock file before publishing, never the active vault.
    _delete('$_draft.lock');
    File(_draft).renameSync(path);
  }

  void discardDraft() {
    for (final suffix in ['', '.tmp', '.lock']) {
      _delete('$_draft$suffix');
    }
  }

  void _delete(String name) {
    final file = File(name);
    if (file.existsSync()) file.deleteSync();
  }
}
