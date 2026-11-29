/// Plausible-deniability vault for wallets: a duress PIN opens a decoy, a panic PIN silently wipes
/// the real profile. See docs/SPEC.md and docs/INTEGRATION.md in the repository.
///
/// Byte arrays returned to Dart (secrets, settings, keys) are ordinary copies and are not zeroized.
library;

export 'src/duress_ffi.dart';
