import 'package:duress/duress.dart';

void main() {
  if (vaultFileLen() != 16637) throw StateError('Unexpected v1 file length');
}
