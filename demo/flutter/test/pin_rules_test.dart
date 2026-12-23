import 'package:duress_demo/pin_rules.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('one typing error counts one', () {
    for (final (typed, errors) in [
      ('482915', 0),
      ('482916', 1), // a wrong digit
      ('48291', 1), // a missing digit
      ('4829155', 1), // an extra digit
      ('482951', 1), // two neighbours swapped
      ('482906', 2),
      ('842951', 2), // two swaps, four changed positions
      ('482806', 3),
      ('135791', 5),
    ]) {
      expect(pinDistance('482915', typed), errors, reason: typed);
      expect(pinDistance(typed, '482915'), errors, reason: typed);
      expect(panicPinTooClose(typed, '482915'), errors < 3, reason: typed);
    }
  });
}
