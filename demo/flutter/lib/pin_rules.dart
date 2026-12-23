import 'dart:math';

/// How many typing errors a panic PIN must be away from every PIN that opens a wallet without wiping one.
const minPanicPinDistance = 3;

/// The number of typing errors that turn [a] into [b]: a wrong, a missing or an extra digit, or two neighbours
/// swapped, count one each.
int pinDistance(String a, String b) {
  // Optimal string alignment: d[i][j] compares the first i digits of a with the first j of b.
  final d = [
    for (var i = 0; i <= a.length; i++)
      [for (var j = 0; j <= b.length; j++) i == 0 ? j : (j == 0 ? i : 0)],
  ];
  for (var i = 1; i <= a.length; i++) {
    for (var j = 1; j <= b.length; j++) {
      d[i][j] = [
        d[i - 1][j] + 1,
        d[i][j - 1] + 1,
        d[i - 1][j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1),
        if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
          d[i - 2][j - 2] + 1,
      ].reduce(min);
    }
  }
  return d[a.length][b.length];
}

/// Whether a typing error in [other], a PIN the owner enters every day, could wipe the real wallet by hitting
/// [panicPin]. A distance of three also means at least three different positions in PINs of equal length.
bool panicPinTooClose(String panicPin, String other) =>
    pinDistance(panicPin, other) < minPanicPinDistance;
