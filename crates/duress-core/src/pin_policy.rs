//! Checks PINs the user has just typed, before they reach [`create`](crate::Vault::create),
//! [`add_decoy`](crate::Admin::add_decoy), [`add_panic`](crate::Admin::add_panic) or a PIN change.
//!
//! Nothing asks for confirmation after a panic PIN, by design, so a mistyped real PIN that happens to be the panic PIN
//! destroys the real profile. [`check_pins`] finds such pairs, and PINs that are too short or easy to guess.
//!
//! The function is pure: it reads no vault and stores nothing. It knows only the PINs it is given. The vault keeps no PIN
//! in a readable form, so a PIN set up earlier has to be asked for again to be compared. The vault itself accepts any
//! non-empty PIN, whatever this function says.

use zeroize::Zeroizing;

/// Fewest characters a PIN should have (`docs/SPEC.md` §10.2).
pub const MIN_PIN_LEN: usize = 6;
/// How many typing errors a panic PIN must be away from every PIN that opens a profile without wiping one.
pub const MIN_PANIC_PIN_DISTANCE: usize = 3;

/// What is wrong with a PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinRule {
    /// Fewer than [`MIN_PIN_LEN`] characters.
    TooShort,
    /// The same as an earlier PIN in the call.
    Repeated,
    /// A panic PIN fewer than [`MIN_PANIC_PIN_DISTANCE`] typing errors away from a PIN that wipes nothing.
    PanicTooClose,
    /// A panic PIN that begins with a PIN that wipes nothing, or the other way round: confirming too early gives the
    /// other one.
    PanicPrefix,
    /// One digit repeated, a run such as 345678, a short block repeated, or a calendar date. A warning.
    Predictable,
}

impl PinRule {
    /// Whether the app should refuse the PIN. The other rules are for a warning the user may ignore.
    pub fn is_blocking(self) -> bool {
        self != Self::Predictable
    }
}

/// One finding of [`check_pins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinProblem {
    pub rule: PinRule,
    /// Whether `index` counts in `panic_pins`; otherwise it counts in `wallet_pins`.
    pub panic: bool,
    pub index: usize,
}

/// Checks a set of new PINs. `wallet_pins` are those that wipe nothing (the real PIN and every decoy PIN), `panic_pins`
/// the panic PINs. Returns every problem found, at most one per rule and PIN; an empty list means none.
///
/// Comparing PINs is for management screens, opened with the real PIN. For a PIN change from an ordinary session pass
/// only the new PIN: an answer that depends on other profiles would show that they exist.
///
/// PINs are compared as characters if they are UTF-8, otherwise as bytes.
pub fn check_pins(wallet_pins: &[&[u8]], panic_pins: &[&[u8]]) -> Vec<PinProblem> {
    let wallet: Vec<_> = wallet_pins.iter().map(|p| chars(p)).collect();
    let panic: Vec<_> = panic_pins.iter().map(|p| chars(p)).collect();
    let mut found = Vec::new();
    let all = wallet.iter().enumerate().map(|(i, p)| (false, i, p));
    let all: Vec<_> = all.chain(panic.iter().enumerate().map(|(i, p)| (true, i, p))).collect();
    for (n, &(is_panic, index, pin)) in all.iter().enumerate() {
        let mut add = |rule| found.push(PinProblem { rule, panic: is_panic, index });
        if pin.len() < MIN_PIN_LEN {
            add(PinRule::TooShort);
        }
        if all[..n].iter().any(|(_, _, earlier)| *earlier == pin) {
            add(PinRule::Repeated);
        }
        if is_panic {
            // An equal PIN is reported as repeated, not as close.
            let others = || wallet.iter().filter(|w| *w != pin);
            if others().any(|w| distance(pin, w) < MIN_PANIC_PIN_DISTANCE) {
                add(PinRule::PanicTooClose);
            }
            if others().any(|w| !w.is_empty() && !pin.is_empty() && (w.starts_with(pin) || pin.starts_with(w))) {
                add(PinRule::PanicPrefix);
            }
        }
        if predictable(pin) {
            add(PinRule::Predictable);
        }
    }
    found
}

fn chars(pin: &[u8]) -> Zeroizing<Vec<char>> {
    // Allocated once at full size, so that growing leaves no unwiped copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(pin.len()));
    match std::str::from_utf8(pin) {
        Ok(s) => out.extend(s.chars()),
        Err(_) => out.extend(pin.iter().map(|b| char::from(*b))),
    }
    out
}

/// The number of typing errors that turn `a` into `b`: a wrong, a missing or an extra character, or two neighbours
/// swapped, count one each, also when a character is typed between the swapped ones (Damerau-Levenshtein distance; the
/// simpler optimal string alignment counts that case as three).
fn distance(a: &[char], b: &[char]) -> usize {
    // rows[i][j] is the distance between the first i characters of `a` and the first j of `b`.
    let mut rows: Vec<Vec<usize>> = vec![(0..=b.len()).collect()];
    // For each character of `b`, the last earlier row (from 1) whose character of `a` equals it; 0 if there is none.
    let mut last_row = vec![0; b.len()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        // The last earlier column (from 1) whose character of `b` equals a[i - 1]; 0 if there is none.
        let mut last_col = 0;
        for j in 1..=b.len() {
            let same = a[i - 1] == b[j - 1];
            let wrong = rows[i - 1][j - 1] + usize::from(!same);
            let mut d = wrong.min(rows[i - 1][j] + 1).min(row[j - 1] + 1);
            let (k, l) = (last_row[j - 1], last_col);
            if k > 0 && l > 0 {
                // a[k - 1] and a[i - 1] swapped, what stood between them removed, what stands there in `b` typed.
                d = d.min(rows[k - 1][l - 1] + (i - k - 1) + 1 + (j - l - 1));
            }
            row.push(d);
            if same {
                last_col = j;
            }
        }
        for (seen, c) in last_row.iter_mut().zip(b) {
            if *c == a[i - 1] {
                *seen = i;
            }
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

/// Only PINs of ASCII digits are judged: this is no password meter.
fn predictable(pin: &[char]) -> bool {
    if pin.len() < 2 || !pin.iter().all(char::is_ascii_digit) {
        return false;
    }
    let d: Zeroizing<Vec<u32>> = Zeroizing::new(pin.iter().map(|c| *c as u32 - '0' as u32).collect());
    // Steps of 0, +1 or -1 all the way, with 9 and 0 as neighbours: 111111, 456789, 890123, 654321.
    let run = [0, 1, 9].iter().any(|step| d.windows(2).all(|w| (w[0] + step) % 10 == w[1]));
    // 121212, 123123, 12341234.
    let block = (2..=d.len() / 2).any(|n| d.len().is_multiple_of(n) && d.chunks(n).all(|c| *c == d[..n]));
    run || block || date(&d)
}

/// DDMMYY, MMDDYY and YYMMDD, and the same with a year from 1900 to 2099.
fn date(d: &[u32]) -> bool {
    let n = |from: usize, len: usize| d[from..from + len].iter().fold(0, |n, x| n * 10 + x);
    let day_month = |day: u32, month: u32| match month {
        2 => (1..=29).contains(&day),
        4 | 6 | 9 | 11 => (1..=30).contains(&day),
        1..=12 => (1..=31).contains(&day),
        _ => false,
    };
    let either = |at: usize| day_month(n(at, 2), n(at + 2, 2)) || day_month(n(at + 2, 2), n(at, 2));
    let year = |at: usize| (1900..2100).contains(&n(at, 4));
    match d.len() {
        6 => either(0) || day_month(n(4, 2), n(2, 2)),
        8 => (either(0) && year(4)) || (year(0) && day_month(n(6, 2), n(4, 2))),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(wallet: &[&'static str], panic: &[&'static str]) -> Vec<(PinRule, bool, usize)> {
        let bytes = |pins: &[&'static str]| pins.iter().map(|p| p.as_bytes()).collect::<Vec<_>>();
        check_pins(&bytes(wallet), &bytes(panic)).into_iter().map(|x| (x.rule, x.panic, x.index)).collect()
    }

    #[test]
    fn good_pins_have_no_problem() {
        assert_eq!(rules(&["482915", "135791"], &["246802"]), []);
        assert_eq!(rules(&[], &[]), []);
        assert_eq!(rules(&["correct horse battery"], &["тиха вода"]), []);
    }

    #[test]
    fn one_typing_error_counts_one() {
        for (typed, errors) in [
            ("482915", 0),
            ("482916", 1),  // a wrong digit
            ("48291", 1),   // a missing digit
            ("4829155", 1), // an extra digit
            ("482951", 1),  // two neighbours swapped
            ("482906", 2),
            ("842951", 2), // two swaps, four changed positions
            ("482806", 3),
            ("135791", 5),
        ] {
            let (a, b) = (chars(b"482915"), chars(typed.as_bytes()));
            assert_eq!(distance(&a, &b), errors, "{typed}");
            assert_eq!(distance(&b, &a), errors, "{typed}");
            let close = rules(&["482915"], &[typed]).contains(&(PinRule::PanicTooClose, true, 0));
            assert_eq!(close, (1..3).contains(&errors), "{typed}");
        }
        assert_eq!(distance(&chars(b""), &chars(b"123")), 3);
    }

    /// Every PIN that one typing error makes of `pin`, and `pin` itself.
    fn slips(pin: &str) -> std::collections::BTreeSet<String> {
        let pin: Vec<char> = pin.chars().collect();
        let mut out = std::collections::BTreeSet::new();
        let mut add = |edit: &dyn Fn(&mut Vec<char>)| {
            let mut typed = pin.clone();
            edit(&mut typed);
            out.insert(typed.into_iter().collect());
        };
        for i in 0..=pin.len() {
            for digit in '0'..='9' {
                add(&|p| p.insert(i, digit));
                if i < pin.len() {
                    add(&|p| p[i] = digit);
                }
            }
            if i < pin.len() {
                add(&|p| {
                    p.remove(i);
                });
            }
            if i + 1 < pin.len() {
                add(&|p| p.swap(i, i + 1));
            }
        }
        out
    }

    #[test]
    fn every_panic_pin_within_two_typing_errors_is_refused() {
        // 48 swapped, then a digit typed between the two or one between them left out.
        assert_eq!(rules(&["482915"], &["8042915"]), [(PinRule::PanicTooClose, true, 0)]);
        assert_eq!(rules(&["8042915"], &["482915"]), [(PinRule::PanicTooClose, true, 0)]);
        // Different digits, a repeated digit, a repeated block.
        for real in ["482915", "448291", "121314"] {
            let one = slips(real);
            for typed in one.iter().flat_map(|p| slips(p)).filter(|p| p != real) {
                let errors = if one.contains(&typed) { 1 } else { 2 };
                assert_eq!(distance(&chars(real.as_bytes()), &chars(typed.as_bytes())), errors, "{real} {typed}");
                let found = check_pins(&[real.as_bytes()], &[typed.as_bytes()]);
                assert!(found.iter().any(|x| x.rule == PinRule::PanicTooClose), "{real} {typed}");
            }
        }
    }

    #[test]
    fn a_character_of_several_bytes_is_one_typing_error() {
        assert_eq!(rules(&["вода-тиха"], &["вода-тихо"]), [(PinRule::PanicTooClose, true, 0)]);
        assert_eq!(rules(&["вода"], &[]), [(PinRule::TooShort, false, 0)], "8 bytes, 4 characters");
        assert_eq!(check_pins(&[&[0xff; 6]], &[&[0xfe; 6]]), [], "not UTF-8: compared as bytes");
    }

    #[test]
    fn every_panic_pin_is_compared_with_every_wallet_pin() {
        assert_eq!(rules(&["482915", "135791"], &["246802", "135792"]), [(PinRule::PanicTooClose, true, 1)]);
        // The real and a decoy PIN may be close, and two panic PINs too: neither slip destroys anything more.
        assert_eq!(rules(&["482915", "482916"], &["246802", "246803"]), []);
    }

    #[test]
    fn a_panic_pin_shares_no_beginning_with_another_pin() {
        assert_eq!(rules(&["4829157306"], &["482915"]), [(PinRule::PanicPrefix, true, 0)]);
        assert_eq!(rules(&["482915"], &["4829157306"]), [(PinRule::PanicPrefix, true, 0)]);
        assert_eq!(rules(&["482915"], &["48291573"]).len(), 2, "also too close");
        assert_eq!(rules(&["4829157306", "482915"], &[]), [], "neither wipes anything");
    }

    #[test]
    fn short_and_repeated_pins() {
        assert_eq!(rules(&["48291"], &[]), [(PinRule::TooShort, false, 0)]);
        assert_eq!(
            rules(&[""], &[""]),
            [(PinRule::TooShort, false, 0), (PinRule::TooShort, true, 0), (PinRule::Repeated, true, 0),]
        );
        assert_eq!(
            rules(&["482915", "482915"], &["482915"]),
            [(PinRule::Repeated, false, 1), (PinRule::Repeated, true, 0),]
        );
    }

    #[test]
    fn predictable_pins_are_only_a_warning() {
        for pin in [
            "111111", "123456", "456789", "890123", "654321", "210987", "121212", "123123", "12341234", "311299",
            "123199", "991231", "31121999", "12311999", "19991231",
        ] {
            assert_eq!(rules(&[pin], &[]), [(PinRule::Predictable, false, 0)], "{pin}");
        }
        for pin in ["482915", "135791", "246802", "445566", "310299", "31121899", "1234567x", "48291573"] {
            assert_eq!(rules(&[pin], &[]), [], "{pin}");
        }
        assert!(!PinRule::Predictable.is_blocking());
        assert!([PinRule::TooShort, PinRule::Repeated, PinRule::PanicTooClose, PinRule::PanicPrefix]
            .iter()
            .all(|r| r.is_blocking()));
    }

    /// The share the guides name: a warning that every second PIN sets off would be ignored.
    #[test]
    fn about_one_six_digit_pin_in_ten_is_predictable() {
        let n = (0..1_000_000).filter(|n| predictable(&chars(format!("{n:06}").as_bytes()))).count();
        assert!((80_000..120_000).contains(&n), "{n}");
    }
}
