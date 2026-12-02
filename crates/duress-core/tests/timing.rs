//! Statistical timing test (R11): an observer timing `unlock` must not learn whether the PIN was the real one, a
//! duress PIN, a panic PIN or a wrong one.
//!
//! Method (as in dudect): many timed unlocks per outcome, in random order, each on a fresh vault in a real file
//! (`FileStorage`, so writes and fsyncs are included), then Welch's t-test between every pair of outcomes. With
//! |t| > 4.5 the timing distributions differ with overwhelming confidence; dudect uses the same threshold.
//!
//! Two runs:
//! - with the minimum unlock duration, every pair must stay below the threshold;
//! - without it, the test must see the difference that the padding hides (a wrong PIN writes the file once, every
//!   successful outcome twice). This shows the test is able to detect a leak at all.
//!
//! These take tens of seconds, so they are `#[ignore]`d in the normal test run. CI runs them explicitly:
//! `cargo test -p duress-core --release --test timing -- --ignored --test-threads=1`.
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"135791";
const PANIC: &[u8] = b"246802";
const WRONG: &[u8] = b"999999";
const OUTCOMES: [(&str, &[u8]); 4] = [("real", PRIMARY), ("duress", DECOY), ("panic", PANIC), ("wrong", WRONG)];
/// dudect's threshold for "the distributions differ".
const T_THRESHOLD: f64 = 4.5;

/// Times `samples` unlocks per outcome, interleaved in a pseudo-random order, each on a freshly created vault.
fn measure(samples: usize, min_unlock: Duration) -> Vec<Vec<f64>> {
    let kdf = KdfParams { m_cost_kib: 4 * 1024, t_cost: 1, p_cost: 1 };
    let mut order: Vec<usize> = (0..OUTCOMES.len()).flat_map(|o| std::iter::repeat_n(o, samples)).collect();
    // Fisher–Yates with a fixed LCG: the order is mixed so drift (thermal, caches, disk) hits every outcome alike.
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for i in (1..order.len()).rev() {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        order.swap(i, (x >> 33) as usize % (i + 1));
    }

    let mut times = vec![Vec::with_capacity(samples); OUTCOMES.len()];
    for o in order {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c7");
        let v =
            Vault::new(FileStorage::new(&path), VaultOptions { device_secret: None, min_unlock_duration: min_unlock });
        let mut admin = v
            .create(CreateOptions { kdf, max_attempts: 0 }, PRIMARY, Profile::new(b"real".to_vec(), b"{}".to_vec()))
            .unwrap();
        let decoy = admin.add_decoy(DECOY, Profile::new(b"decoy".to_vec(), b"{}".to_vec())).unwrap();
        admin.add_panic(PANIC, decoy, &[]).unwrap();
        drop(admin);

        let start = Instant::now();
        let result = v.unlock(OUTCOMES[o].1);
        let elapsed = start.elapsed();
        assert_eq!(result.is_ok(), o != 3, "unexpected result for {}", OUTCOMES[o].0);
        times[o].push(elapsed.as_secs_f64() * 1e3);
    }
    times
}

fn mean_var(xs: &[f64]) -> (f64, f64) {
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    (mean, var)
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let (ma, va) = mean_var(a);
    let (mb, vb) = mean_var(b);
    let se = (va / a.len() as f64 + vb / b.len() as f64).sqrt();
    if se == 0.0 {
        // Both samples constant: equal means give 0, different means are completely separated.
        if ma == mb {
            0.0
        } else {
            (ma - mb).signum() * f64::INFINITY
        }
    } else {
        (ma - mb) / se
    }
}

fn median(xs: &[f64]) -> f64 {
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    s[s.len() / 2]
}

/// Prints the medians and all pairwise t values, and returns the largest |t| with its pair.
fn report(label: &str, times: &[Vec<f64>]) -> (f64, &'static str, &'static str) {
    println!("{label}");
    for (i, (name, _)) in OUTCOMES.iter().enumerate() {
        println!("  {name:>6}: median {:8.3} ms, n = {}", median(&times[i]), times[i].len());
    }
    let mut worst = (0.0, "", "");
    for i in 0..OUTCOMES.len() {
        for j in i + 1..OUTCOMES.len() {
            let t = welch_t(&times[i], &times[j]);
            println!("  t({} vs {}) = {t:+.2}", OUTCOMES[i].0, OUTCOMES[j].0);
            if t.abs() > worst.0 {
                worst = (t.abs(), OUTCOMES[i].0, OUTCOMES[j].0);
            }
        }
    }
    worst
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn padded_unlock_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120));
    let (t, a, b) = report("with the minimum unlock duration (120 ms)", &times);
    assert!(t < T_THRESHOLD, "unlock time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn unpadded_unlock_time_is_detectably_different() {
    let times = measure(60, Duration::ZERO);
    let (t, a, b) = report("without the minimum unlock duration", &times);
    assert!(
        t > T_THRESHOLD,
        "the test should see the leak that padding hides, but the largest |t| was {t:.2} ({a} vs {b})"
    );
}
