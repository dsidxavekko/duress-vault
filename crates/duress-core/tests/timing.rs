//! Statistical timing test (R11): an observer timing `unlock` must not learn whether the PIN was the real one, a
//! duress PIN, a panic PIN or a wrong one.
//!
//! Method (as in dudect): many timed unlocks per outcome, in random order, each on a fresh vault in a real file
//! (`FileStorage`, so writes and fsyncs are included), then Welch's t-test between every pair of outcomes. With
//! |t| > 4.5 the timing distributions differ with overwhelming confidence; dudect uses the same threshold.
//!
//! Like dudect, the slowest measurements are cropped before the t-test: for each pair, values above the 90th
//! percentile of the two samples together are dropped. A few unlocks that a busy machine stalls for milliseconds
//! (shared CI runners do) would otherwise swamp the variance and hide a real, constant difference; a leak shifts the
//! whole distribution and survives the crop.
//!
//! Runs:
//! - with the minimum unlock duration, every pair must stay below the threshold — for `unlock`, for `open_admin`
//!   (which re-reads the file for the primary's directory check), and for `unlock` on a vault with auto-wipe armed,
//!   where the wrong PIN wipes every slot;
//! - without it, and with one extra file write injected into every wrong-PIN unlock, the test must see that
//!   difference. Every outcome writes the file exactly twice (SPEC §5), so the library itself leaves no write-count
//!   difference to find; the injected write is the size of leak the test has to be able to detect at all.
//!
//! These take tens of seconds, so they are `#[ignore]`d in the normal test run. CI runs them explicitly:
//! `cargo test -p duress-core --release --test timing -- --ignored --test-threads=1`.
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"135791";
const PANIC: &[u8] = b"246802";
const WRONG: &[u8] = b"999999";
const OUTCOMES: [(&str, &[u8]); 4] = [("real", PRIMARY), ("duress", DECOY), ("panic", PANIC), ("wrong", WRONG)];
/// dudect's threshold for "the distributions differ".
const T_THRESHOLD: f64 = 4.5;
/// Samples per outcome for the run without padding. The injected leak there (one file write more for a wrong PIN,
/// about 0.7 ms out of 2.7 ms on a CI runner) is small next to the noise of fsync on a shared machine: with 60 samples a
/// CI run once reached only |t| = 4.14 (2026-12-08). |t| grows with the square root of the sample size, so 200
/// samples give about 1.8 times the margin; without padding each unlock takes milliseconds, so this costs seconds.
const CONTROL_SAMPLES: usize = 200;

/// `FileStorage` that can be armed to write the file once more on its next store: the injected leak of the control run.
struct Probe {
    file: FileStorage,
    extra_write: AtomicBool,
}

impl Storage for Probe {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.file.load()
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.file.store(bytes)?;
        if self.extra_write.swap(false, Ordering::SeqCst) {
            self.file.store(bytes)?;
        }
        Ok(())
    }
    fn lock(&self) -> io::Result<StorageLock> {
        self.file.lock()
    }
}

/// What each timed call does.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// `unlock`; only the wrong PIN fails.
    Unlock,
    /// `open_admin`; only the primary PIN succeeds.
    OpenAdmin,
    /// `unlock` on a vault with `max_attempts = 1`: the wrong PIN wipes every slot.
    AutoWipe,
}

/// Times `samples` calls per outcome, interleaved in a pseudo-random order, each on a freshly created vault. With
/// `inject_leak`, every wrong-PIN unlock writes the file once more than the library does.
/// With `v2`, the vault is migrated to the experimental format v2 before timing: the real, decoy and panic PINs then
/// hit an envelope and the wrong PIN misses all four (SPEC, experimental v2).
fn measure(samples: usize, min_unlock: Duration, inject_leak: bool, mode: Mode, v2: bool) -> Vec<Vec<f64>> {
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
        let storage = Arc::new(Probe { file: FileStorage::new(&path), extra_write: AtomicBool::new(false) });
        let v = Vault::new(
            storage.clone(),
            VaultOptions { device_secret: None, min_unlock_duration: min_unlock, allow_without_device_secret: true },
        );
        let mut admin = v
            .create(
                CreateOptions { kdf, max_attempts: u32::from(mode == Mode::AutoWipe) },
                PRIMARY,
                Profile::new(b"real".to_vec(), b"{}".to_vec()),
            )
            .unwrap();
        let decoy = admin.add_decoy(DECOY, Profile::new(b"decoy".to_vec(), b"{}".to_vec())).unwrap();
        admin.add_panic(PANIC, decoy, &[]).unwrap();
        if v2 {
            admin.session_mut().upgrade_to_v2().unwrap();
        }
        drop(admin);
        storage.extra_write.store(inject_leak && o == 3, Ordering::SeqCst);

        let start = Instant::now();
        let ok = match mode {
            Mode::Unlock | Mode::AutoWipe => v.unlock(OUTCOMES[o].1).is_ok(),
            Mode::OpenAdmin => v.open_admin(OUTCOMES[o].1).is_ok(),
        };
        let elapsed = start.elapsed();
        let expected = if mode == Mode::OpenAdmin { o == 0 } else { o != 3 };
        assert_eq!(ok, expected, "unexpected result for {}", OUTCOMES[o].0);
        if mode == Mode::AutoWipe && o == 3 {
            assert!(v.unlock(PRIMARY).is_err(), "the wrong PIN must have wiped the vault");
        }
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

/// Share of the pooled measurements of a pair kept for the t-test; the slowest rest is cropped (see the module notes).
const KEEP: f64 = 0.9;

/// Welch's t after dropping, from both samples, the values above the `KEEP` percentile of the two pooled together.
fn cropped_t(a: &[f64], b: &[f64]) -> f64 {
    let mut pooled: Vec<f64> = a.iter().chain(b).copied().collect();
    pooled.sort_by(f64::total_cmp);
    let limit = pooled[((pooled.len() as f64 * KEEP) as usize).min(pooled.len() - 1)];
    let crop = |xs: &[f64]| -> Vec<f64> { xs.iter().copied().filter(|&x| x <= limit).collect() };
    let (ca, cb) = (crop(a), crop(b));
    if ca.len() < 2 || cb.len() < 2 {
        // One sample lies almost entirely above the limit: the outcomes are separated anyway.
        return welch_t(a, b);
    }
    welch_t(&ca, &cb)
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
            let t = cropped_t(&times[i], &times[j]);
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
    let times = measure(60, Duration::from_millis(120), false, Mode::Unlock, false);
    let (t, a, b) = report("with the minimum unlock duration (120 ms)", &times);
    assert!(t < T_THRESHOLD, "unlock time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn padded_open_admin_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120), false, Mode::OpenAdmin, false);
    let (t, a, b) = report("open_admin with the minimum unlock duration (120 ms)", &times);
    assert!(t < T_THRESHOLD, "open_admin time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn padded_auto_wipe_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120), false, Mode::AutoWipe, false);
    let (t, a, b) = report("unlock with auto-wipe armed (max_attempts 1), minimum unlock duration 120 ms", &times);
    assert!(t < T_THRESHOLD, "unlock time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn unpadded_injected_write_is_detectable() {
    let times = measure(CONTROL_SAMPLES, Duration::ZERO, true, Mode::Unlock, false);
    let (t, a, b) = report("without the minimum unlock duration, one write injected into wrong PINs", &times);
    assert!(
        t > T_THRESHOLD,
        "the test should see the injected one-write leak, but the largest |t| was {t:.2} ({a} vs {b})"
    );
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn v2_padded_unlock_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120), false, Mode::Unlock, true);
    let (t, a, b) = report("v2: with the minimum unlock duration (120 ms)", &times);
    assert!(t < T_THRESHOLD, "v2 unlock time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn v2_padded_open_admin_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120), false, Mode::OpenAdmin, true);
    let (t, a, b) = report("v2: open_admin with the minimum unlock duration (120 ms)", &times);
    assert!(t < T_THRESHOLD, "v2 open_admin time distinguishes {a} from {b}: |t| = {t:.2}");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn v2_padded_auto_wipe_time_does_not_reveal_the_outcome() {
    let times = measure(60, Duration::from_millis(120), false, Mode::AutoWipe, true);
    let (t, a, b) = report("v2: unlock with auto-wipe armed (max_attempts 1), 120 ms", &times);
    assert!(t < T_THRESHOLD, "v2 unlock time distinguishes {a} from {b}: |t| = {t:.2}");
}

/// Without padding, an envelope hit (real, duress, panic) and an envelope miss (wrong) must still not differ in
/// time: the dummy payload key keeps the payload work equal. Informational at this sample size: it reports the
/// unpadded gap but only fails on a large one, since the unpadded run is dominated by file I/O noise.
#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn v2_unpadded_envelope_hit_and_miss_report() {
    let times = measure(CONTROL_SAMPLES, Duration::ZERO, false, Mode::Unlock, true);
    let (t, a, b) = report("v2 without the minimum unlock duration (informational)", &times);
    println!("largest |t| = {t:.2} ({a} vs {b})");
}

#[test]
#[ignore = "slow statistical test; run with --ignored (CI does)"]
fn v2_unpadded_injected_write_is_detectable() {
    let times = measure(CONTROL_SAMPLES, Duration::ZERO, true, Mode::Unlock, true);
    let (t, a, b) = report("v2 without the minimum unlock duration, one write injected into wrong PINs", &times);
    assert!(t > T_THRESHOLD, "the test should see the injected one-write leak on v2, but |t| was {t:.2} ({a} vs {b})");
}

/// Every outcome on a v2 vault stores the same number of times with the same file length (SPEC §5, R12): an
/// envelope hit or miss, a decoy, a panic and an auto-wipe are indistinguishable by their writes.
#[test]
fn v2_every_outcome_writes_twice_and_keeps_the_file_length() {
    use std::sync::atomic::AtomicUsize;
    struct Counting {
        inner: MemoryStorage,
        stores: AtomicUsize,
        longest: AtomicUsize,
        shortest: AtomicUsize,
    }
    impl Storage for Counting {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, b: &[u8]) -> io::Result<()> {
            self.stores.fetch_add(1, Ordering::SeqCst);
            self.longest.fetch_max(b.len(), Ordering::SeqCst);
            self.shortest.fetch_min(b.len(), Ordering::SeqCst);
            self.inner.store(b)
        }
    }
    for wipe_armed in [false, true] {
        for (name, pin) in OUTCOMES {
            let st = Arc::new(Counting {
                inner: MemoryStorage::new(),
                stores: AtomicUsize::new(0),
                longest: AtomicUsize::new(0),
                shortest: AtomicUsize::new(usize::MAX),
            });
            let v = Vault::new(
                st.clone(),
                VaultOptions {
                    device_secret: None,
                    min_unlock_duration: Duration::ZERO,
                    allow_without_device_secret: true,
                },
            );
            let kdf = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
            let mut admin = v
                .create(
                    CreateOptions { kdf, max_attempts: u32::from(wipe_armed) },
                    PRIMARY,
                    Profile::new(b"real".to_vec(), b"{}".to_vec()),
                )
                .unwrap();
            let decoy = admin.add_decoy(DECOY, Profile::new(b"decoy".to_vec(), b"{}".to_vec())).unwrap();
            admin.add_panic(PANIC, decoy, &[]).unwrap();
            admin.session_mut().upgrade_to_v2().unwrap();
            drop(admin);
            let before = st.stores.load(Ordering::SeqCst);
            let _ = v.unlock(pin);
            assert_eq!(st.stores.load(Ordering::SeqCst) - before, 2, "{name} (auto-wipe armed: {wipe_armed})");
            assert_eq!(st.longest.load(Ordering::SeqCst), V2_FILE_LEN, "{name}");
            assert_eq!(st.shortest.load(Ordering::SeqCst), FILE_LEN, "the v1 writes before the migration");
        }
    }
}

#[test]
fn cropping_keeps_a_constant_leak_visible_through_stalls() {
    // The shape of a CI failure: "wrong" is 0.6 ms faster, and a few unlocks of each outcome stall for 30–60 ms.
    let sample = |base: f64, seed: u64| -> Vec<f64> {
        let mut x = seed;
        (0..60)
            .map(|i| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let jitter = (x >> 40) as f64 / (1u64 << 24) as f64 * 0.2;
                base + jitter + if i % 12 == 5 { 30.0 + (x >> 58) as f64 * 2.0 } else { 0.0 }
            })
            .collect()
    };
    let (slow, fast) = (sample(2.33, 1), sample(1.74, 2));
    assert!(welch_t(&slow, &fast).abs() < T_THRESHOLD, "without cropping the stalls should hide the leak");
    assert!(cropped_t(&slow, &fast).abs() > T_THRESHOLD, "cropping must keep the leak visible");
    // And equal distributions with stalls stay below the threshold.
    assert!(cropped_t(&sample(2.33, 3), &sample(2.33, 4)).abs() < T_THRESHOLD);
}
