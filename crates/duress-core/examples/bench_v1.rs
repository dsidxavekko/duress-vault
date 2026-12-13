// End-to-end v1 operations on synthetic in-memory data. Run with --release.
use duress_core::{CreateOptions, MemoryStorage, Profile, Vault, VaultOptions};
use std::time::{Duration, Instant};

fn measure(name: &str, batch: u128, mut operation: impl FnMut()) {
    operation();
    let mut samples = [0; 11];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..batch {
            operation();
        }
        *sample = start.elapsed().as_micros() / batch;
    }
    samples.sort_unstable();
    println!("{name} {}", samples[samples.len() / 2]);
}

fn main() {
    let new_vault = || {
        Vault::new(
            MemoryStorage::default(),
            VaultOptions { device_secret: Some([42; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() },
        )
    };
    let create = |vault: &Vault| {
        vault.create(CreateOptions::default(), b"482915", Profile::new(vec![1; 32], vec![2; 64])).unwrap();
    };
    measure("create", 1, || create(&new_vault()));
    let vault = new_vault();
    create(&vault);
    measure("unlock", 1, || {
        vault.unlock(b"482915").unwrap();
    });
    let mut session = vault.unlock(b"482915").unwrap();
    // This operation is short enough that scheduling noise can dominate individual samples.
    let mut value = 2u8;
    measure("settings", 50, || {
        value = value.wrapping_add(1);
        session.set_settings(vec![value; 64]).unwrap();
    });
}
