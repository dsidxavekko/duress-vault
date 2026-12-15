// Compiled against each released writer by scripts/check-v1-writers.sh.
use duress_core::*;
use std::sync::Arc;
use std::time::Duration;

fn main() {
    testing::with_seed([17; 32], || {
        let storage = Arc::new(MemoryStorage::default());
        let mut options = VaultOptions::default();
        options.device_secret = Some([42; 32]);
        options.min_unlock_duration = Duration::ZERO;
        let vault = Vault::new(storage.clone(), options);
        let config = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
        let profile = |n| Profile::new(vec![n; 32], vec![n; 4]);
        let mut admin = vault.create(config, b"482915", profile(1)).unwrap();
        let other = admin.add_decoy(b"1379", profile(2)).unwrap();
        admin.add_panic(b"0000", other, &[]).unwrap();
        std::fs::write(std::env::args_os().nth(1).unwrap(), storage.load().unwrap().unwrap()).unwrap();
    });
}
