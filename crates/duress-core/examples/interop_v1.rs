// Synthetic file exchange for scripts/interop-v1.sh only.
use duress_core::{CreateOptions, FileStorage, KdfParams, Profile, Vault, VaultOptions};
use std::time::Duration;

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let vault = Vault::new(
        FileStorage::new(&args[2]),
        VaultOptions { device_secret: Some([42; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() },
    );
    let pin = b"482915";
    let settings = args[3].as_bytes();
    if args[1] == "write" {
        let config = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
        vault.create(config, pin, Profile::new(vec![0, 128, 255], settings.to_vec())).unwrap();
    } else {
        let profile = vault.unlock(pin).unwrap();
        assert_eq!(profile.secret(), &[0, 128, 255]);
        assert_eq!(profile.settings(), settings);
    }
}
