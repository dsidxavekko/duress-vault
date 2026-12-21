//! Regenerates `test-vectors/v1/*.json` and `test-vectors/v2/*.json`:
//! `cargo run -p duress-core --example gen_vectors --features insecure-test-rng`

#[path = "../tests/common/vectors.rs"]
mod vectors;

fn main() {
    for (version, scenarios) in [("v1", vectors::scenarios()), ("v2", vectors::scenarios_v2())] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors").join(version);
        std::fs::create_dir_all(&dir).unwrap();
        for s in scenarios {
            let path = dir.join(format!("{}.json", s.name));
            let mut text = serde_json::to_string_pretty(&vectors::run(&s)).unwrap();
            text.push('\n');
            std::fs::write(&path, text).unwrap();
            println!("wrote {}", path.display());
        }
    }
}
