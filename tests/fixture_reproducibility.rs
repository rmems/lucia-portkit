// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[allow(dead_code)]
mod common;

use common::TestDir;

const ARTIFACTS: [(&str, &str); 3] = [
    (
        "lucia-minimal.elf",
        "efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd",
    ),
    (
        "multi-module/lucia-module-root.elf",
        "781f8a7cf286b72a5b97f574230c0074bce5c1c7260b0470b16bf5b23f6ee381",
    ),
    (
        "multi-module/sce_module/lucia-module.prx",
        "522acbe524efcbdf5c2b52b8da4a8c0c71d069552701628fc514efc2a850fb52",
    ),
];

#[test]
fn clean_regeneration_twice_has_expected_stable_sha256() {
    let test_dir = TestDir::new("fixture", "reproducibility");
    let first = generate(&test_dir, "first");
    let second = generate(&test_dir, "second");
    assert_eq!(first, second);

    for ((relative_path, expected_hash), bytes) in ARTIFACTS.iter().zip(&first) {
        assert_eq!(
            sha256(bytes),
            *expected_hash,
            "hash mismatch for {relative_path}"
        );
        let checked_in = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("fixtures")
                .join(relative_path),
        )
        .expect("checked-in fixture should be readable");
        assert_eq!(
            &checked_in, bytes,
            "checked-in fixture drifted from the deterministic generator: {relative_path}"
        );
    }
}

fn generate(test_dir: &TestDir, name: &str) -> Vec<Vec<u8>> {
    let root = test_dir.path().join(name);
    fs::create_dir_all(root.join("tests").join("fixtures"))
        .expect("fixture directory should exist");
    let output_status = Command::new(env!("CARGO_BIN_EXE_lucia-fixture-generator"))
        .current_dir(&root)
        .output()
        .expect("fixture generator should run");
    assert!(
        output_status.status.success(),
        "fixture generator failed: {}",
        String::from_utf8_lossy(&output_status.stderr)
    );
    ARTIFACTS
        .iter()
        .map(|(relative_path, _)| generated_path(&root, relative_path))
        .map(|path| fs::read(path).expect("generated fixture should be readable"))
        .collect()
}

fn generated_path(root: &Path, relative_path: &str) -> PathBuf {
    root.join("tests").join("fixtures").join(relative_path)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
