// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;

#[allow(dead_code)]
mod common;

use common::TestDir;

const EXPECTED_SHA256: &str = "efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd";

#[test]
fn clean_regeneration_twice_has_expected_stable_sha256() {
    let test_dir = TestDir::new("fixture", "reproducibility");
    let first_bytes = generate(&test_dir, "first");
    let second_bytes = generate(&test_dir, "second");
    assert_eq!(first_bytes, second_bytes);
    assert_eq!(sha256(&first_bytes), EXPECTED_SHA256);
    assert_eq!(sha256(&second_bytes), EXPECTED_SHA256);

    let checked_in = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("lucia-minimal.elf"),
    )
    .expect("checked-in fixture should be readable");
    assert_eq!(
        checked_in, first_bytes,
        "checked-in fixture drifted from the deterministic generator"
    );
}

fn generate(test_dir: &TestDir, name: &str) -> Vec<u8> {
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
    fs::read(
        root.join("tests")
            .join("fixtures")
            .join("lucia-minimal.elf"),
    )
    .expect("generated fixture should be readable")
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
