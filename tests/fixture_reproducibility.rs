// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const EXPECTED_SHA256: &str = "efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd";

#[test]
fn clean_regeneration_twice_has_expected_stable_sha256() {
    let test_dir = TestDir::new();
    let first = test_dir.path().join("first fixture.elf");
    let second = test_dir.path().join("second fixture.elf");

    generate(&first);
    generate(&second);

    let first_bytes = fs::read(&first).expect("first generated fixture should be readable");
    let second_bytes = fs::read(&second).expect("second generated fixture should be readable");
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

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lucia-portkit-fixture-reproducibility-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("test directory should be created");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn generate(output: &Path) {
    let output_status = Command::new(env!("CARGO_BIN_EXE_lucia-fixture-generator"))
        .arg(output)
        .output()
        .expect("fixture generator should run");
    assert!(
        output_status.status.success(),
        "fixture generator failed: {}",
        String::from_utf8_lossy(&output_status.stderr)
    );
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
