# Test fixtures

`lucia-minimal.elf` is a synthetic Lucia-owned x86-64 ELF fixture. It contains no Sony, PlayStation, game, firmware, key, SDK, or upstream project material. Its only machine-code payload is a trivial `xor eax, eax; ret` sequence inside a minimal ELF layout, making it redistributable and suitable for public CI.

The fixture exists to exercise conversion orchestration. It is not a game, does not demonstrate gameplay, and must not be treated as boot evidence.

## Reproducing the fixture

The fixture is generated deterministically by `src/bin/lucia-fixture-generator.rs`; it is not a hand-edited binary and does not require an assembler, linker, SDK, game content, firmware, keys, or upstream project files.

From a clean checkout, regenerate it with Rust 1.88.0 or newer and the matching Cargo release (the crate MSRV in `Cargo.toml`):

```powershell
cargo run --locked --bin lucia-fixture-generator -- .\tests\fixtures\lucia-minimal.elf
```

Run from the repository root, the generator overwrites only the canonical checked-in fixture path. It has no timestamp, host-path, random, or network input, so repeated runs must produce exactly 20,480 bytes with SHA-256:

```text
efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd
```

On PowerShell, verify the checked-in artifact with:

```powershell
(Get-FileHash .\tests\fixtures\lucia-minimal.elf -Algorithm SHA256).Hash.ToLowerInvariant()
```

`cargo test --locked --test fixture_reproducibility` regenerates the fixture twice in temporary directories, compares the bytes and SHA-256 values, and fails if the checked-in fixture drifts from the generator. The focused fixture-reproducibility CI job runs that test on Windows; it does not run AnyPS5 conversion and does not use proprietary inputs.
