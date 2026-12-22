# Test fixtures

The fixtures are synthetic Lucia-owned x86-64 ELF artifacts. They contain no Sony, PlayStation, game, firmware, key, SDK, or upstream project material. They exercise conversion and launch orchestration only; they are not games and must not be treated as boot evidence.

## Fixture artifacts

- `lucia-minimal.elf`: standalone fixture whose machine-code payload is `xor eax, eax; ret`.
- `multi-module/lucia-module-root.elf`: root ELF with one synthetic dynamic import.
- `multi-module/sce_module/lucia-module.prx`: separate synthetic module exporting that import. The module function returns exit status 42 when called by the converted root.

The multi-module layout follows AnyPS5's standard `sce_module/` discovery layout. Conversion evidence is still not boot evidence.

## Reproducing the fixtures

The fixtures are generated deterministically by `src/bin/lucia-fixture-generator.rs`; they are not hand-edited binaries and do not require an assembler, linker, SDK, game content, firmware, keys, or upstream project files.

From a clean checkout, regenerate them with Rust 1.88.0 or newer and the matching Cargo release (the crate MSRV in `Cargo.toml`):

```powershell
cargo run --locked --bin lucia-fixture-generator
```

Run from the repository root, the generator overwrites only the canonical checked-in fixture paths. It has no timestamp, host-path, random, or network input. Expected SHA-256 values:

```text
efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd  lucia-minimal.elf
781f8a7cf286b72a5b97f574230c0074bce5c1c7260b0470b16bf5b23f6ee381  multi-module/lucia-module-root.elf
522acbe524efcbdf5c2b52b8da4a8c0c71d069552701628fc514efc2a850fb52  multi-module/sce_module/lucia-module.prx
```

`cargo test --locked --test fixture_reproducibility` regenerates every fixture twice in temporary directories, compares bytes and SHA-256 values, and fails if a checked-in fixture drifts from the generator. The focused fixture-reproducibility CI job runs that test on Windows; it does not run AnyPS5 conversion and does not use proprietary inputs.
