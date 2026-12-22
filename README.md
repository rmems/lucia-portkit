# Lucia PortKit

Experimental Windows-first Rust tooling for PS5-to-PC interoperability research. GTA VI is the first research target; gameplay is not supported today.

Lucia PortKit is an orchestration and evidence harness. It is not a PS5 translation layer, emulator, recompiler, or replacement for [AnyPS5](https://github.com/boykopovar/AnyPS5).

## What works today

**Nothing is booted or playable yet.** Conversion and launch orchestration exist for the synthetic fixture, but launch evidence alone never implies boot or gameplay.

| Area | Status today | Tracking |
| --- | --- | --- |
| Rust CLI input validation | Implemented; validates explicit input and work-directory paths without invoking a backend | [#2](https://github.com/rmems/lucia-portkit/issues/2) |
| AnyPS5 conversion pipeline and provenance manifest | Implemented for a pinned external relinker; tested with a synthetic fixture and stub failure cases | [#3](https://github.com/rmems/lucia-portkit/issues/3) |
| Synthetic fixture reproducibility | Implemented deterministic generator with expected-hash regression coverage and a focused Windows CI job | [#11](https://github.com/rmems/lucia-portkit/issues/11) |
| Converted-fixture launch diagnostics | Implemented for direct no-shell launch with stdout/stderr, exit, elapsed-time, and timeout evidence | [#4](https://github.com/rmems/lucia-portkit/issues/4) |
| Clean Windows CI workflow | Implemented for validation, pinned-backend conversion, launch, expected-output verification, and non-proprietary evidence publication | [#5](https://github.com/rmems/lucia-portkit/issues/5) |
| GTA VI first boot research | Blocked on v0.1 and suitable lawful inputs | [#6](https://github.com/rmems/lucia-portkit/issues/6) |
| RTX 5080 frame-time baseline | Blocked on repeatable rendered gameplay | [#7](https://github.com/rmems/lucia-portkit/issues/7) |

## Project scope

Lucia PortKit owns only the Rust orchestration layer:

1. validate explicit user-supplied input and work-directory paths;
2. invoke a separately installed, explicitly selected backend executable;
3. record backend, input, output, and result provenance in a versioned manifest;
4. launch converted artifacts without elevation or shell interpolation;
5. capture stdout, stderr, exit status, elapsed time, and target-specific evidence;
6. publish reproducible CI and performance evidence without proprietary inputs.

[AnyPS5](https://github.com/boykopovar/AnyPS5) is a replaceable external backend. It provides the relinker, system libraries, graphics translation, and shader recompilation. Lucia must not absorb those responsibilities.

[GTAVI-Recomp](https://github.com/JamesCicada/GTAVI-Recomp) is a research reference for GTA VI compatibility planning, legal boundaries, test structure, and progress reporting. Lucia does not duplicate its game-specific research program.

## Supported inputs

### Supported today

The `validate` command accepts an explicit input path and work-directory path. The input must be an existing regular file with a `.elf` or `.bin` extension and ELF magic bytes. The work directory must already exist. Validation is read-only and does not invoke a backend.

```powershell
lucia-portkit validate --input ".\fixture input.elf" --work-dir ".\work dir"
```

The `convert` command accepts the same input contract plus an explicitly selected AnyPS5 relinker executable and expected backend revision:

```powershell
lucia-portkit convert --input ".\fixture input.elf" --work-dir ".\work dir" --backend "C:\tools\anyps5\relinker-v0.1.5.exe" --backend-revision "62bd7dd61e2b8a7a59262c4c145edff549bae5b9" --version-timeout-seconds 30 --conversion-timeout-seconds 3600
```

Lucia validates input, backend, and output paths before launching the backend. It then checks `relinker --version` before conversion. The backend runs as a direct external process with `--windows --no-patches`; `--skip-sce-module` is added only when sibling `sce_module/`, `sce_modules/`, and `prx/` directories contain no direct regular ELF module inputs; non-ELF files and already converted `.guest.prx` artifacts are ignored. No shell, downloader, copied upstream source, linked upstream library, or automatically discovered patch file is used. `--backend-revision` must be a 7-to-40-character hexadecimal commit revision, not a branch or tag name. Version probing and conversion have separate positive-second timeout limits: `--version-timeout-seconds` defaults to 30 and `--conversion-timeout-seconds` defaults to 3600. Expiry terminates the backend process tree and is classified separately as `backend_version_timeout` or `backend_conversion_timeout`. Conversion artifacts are deterministic inside the work directory, and existing output, log, or manifest files are rejected rather than overwritten. A work-directory `.conversion.lock` serializes conversions so concurrently produced root or module artifacts cannot interleave; pre-existing converted module outputs are rejected rather than reused. The `sce_module` and `sce_modules` aliases are mutually exclusive when populated with ELF modules. Bundled conversion stages the ELF and discovered modules, so optional artwork beside the original executable is omitted from the Windows executable.

A successful conversion writes `<input-stem>.converted.exe` plus `<input-stem>.conversion-manifest.json` and stdout/stderr logs. Backend stdout/stderr stream directly to those log files rather than accumulating in memory; the manifest declares `logs.capture: "streamed"` and the bounded diagnostic prefix size. Version output longer than the 8 KiB parse bound is rejected rather than trusted as complete. The backend writes `<input-stem>.converted.partial.exe`, which Lucia validates before publishing it through an atomic no-clobber operation. The work directory's filesystem is checked for no-clobber publication support before the backend launches; unsupported filesystems are rejected with an actionable error. Failed conversions do not publish the final artifact. A successful backend exit is still a failed conversion when an expected converted module output is missing. Backup copies whose names extend another ELF module in the same directory and share its nonempty SONAME are recorded in provenance but do not require outputs because the pinned AnyPS5 backend intentionally skips those duplicates; prefix-named modules without a SONAME still require outputs. Generated module outputs are removed when conversion does not complete successfully. The manifest schema is versioned with `schema_version: 3` and records the expected and reported backend revision, executable path and SHA-256, input and output paths/hashes/sizes, every discovered module input and converted module output path/hash/size, command arguments, timeout policy, log capture mode, publication mode, result, timeout state, failure classification, elapsed time, and whether the backend was declared a test stub with `--stub-backend`.

The `launch` command starts a converted artifact directly without shell interpolation or an elevation request:

```powershell
lucia-portkit launch --artifact ".\work dir\fixture input.converted.exe" --work-dir ".\work dir" --timeout-seconds 30 --expect-stdout "Transferring control to ELF entry point`n" --expect-exit-code 0
```

Launch evidence is deterministic inside the work directory: `<artifact-stem>.launch-manifest.json` plus stdout/stderr logs. The versioned manifest records the artifact path, SHA-256 and size, direct command shape, timeout limit, elapsed time, exit status when available, outcome (`completed`, `timeout`, `launch_failure`, or `wait_failure`), failure classification, optional expected stdout, and expected exit status (default 0, override with `--expect-exit-code`). Existing launch logs or manifests are rejected rather than overwritten. An exit status different from the expectation is a completed run but a failed launch result; timeout, spawn failure, and wait failure are separate classifications. On Windows, Lucia assigns the artifact to a kill-on-close job object so descendant processes do not outlive either completion or timeout. The synthetic converted fixture's expected smoke output is `Transferring control to ELF entry point` followed by a newline.

`tests/fixtures/lucia-minimal.elf` is the redistributable standalone synthetic fixture. `tests/fixtures/multi-module/` contains a separate root ELF and synthetic `sce_module/lucia-module.prx`; the root dynamically imports the module, and the converted fixture is expected to print the smoke output and exit with status 42. Both layouts contain no Sony, game, firmware, key, SDK, or upstream project material. They exercise orchestration only; they are not games and are not boot evidence. `tests/fixtures/README.md` documents the deterministic regeneration command, Rust tool version, expected SHA-256 values, and focused Windows CI drift check.

### Windows CI evidence

The v0.1 end-to-end workflow is exercised by Windows CI. The Rust validation job is explicitly labeled as using only stub-backend tests, while the separate end-to-end job provisions the pinned AnyPS5 v0.1.5 backend outside Lucia, verifies the backend SHA-256, validates, converts, launches the synthetic fixture, verifies expected output, and publishes only manifests and non-proprietary text logs. The synthetic fixture is reproducible from its deterministic generator. Validation failures must reject missing files, unsupported formats, and unsafe outputs before starting any backend process.

The backend is never downloaded automatically by the conversion pipeline. The operator or CI environment must install or select it explicitly.

### Future retail-game research

Retail-game research may use only suitable, lawfully available inputs supplied by the user. The project does not provide, link to, or explain how to obtain game content, firmware, decryption keys, entitlements, PS5 backups, Sony SDK material, or extracted assets.

A converted executable is derived from its input. It must remain on the user's machine and must not be committed, uploaded to CI artifacts, attached to issues, published in releases, or otherwise distributed.

## Compatibility language

These terms have separate meanings. A later stage never redefines an earlier failure as success.

| Term | Meaning | Minimum evidence |
| --- | --- | --- |
| **Converted** | The pinned backend produced the expected native artifact for a supported input. Conversion success says nothing about whether the artifact runs. | Versioned manifest with backend tag or commit, backend executable identity, input hash, output hash, conversion command/result, and failure classification. Negative tests use a stub backend. |
| **Launched** | The converted artifact was started without elevation or shell interpolation. Launch success says nothing about reaching gameplay. | stdout, stderr, exit status, elapsed time, timeout classification, and actionable diagnostics. |
| **Booted** | The artifact reached a target-specific documented stage beyond process launch. For the v0.1 fixture this is the fixture's expected output; for GTA VI it is a separately recorded first-boot stage. | Two runs reproduce the same stage with the same input revision, backend revision, settings, and environment. Conversion success alone is never boot evidence. |
| **Playable** | The target reaches repeatable rendered gameplay with enough interaction and stability to measure. | Repeatable rendered scene, input evidence, audio status, save status where applicable, settings, resolution, driver, median frame time, and 95th-percentile frame time. |

Boot, rendered frames, input, audio, and saves are separate checks for retail-game research. Do not collapse them into one compatibility claim.

## Milestones and evidence gates

### v0.1 — End-to-end Windows fixture

v0.1 is complete when a clean Windows runner can validate inputs, convert a redistributable fixture through a pinned external AnyPS5 backend, launch the converted artifact, verify its expected output, and publish the manifest and logs without proprietary inputs.

Required evidence:

- validation failures exit nonzero and do not modify input;
- conversion uses an explicitly selected backend executable;
- incompatible backends are rejected;
- failed conversions are never reported as success;
- stdout, stderr, exit status, elapsed time, and timeout state are captured;
- CI distinguishes real-backend results from stub-only results.

### v0.2 — GTA VI compatibility research

v0.2 starts only after v0.1 and only when suitable lawful inputs exist. It tracks one supported retail build at a time and records build ID, backend revision, settings, last verified stage, and first blocker.

A first boot is reproducible only when a second run reaches the same stage with the same versions and settings. After repeatable rendered gameplay exists, the RTX 5080 baseline must report scene, resolution, driver, settings, median frame time, 95th-percentile frame time, and enough detail to rerun the comparison.

## Backend boundary and pin policy

AnyPS5 is GPL-2.0-only. Lucia PortKit's original Rust code is Apache-2.0. To keep that boundary clear:

- do not copy AnyPS5 or GTAVI-Recomp source into this repository;
- do not link AnyPS5 or GTAVI-Recomp libraries into Lucia;
- do not bundle AnyPS5 binaries in Lucia releases;
- invoke AnyPS5 only as a separately obtained external executable;
- credit both upstream projects;
- review licensing and distribution requirements before changing any of these rules.

The initial reference backend is AnyPS5 [`v0.1.5`](https://github.com/boykopovar/AnyPS5/releases/tag/v0.1.5), because it has published release artifacts. That release's `relinker --version` reports the immutable source revision `62bd7dd`; the full tag commit is [`62bd7dd61e2b8a7a59262c4c145edff549bae5b9`](https://github.com/boykopovar/AnyPS5/tree/62bd7dd61e2b8a7a59262c4c145edff549bae5b9). Pass the full commit or an unambiguous hexadecimal prefix as `--backend-revision` when using that release. GTAVI-Recomp's comparison pin is AnyPS5 commit [`15826135019b8c7de27f42661a850a1dd9750932`](https://github.com/boykopovar/AnyPS5/tree/15826135019b8c7de27f42661a850a1dd9750932); use that only when exact comparability with GTAVI-Recomp's measurements is required. Never use a floating `main` revision as a reproducibility pin.

Every conversion manifest identifies the expected and reported backend revision, executable path, executable hash when available, input hash, output hash when produced, command result, and whether the backend was real or a declared stub.

## CI and artifact rules

CI may use only redistributable fixtures and explicitly provisioned backends. Jobs that exercise only a stub backend must be labeled as stub-only. CI must not consume or publish retail game files, firmware, keys, PS5 backups, converted retail executables, extracted assets, or logs containing proprietary content.

## Licensing and credit

Lucia PortKit's original code and documentation are licensed under [Apache-2.0](LICENSE).

Upstream projects:

- [AnyPS5](https://github.com/boykopovar/AnyPS5) — GPL-2.0-only; external backend and implementation reference.
- [GTAVI-Recomp](https://github.com/JamesCicada/GTAVI-Recomp) — GPL-2.0-only; GTA VI research and progress-methodology reference.

Lucia PortKit is independent research software and is not affiliated with, authorized, or endorsed by Sony Interactive Entertainment, Rockstar Games, or Take-Two Interactive. PlayStation and PS5 are trademarks of Sony Interactive Entertainment. GTA VI and related marks belong to their respective owners.
