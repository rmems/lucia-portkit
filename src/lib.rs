// SPDX-License-Identifier: Apache-2.0

pub mod convert;
mod elf;
mod evidence;
pub mod launch;
mod launch_logs;
mod module_layout;
mod process;
pub mod validate;

// Shared with the synthetic stub backend so its discovery matches conversion preflight.
#[doc(hidden)]
pub fn fixture_module_outputs(
    input: &std::path::Path,
    work_dir: &std::path::Path,
    include_backups: bool,
) -> Result<Vec<std::path::PathBuf>, String> {
    Ok(module_layout::discover_module_inputs(input, work_dir)?
        .into_iter()
        .filter(|module| include_backups || module.output_required)
        .map(|module| module.output_path)
        .collect())
}
