// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;
use std::process;

const STANDALONE_LEN: usize = 20_480;
const ROOT_LEN: usize = 0x8000;
const MODULE_LEN: usize = 0xa00;
const PROGRAM_HEADER_OFFSET: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const SCE_PAD_PHDR_TYPE: u32 = 0x6fff_ff01;
const IMPORT_SYMBOL: &str = "luciaModuleTest#A#B";
const MODULE_FILE_NAME: &str = "lucia-module.prx";

macro_rules! program_header {
    ($kind:expr, $flags:expr, $offset:expr, $virtual_address:expr, $file_size:expr, $align:expr) => {
        ProgramHeader {
            kind: $kind,
            flags: $flags,
            offset: $offset,
            virtual_address: $virtual_address,
            file_size: $file_size,
            align: $align,
        }
    };
}

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    let fixtures = Path::new("tests").join("fixtures");
    let outputs = [
        (
            fixtures.join("lucia-minimal.elf"),
            standalone_fixture_bytes(),
        ),
        (
            fixtures.join("multi-module").join("lucia-module-root.elf"),
            multi_module_root_bytes(),
        ),
        (
            fixtures
                .join("multi-module")
                .join("sce_module")
                .join(MODULE_FILE_NAME),
            synthetic_module_bytes(),
        ),
    ];
    for (path, bytes) in outputs {
        if let Some(parent) = path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            eprintln!("failed to create '{}': {error}", parent.display());
            return 1;
        }
        if let Err(error) = fs::write(&path, bytes) {
            eprintln!("failed to write '{}': {error}", path.display());
            return 1;
        }
        println!("wrote {}", path.display());
    }
    0
}

fn standalone_fixture_bytes() -> Vec<u8> {
    let mut image = vec![0_u8; STANDALONE_LEN];
    put_elf_header(&mut image, 0x5000, 6);
    put_program_header(
        &mut image,
        0,
        program_header!(1, 5, 0x4000, 0x5000, 0x1000, 0x4000),
    );
    put_program_header(
        &mut image,
        1,
        program_header!(2, 6, 0x4600, 0x5600, 0x80, 8),
    );
    put_sce_padding(&mut image, 2, 6);
    image[0x4000..0x4003].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    put_dynamic_entries(
        &mut image,
        0x4600,
        &[
            (5, 0x5600),
            (10, 1),
            (6, 0x5620),
            (11, 24),
            (7, 0x5700),
            (8, 0),
            (9, 24),
            (0, 0),
        ],
    );
    image
}

fn multi_module_root_bytes() -> Vec<u8> {
    let mut image = vec![0_u8; ROOT_LEN];
    let (strings, symbol_offset, owner_offset) = fixture_strings();
    put_elf_header(&mut image, 0x4000, 6);
    put_program_header(
        &mut image,
        0,
        program_header!(1, 7, 0x4000, 0x4000, 0x1000, 0x4000),
    );
    let dynamic_entries = [
        (5, 0x4800),
        (10, strings.len() as u64),
        (6, 0x4880),
        (11, 24),
        (4, 0x4840),
        (7, 0x4900),
        (8, 24),
        (9, 24),
        (1, owner_offset),
        (0x6100_0045, (1_u64 << 48) | owner_offset),
        (0, 0),
    ];
    put_program_header(
        &mut image,
        1,
        program_header!(2, 6, 0x4600, 0x4600, (dynamic_entries.len() * 16) as u64, 8),
    );
    put_sce_padding(&mut image, 2, 6);

    // sub rsp, 8; call [rip-relative GOT slot]; add rsp, 8; ret
    image[0x4000..0x400f].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x08, 0xff, 0x15, 0x16, 0x0a, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3,
    ]);
    put_dynamic_entries(&mut image, 0x4600, &dynamic_entries);
    image[0x4800..0x4800 + strings.len()].copy_from_slice(&strings);
    put_hash_table(&mut image, 0x4840);
    put_symbol(
        &mut image,
        0x4880 + 24,
        Symbol {
            name: symbol_offset as u32,
            info: 0x12,
            section: 0,
            value: 0,
            size: 0,
        },
    );
    put_rela(&mut image, 0x4900, 0x4a20, (1_u64 << 32) | 6);
    image
}

fn synthetic_module_bytes() -> Vec<u8> {
    let mut image = vec![0_u8; MODULE_LEN];
    let (strings, symbol_offset, soname_offset) = fixture_strings();
    put_elf_header(&mut image, 0x1000, 3);
    put_program_header(
        &mut image,
        0,
        program_header!(1, 5, 0x400, 0x1000, 0x100, 0x100),
    );
    put_program_header(
        &mut image,
        1,
        program_header!(1, 6, 0x600, 0x2000, 0x400, 0x100),
    );
    let dynamic_entries = [
        (5, 0x2200),
        (10, strings.len() as u64),
        (6, 0x2280),
        (11, 24),
        (4, 0x2240),
        (7, 0x2300),
        (8, 0),
        (9, 24),
        (14, soname_offset),
        (0, 0),
    ];
    put_program_header(
        &mut image,
        2,
        program_header!(2, 6, 0x600, 0x2000, (dynamic_entries.len() * 16) as u64, 8),
    );

    // mov eax, 42; ret. The root calls this through its import relocation.
    image[0x400..0x406].copy_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    put_dynamic_entries(&mut image, 0x600, &dynamic_entries);
    image[0x800..0x800 + strings.len()].copy_from_slice(&strings);
    put_hash_table(&mut image, 0x840);
    put_symbol(
        &mut image,
        0x880 + 24,
        Symbol {
            name: symbol_offset as u32,
            info: 0x12,
            section: 1,
            value: 0x1000,
            size: 6,
        },
    );
    image
}

fn fixture_strings() -> (Vec<u8>, u64, u64) {
    let mut strings = vec![0];
    let symbol_offset = strings.len() as u64;
    strings.extend_from_slice(IMPORT_SYMBOL.as_bytes());
    strings.push(0);
    let owner_offset = strings.len() as u64;
    strings.extend_from_slice(MODULE_FILE_NAME.as_bytes());
    strings.push(0);
    (strings, symbol_offset, owner_offset)
}

fn put_hash_table(image: &mut [u8], offset: usize) {
    for (index, value) in [1_u32, 2, 1, 0, 0].into_iter().enumerate() {
        put_u32(image, offset + index * 4, value);
    }
}

struct Symbol {
    name: u32,
    info: u8,
    section: u16,
    value: u64,
    size: u64,
}

fn put_symbol(image: &mut [u8], offset: usize, symbol: Symbol) {
    put_u32(image, offset, symbol.name);
    image[offset + 4] = symbol.info;
    image[offset + 5] = 0;
    put_u16(image, offset + 6, symbol.section);
    put_u64(image, offset + 8, symbol.value);
    put_u64(image, offset + 16, symbol.size);
}

fn put_rela(image: &mut [u8], offset: usize, target: u64, info: u64) {
    put_u64(image, offset, target);
    put_u64(image, offset + 8, info);
    put_u64(image, offset + 16, 0);
}

fn put_elf_header(image: &mut [u8], entry: u64, program_header_count: u16) {
    image[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    put_u16(image, 0x10, 3);
    put_u16(image, 0x12, 62);
    put_u32(image, 0x14, 1);
    put_u64(image, 0x18, entry);
    put_u64(image, 0x20, PROGRAM_HEADER_OFFSET as u64);
    put_u16(image, 0x34, 64);
    put_u16(image, 0x36, PROGRAM_HEADER_SIZE as u16);
    put_u16(image, 0x38, program_header_count);
    put_u16(image, 0x3a, 64);
}

fn put_sce_padding(image: &mut [u8], start: usize, end: usize) {
    for index in start..end {
        put_program_header(
            image,
            index,
            program_header!(SCE_PAD_PHDR_TYPE, 0, 0, 0, 0, 1),
        );
    }
}

fn put_dynamic_entries(image: &mut [u8], offset: usize, entries: &[(u64, u64)]) {
    for (index, (tag, value)) in entries.iter().enumerate() {
        put_u64(image, offset + index * 16, *tag);
        put_u64(image, offset + index * 16 + 8, *value);
    }
}

struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    virtual_address: u64,
    file_size: u64,
    align: u64,
}

fn put_program_header(image: &mut [u8], index: usize, header: ProgramHeader) {
    let base = PROGRAM_HEADER_OFFSET + index * PROGRAM_HEADER_SIZE;
    put_u32(image, base, header.kind);
    put_u32(image, base + 4, header.flags);
    put_u64(image, base + 8, header.offset);
    put_u64(image, base + 16, header.virtual_address);
    put_u64(image, base + 24, header.virtual_address);
    put_u64(image, base + 32, header.file_size);
    put_u64(image, base + 40, header.file_size);
    put_u64(image, base + 48, header.align);
}

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(image: &mut [u8], offset: usize, value: u64) {
    image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::{multi_module_root_bytes, standalone_fixture_bytes, synthetic_module_bytes};
    use sha2::{Digest, Sha256};

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn standalone_fixture_has_expected_shape_and_hash() {
        let image = standalone_fixture_bytes();
        assert_eq!(image.len(), 20_480);
        assert_eq!(&image[..4], b"\x7fELF");
        assert_eq!(&image[0x4000..0x4003], &[0x31, 0xc0, 0xc3]);
        assert_eq!(
            sha256(&image),
            "efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd"
        );
    }

    #[test]
    fn multi_module_fixtures_are_stable() {
        let first = (multi_module_root_bytes(), synthetic_module_bytes());
        let second = (multi_module_root_bytes(), synthetic_module_bytes());
        assert_eq!(first, second);
        assert_eq!(&first.0[..4], b"\x7fELF");
        assert_eq!(&first.1[..4], b"\x7fELF");
    }
}
