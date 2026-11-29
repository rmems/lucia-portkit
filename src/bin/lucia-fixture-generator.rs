// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

const FIXTURE_LEN: usize = 20_480;
const ENTRY_ADDRESS: u64 = 0x5000;
const CODE_OFFSET: usize = 0x4000;
const DYNAMIC_OFFSET: usize = 0x4600;
const PROGRAM_HEADER_OFFSET: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const SCE_PAD_PHDR_TYPE: u32 = 0x6fff_ff01;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    // nosemgrep: CLI intentionally accepts non-Unicode Windows paths.
    let mut args = env::args_os().skip(1);
    let Some(output) = args.next().map(PathBuf::from) else {
        eprintln!("usage: lucia-fixture-generator <OUTPUT>");
        return 2;
    };
    if args.next().is_some() {
        eprintln!("usage: lucia-fixture-generator <OUTPUT>");
        return 2;
    }

    match fs::write(&output, fixture_bytes()) {
        Ok(()) => {
            println!("wrote {}", output.display());
            0
        }
        Err(error) => {
            eprintln!("failed to write '{}': {error}", output.display());
            1
        }
    }
}

fn fixture_bytes() -> Vec<u8> {
    let mut image = vec![0_u8; FIXTURE_LEN];
    put_elf_header(&mut image);
    put_program_headers(&mut image);
    image[CODE_OFFSET..CODE_OFFSET + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    put_dynamic_entries(&mut image);
    image
}

fn put_elf_header(image: &mut [u8]) {
    image[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    put_u16(image, 0x10, 3);
    put_u16(image, 0x12, 62);
    put_u32(image, 0x14, 1);
    put_u64(image, 0x18, ENTRY_ADDRESS);
    put_u64(image, 0x20, PROGRAM_HEADER_OFFSET as u64);
    put_u16(image, 0x34, 64);
    put_u16(image, 0x36, PROGRAM_HEADER_SIZE as u16);
    put_u16(image, 0x38, 6);
    put_u16(image, 0x3a, 64);
}

fn put_program_headers(image: &mut [u8]) {
    put_program_header(
        image,
        0,
        ProgramHeader {
            kind: 1,
            flags: 5,
            offset: CODE_OFFSET as u64,
            virtual_address: ENTRY_ADDRESS,
            physical_address: ENTRY_ADDRESS,
            file_size: 0x1000,
            memory_size: 0x1000,
            align: 0x4000,
        },
    );
    put_program_header(
        image,
        1,
        ProgramHeader {
            kind: 2,
            flags: 6,
            offset: DYNAMIC_OFFSET as u64,
            virtual_address: 0x5600,
            physical_address: 0x5600,
            file_size: 0x80,
            memory_size: 0x80,
            align: 8,
        },
    );
    for index in 2..6 {
        put_program_header(
            image,
            index,
            ProgramHeader {
                kind: SCE_PAD_PHDR_TYPE,
                flags: 0,
                offset: 0,
                virtual_address: 0,
                physical_address: 0,
                file_size: 0,
                memory_size: 0,
                align: 1,
            },
        );
    }
}

fn put_dynamic_entries(image: &mut [u8]) {
    for (index, (tag, value)) in [
        (5, 0x5600),
        (10, 1),
        (6, 0x5620),
        (11, 24),
        (7, 0x5700),
        (8, 0),
        (9, 24),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        put_u64(image, DYNAMIC_OFFSET + index * 16, tag);
        put_u64(image, DYNAMIC_OFFSET + index * 16 + 8, value);
    }
}

struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    virtual_address: u64,
    physical_address: u64,
    file_size: u64,
    memory_size: u64,
    align: u64,
}

fn put_program_header(image: &mut [u8], index: usize, header: ProgramHeader) {
    let base = PROGRAM_HEADER_OFFSET + index * PROGRAM_HEADER_SIZE;
    put_u32(image, base, header.kind);
    put_u32(image, base + 4, header.flags);
    put_u64(image, base + 8, header.offset);
    put_u64(image, base + 16, header.virtual_address);
    put_u64(image, base + 24, header.physical_address);
    put_u64(image, base + 32, header.file_size);
    put_u64(image, base + 40, header.memory_size);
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
    use super::fixture_bytes;
    use sha2::{Digest, Sha256};

    #[test]
    fn fixture_has_expected_shape_and_hash() {
        let image = fixture_bytes();
        assert_eq!(image.len(), 20_480);
        assert_eq!(&image[..4], b"\x7fELF");
        assert_eq!(&image[0x4000..0x4003], &[0x31, 0xc0, 0xc3]);
        assert_eq!(
            format!("{:x}", Sha256::digest(&image)),
            "efb7a1d5f0cb558462d4856bcdcae3ff116eee59ab5a8fa787aa59f25cdad0bd"
        );
    }
}
