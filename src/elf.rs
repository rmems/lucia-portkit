// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const ELF_HEADER_LEN: usize = 64;
const PROGRAM_HEADER_LEN: usize = 56;
const MAX_PROGRAM_HEADERS: u16 = 1024;
const MAX_DYNAMIC_ENTRIES: u64 = 4096;
const MAX_DYNAMIC_STRING_BYTES: u64 = 256;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;

struct LoadSegment {
    offset: u64,
    virtual_address: u64,
    file_size: u64,
}

struct ElfLayout {
    load_segments: Vec<LoadSegment>,
    dynamic_offset: u64,
    dynamic_size: u64,
}

struct DynamicStringReferences {
    string_table_address: u64,
    string_table_size: u64,
    soname_offset: u64,
}

pub(crate) fn is_elf_file(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = [0_u8; 4];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"\x7fELF"),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn elf_soname(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let layout = elf_layout(&mut file)?;
    let references = dynamic_string_references(&mut file, &layout)?;
    let string_table_offset =
        virtual_to_offset(references.string_table_address, &layout.load_segments)?;
    let soname_file_offset = string_table_offset.checked_add(references.soname_offset)?;
    let remaining = references
        .string_table_size
        .checked_sub(references.soname_offset)?;
    read_dynamic_string(
        &mut file,
        soname_file_offset,
        remaining.min(MAX_DYNAMIC_STRING_BYTES),
    )
}

fn elf_layout(file: &mut File) -> Option<ElfLayout> {
    let mut header = [0_u8; ELF_HEADER_LEN];
    read_at(file, 0, &mut header).ok()?;
    if header[..4] != *b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return None;
    }
    let program_header_offset = read_u64(&header, 32);
    let program_header_size = usize::from(read_u16(&header, 54));
    let program_header_count = read_u16(&header, 56);
    if program_header_size < PROGRAM_HEADER_LEN || program_header_count > MAX_PROGRAM_HEADERS {
        return None;
    }

    let mut load_segments = Vec::new();
    let mut dynamic = None;
    for index in 0..program_header_count {
        let offset =
            program_header_offset.checked_add(u64::from(index) * program_header_size as u64)?;
        let mut program_header = [0_u8; PROGRAM_HEADER_LEN];
        read_at(file, offset, &mut program_header).ok()?;
        let kind = read_u32(&program_header, 0);
        if kind == PT_LOAD {
            load_segments.push(LoadSegment {
                offset: read_u64(&program_header, 8),
                virtual_address: read_u64(&program_header, 16),
                file_size: read_u64(&program_header, 40),
            });
        } else if kind == PT_DYNAMIC {
            dynamic = Some((read_u64(&program_header, 8), read_u64(&program_header, 40)));
        }
    }
    let (dynamic_offset, dynamic_size) = dynamic?;
    Some(ElfLayout {
        load_segments,
        dynamic_offset,
        dynamic_size,
    })
}

fn dynamic_string_references(
    file: &mut File,
    layout: &ElfLayout,
) -> Option<DynamicStringReferences> {
    let entry_count = (layout.dynamic_size / 16).min(MAX_DYNAMIC_ENTRIES);
    let mut string_table_address = None;
    let mut string_table_size = None;
    let mut soname_offset = None;
    for index in 0..entry_count {
        let offset = layout.dynamic_offset.checked_add(index * 16)?;
        let mut entry = [0_u8; 16];
        read_at(file, offset, &mut entry).ok()?;
        let tag = read_u64(&entry, 0);
        let value = read_u64(&entry, 8);
        if tag == 0 {
            break;
        }
        if tag == DT_STRTAB {
            string_table_address = Some(value);
        } else if tag == DT_STRSZ {
            string_table_size = Some(value);
        } else if tag == DT_SONAME {
            soname_offset = Some(value);
        }
    }
    Some(DynamicStringReferences {
        string_table_address: string_table_address?,
        string_table_size: string_table_size?,
        soname_offset: soname_offset?,
    })
}

fn virtual_to_offset(address: u64, segments: &[LoadSegment]) -> Option<u64> {
    segments.iter().find_map(|segment| {
        let relative = address.checked_sub(segment.virtual_address)?;
        if relative < segment.file_size {
            segment.offset.checked_add(relative)
        } else {
            None
        }
    })
}

fn read_dynamic_string(file: &mut File, offset: u64, max_len: u64) -> Option<String> {
    let mut bytes = Vec::new();
    for index in 0..max_len {
        let mut byte = [0_u8; 1];
        read_at(file, offset.checked_add(index)?, &mut byte).ok()?;
        if byte[0] == 0 {
            return String::from_utf8(bytes).ok();
        }
        bytes.push(byte[0]);
    }
    None
}

fn read_at(file: &mut File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::{elf_soname, is_elf_file};
    use std::path::Path;

    #[test]
    fn fixture_module_soname_is_discovered() {
        let module = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/multi-module/sce_module/lucia-module.prx");
        assert!(is_elf_file(&module).expect("fixture should be readable"));
        assert_eq!(elf_soname(&module).as_deref(), Some("lucia-module.prx"));
    }
}
