// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const ELF_HEADER_LEN: usize = 64;
const PROGRAM_HEADER_LEN: usize = 56;
const MAX_PROGRAM_HEADERS: u16 = 1024;
const MAX_DYNAMIC_ENTRIES: u64 = 4096;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_SCE_MODULE_EXPORT: u64 = 0x6100_000d;
const DT_SCE_MODULE_EXPORT_COMPAT: u64 = 0x6100_0043;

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

struct ProgramHeaderLayout {
    offset: u64,
    entry_size: usize,
    count: u16,
}

struct ProgramHeaderInfo {
    kind: u32,
    offset: u64,
    virtual_address: u64,
    file_size: u64,
}

struct DynamicStringReferences {
    string_table_address: u64,
    string_table_size: u64,
    soname_offset: Option<u64>,
    module_export_offsets: Vec<u64>,
}

struct DynamicStringTable {
    file_offset: u64,
    size: u64,
}

struct DynamicEntry {
    tag: u64,
    value: u64,
}

#[derive(Clone, Copy)]
struct ByteOffset(usize);

#[derive(Default)]
struct DynamicStringReferencesBuilder {
    string_table_address: Option<u64>,
    string_table_size: Option<u64>,
    soname_offset: Option<u64>,
    module_export_offsets: Vec<u64>,
}

#[derive(Default)]
pub(crate) struct ElfModuleIdentity {
    pub(crate) soname: Option<String>,
    pub(crate) module_names: Vec<String>,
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

pub(crate) fn elf_module_identity(path: &Path) -> Option<ElfModuleIdentity> {
    let mut file = File::open(path).ok()?;
    let layout = elf_layout(&mut file)?;
    let references = dynamic_string_references(&mut file, &layout)?;
    let string_table = DynamicStringTable {
        file_offset: virtual_to_offset(references.string_table_address, &layout.load_segments)?,
        size: references.string_table_size,
    };
    let soname = read_optional_soname(&mut file, &string_table, &references)?;
    let module_names = read_module_names(&mut file, &string_table, &references)?;
    Some(ElfModuleIdentity {
        soname,
        module_names,
    })
}

fn read_optional_soname(
    file: &mut File,
    string_table: &DynamicStringTable,
    references: &DynamicStringReferences,
) -> Option<Option<String>> {
    match references.soname_offset {
        Some(offset) => string_table.read_string(file, offset).map(Some),
        None => Some(None),
    }
}

fn read_module_names(
    file: &mut File,
    string_table: &DynamicStringTable,
    references: &DynamicStringReferences,
) -> Option<Vec<String>> {
    references
        .module_export_offsets
        .iter()
        .map(|value| string_table.read_string(file, value & 0xffff_ffff))
        .collect()
}

fn elf_layout(file: &mut File) -> Option<ElfLayout> {
    let header = read_elf_header(file)?;
    let header_layout = program_header_layout(&header)?;
    let mut load_segments = Vec::new();
    let mut dynamic = None;
    for index in 0..header_layout.count {
        let program_header = read_program_header(file, &header_layout, index)?;
        collect_program_header(program_header, &mut load_segments, &mut dynamic);
    }
    let (dynamic_offset, dynamic_size) = dynamic?;
    Some(ElfLayout {
        load_segments,
        dynamic_offset,
        dynamic_size,
    })
}

fn read_elf_header(file: &mut File) -> Option<[u8; ELF_HEADER_LEN]> {
    let mut header = [0_u8; ELF_HEADER_LEN];
    read_at(file, 0, &mut header).ok()?;
    if header[..6] != *b"\x7fELF\x02\x01" {
        return None;
    }
    Some(header)
}

fn program_header_layout(header: &[u8; ELF_HEADER_LEN]) -> Option<ProgramHeaderLayout> {
    let entry_size = usize::from(read_u16(header, ByteOffset(54)));
    if entry_size < PROGRAM_HEADER_LEN {
        return None;
    }
    let count = read_u16(header, ByteOffset(56));
    if count > MAX_PROGRAM_HEADERS {
        return None;
    }
    Some(ProgramHeaderLayout {
        offset: read_u64(header, ByteOffset(32)),
        entry_size,
        count,
    })
}

fn read_program_header(
    file: &mut File,
    layout: &ProgramHeaderLayout,
    index: u16,
) -> Option<ProgramHeaderInfo> {
    let offset = layout
        .offset
        .checked_add(u64::from(index) * layout.entry_size as u64)?;
    let mut bytes = [0_u8; PROGRAM_HEADER_LEN];
    read_at(file, offset, &mut bytes).ok()?;
    Some(ProgramHeaderInfo {
        kind: read_u32(&bytes, ByteOffset(0)),
        offset: read_u64(&bytes, ByteOffset(8)),
        virtual_address: read_u64(&bytes, ByteOffset(16)),
        file_size: read_u64(&bytes, ByteOffset(32)),
    })
}

fn collect_program_header(
    program_header: ProgramHeaderInfo,
    load_segments: &mut Vec<LoadSegment>,
    dynamic: &mut Option<(u64, u64)>,
) {
    match program_header.kind {
        PT_LOAD => load_segments.push(LoadSegment {
            offset: program_header.offset,
            virtual_address: program_header.virtual_address,
            file_size: program_header.file_size,
        }),
        PT_DYNAMIC => *dynamic = Some((program_header.offset, program_header.file_size)),
        _ => {}
    }
}

fn dynamic_string_references(
    file: &mut File,
    layout: &ElfLayout,
) -> Option<DynamicStringReferences> {
    let mut references = DynamicStringReferencesBuilder::default();
    let entry_count = (layout.dynamic_size / 16).min(MAX_DYNAMIC_ENTRIES);
    for index in 0..entry_count {
        let entry = read_dynamic_entry(file, layout.dynamic_offset, index)?;
        if entry.tag == 0 {
            break;
        }
        references.record(entry);
    }
    references.finish()
}

fn read_dynamic_entry(file: &mut File, dynamic_offset: u64, index: u64) -> Option<DynamicEntry> {
    let offset = dynamic_offset.checked_add(index * 16)?;
    let mut entry = [0_u8; 16];
    read_at(file, offset, &mut entry).ok()?;
    Some(DynamicEntry {
        tag: read_u64(&entry, ByteOffset(0)),
        value: read_u64(&entry, ByteOffset(8)),
    })
}

impl DynamicStringReferencesBuilder {
    fn record(&mut self, entry: DynamicEntry) {
        match entry.tag {
            DT_STRTAB => self.string_table_address = Some(entry.value),
            DT_STRSZ => self.string_table_size = Some(entry.value),
            DT_SONAME => self.soname_offset = Some(entry.value),
            DT_SCE_MODULE_EXPORT | DT_SCE_MODULE_EXPORT_COMPAT => {
                self.module_export_offsets.push(entry.value);
            }
            _ => {}
        }
    }

    fn finish(self) -> Option<DynamicStringReferences> {
        Some(DynamicStringReferences {
            string_table_address: self.string_table_address?,
            string_table_size: self.string_table_size?,
            soname_offset: self.soname_offset,
            module_export_offsets: self.module_export_offsets,
        })
    }
}

impl DynamicStringTable {
    fn read_string(&self, file: &mut File, string_offset: u64) -> Option<String> {
        let file_offset = self.file_offset.checked_add(string_offset)?;
        let remaining = self.size.checked_sub(string_offset)?;
        read_dynamic_string(file, file_offset, remaining)
    }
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
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    let mut remaining = max_len;
    let mut chunk = [0_u8; 8192];
    while remaining > 0 {
        let chunk_len = remaining.min(chunk.len() as u64) as usize;
        let read = file.read(&mut chunk[..chunk_len]).ok()?;
        if read == 0 {
            return None;
        }
        if let Some(nul_index) = chunk[..read].iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..nul_index]);
            return String::from_utf8(bytes).ok();
        }
        bytes.extend_from_slice(&chunk[..read]);
        remaining -= read as u64;
    }
    None
}

fn read_at(file: &mut File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

fn read_u16(bytes: &[u8], offset: ByteOffset) -> u16 {
    u16::from_le_bytes([bytes[offset.0], bytes[offset.0 + 1]])
}

fn read_u32(bytes: &[u8], offset: ByteOffset) -> u32 {
    u32::from_le_bytes([
        bytes[offset.0],
        bytes[offset.0 + 1],
        bytes[offset.0 + 2],
        bytes[offset.0 + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: ByteOffset) -> u64 {
    u64::from_le_bytes([
        bytes[offset.0],
        bytes[offset.0 + 1],
        bytes[offset.0 + 2],
        bytes[offset.0 + 3],
        bytes[offset.0 + 4],
        bytes[offset.0 + 5],
        bytes[offset.0 + 6],
        bytes[offset.0 + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::{elf_layout, elf_module_identity, is_elf_file, read_dynamic_string};
    use std::path::Path;

    #[test]
    fn program_header_file_size_uses_filesz_not_memsz() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/multi-module/sce_module/lucia-module.prx");
        let mut bytes = std::fs::read(&fixture).expect("fixture should be readable");
        let program_header = 64;
        let memsz = program_header + 40;
        bytes[memsz..memsz + 8].copy_from_slice(&0x180_u64.to_le_bytes());
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "lucia-elf-filesz-{}-{}.prx",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock must be after Unix epoch")
                    .as_nanos()
            ));
        std::fs::write(&path, bytes).expect("patched fixture should write");
        let mut file = std::fs::File::open(&path).expect("patched fixture should open");
        let layout = elf_layout(&mut file).expect("fixture layout should parse");
        let _ = std::fs::remove_file(&path);
        assert_eq!(layout.load_segments[0].file_size, 0x100);
    }

    #[test]
    fn dynamic_strings_use_the_declared_table_bound() {
        let mut bytes = vec![b'a'; 300];
        bytes.push(0);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "lucia-long-dynamic-string-{}.bin",
                std::process::id()
            ));
        std::fs::write(&path, bytes).expect("long string fixture should write");
        let mut file = std::fs::File::open(&path).expect("long string fixture should open");
        let value = read_dynamic_string(&mut file, 0, 301);
        let _ = std::fs::remove_file(&path);
        assert_eq!(value.as_deref().map(str::len), Some(300));
    }

    #[test]
    fn fixture_module_soname_is_discovered() {
        let module = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/multi-module/sce_module/lucia-module.prx");
        assert!(is_elf_file(&module).expect("fixture should be readable"));
        let identity = elf_module_identity(&module).expect("fixture identity should parse");
        assert_eq!(identity.soname.as_deref(), Some("lucia-module.prx"));
        assert!(identity.module_names.is_empty());
    }
}
