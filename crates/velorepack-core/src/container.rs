//! The zlib settings block inside a Velociraptor exe, and facts about the exe itself.

use std::io::{Cursor, Read, Write};

use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use memchr::memmem;
use object::LittleEndian as LE;
use object::pe::{self, ImageNtHeaders32, ImageNtHeaders64};
use object::read::pe::{ImageNtHeaders, PeFile, ResourceDirectory, SectionTable};

use crate::Error;

const MARKER: &[u8] = b"###<Begin Embedded Config>";
/// Largest settings block we will inflate, write or parse.
pub(crate) const MAX_PLAIN: usize = 10 * 1024 * 1024;
/// Stands in for the tool names when the inventory cannot be read in full.
const UNREADABLE: &str = "(unreadable tool inventory)";

/// Where the settings block sits in the exe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    /// First byte after the marker line.
    pub start: usize,
    /// Bytes available for the compressed settings.
    pub capacity: usize,
    /// Whether the slot holds settings rather than the unpacked exe's filler.
    pub packed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Amd64,
    X86,
    Arm64,
    /// Any other PE machine value.
    Other(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeInfo {
    pub arch: Arch,
    pub version: Option<(u16, u16, u16)>,
}

/// A slot together with what reading it found.
struct Block {
    slot: Slot,
    /// Length of the zlib stream; zero when unpacked.
    stream_len: usize,
    /// Decompressed settings; `None` when unpacked.
    plain: Option<Vec<u8>>,
}

pub fn find_slot(exe: &[u8]) -> Result<Slot, Error> {
    Ok(locate(exe)?.slot)
}

/// The decompressed settings.
pub fn read_block(exe: &[u8]) -> Result<Vec<u8>, Error> {
    locate(exe)?.plain.ok_or(Error::NotConfigured)
}

pub fn compress(plain: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(plain)
        .and_then(|()| encoder.finish())
        .expect("writing to a Vec cannot fail")
}

/// A copy of `base` with `plain` compressed into its slot. The length is unchanged.
pub fn write_block(base: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    if plain.len() > MAX_PLAIN {
        return Err(Error::ConfigTooBig);
    }
    let Block {
        slot, stream_len, ..
    } = locate(base)?;
    let stream = compress(plain);
    if stream.len() > slot.capacity {
        return Err(Error::TooLarge {
            used: stream.len(),
            capacity: slot.capacity,
        });
    }
    let mut out = base.to_vec();
    let end = slot.start + stream.len();
    out[slot.start..end].copy_from_slice(&stream);
    // If the base was already packed, turn the rest of its old stream back into
    // filler: it would otherwise shrink the slot and leave old settings behind.
    if let Some(leftover) = out.get_mut(end..slot.start + stream_len) {
        leftover.fill(b'#');
    }
    Ok(out)
}

/// Reads the PE headers and the version resource. A file whose headers or
/// resources do not fit inside it is rejected.
pub fn exe_info(exe: &[u8]) -> Result<ExeInfo, Error> {
    let parsed = match object::read::pe::optional_header_magic(exe) {
        Ok(pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC) => pe_facts::<ImageNtHeaders32>(exe),
        _ => pe_facts::<ImageNtHeaders64>(exe),
    };
    let (machine, version) =
        parsed.ok_or(Error::Damaged("it is not a complete Windows executable"))?;
    let arch = match machine {
        0x8664 => Arch::Amd64,
        0x014c => Arch::X86,
        0xaa64 => Arch::Arm64,
        other => Arch::Other(other),
    };
    Ok(ExeInfo { arch, version })
}

/// Names of the third-party tools packed into the exe.
///
/// An inventory that exists but cannot be read is reported as one unnamed entry,
/// so that callers never mistake it for "no tools".
pub fn bundled_tools(exe: &[u8]) -> Vec<String> {
    let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(exe)) else {
        return Vec::new();
    };
    let Some(index) = zip.index_for_name("uploads/inventory.csv") else {
        return Vec::new();
    };
    zip.by_index(index)
        .ok()
        .and_then(|mut file| {
            // One byte past the limit, so that overflow is not mistaken for the end.
            let mut csv = Vec::new();
            (&mut file)
                .take(MAX_PLAIN as u64 + 1)
                .read_to_end(&mut csv)
                .ok()?;
            let complete = csv.len() <= MAX_PLAIN && csv.len() as u64 == file.size();
            complete.then(|| tool_names(&csv)).flatten()
        })
        .unwrap_or_else(|| vec![UNREADABLE.to_owned()])
}

fn tool_names(csv: &[u8]) -> Option<Vec<String>> {
    let mut reader = csv::Reader::from_reader(csv);
    let column = reader
        .headers()
        .ok()?
        .iter()
        .position(|h| h == "ToolName")?;
    reader
        .records()
        .map(|record| Some(record.ok()?.get(column)?.to_owned()))
        .collect()
}

/// Finds the first marker that ends its line and measures the slot after it.
fn locate(exe: &[u8]) -> Result<Block, Error> {
    let start = memmem::find_iter(exe, MARKER)
        .find_map(|at| {
            let after = at + MARKER.len();
            match exe[after..] {
                [b'\n', ..] => Some(after + 1),
                [b'\r', b'\n', ..] => Some(after + 2),
                _ => None,
            }
        })
        .ok_or(Error::NotACollector)?;

    let packed = exe.get(start) != Some(&b'#');
    let (stream_len, plain) = if packed {
        let (len, plain) = inflate(&exe[start..])?;
        (len, Some(plain))
    } else {
        (0, None)
    };
    let filler = exe[start + stream_len..]
        .iter()
        .take_while(|&&b| matches!(b, b'#' | b'\r' | b'\n'))
        .count();

    Ok(Block {
        slot: Slot {
            start,
            capacity: stream_len + filler,
            packed,
        },
        stream_len,
        plain,
    })
}

/// Inflates the zlib stream at the front of `data`, returning its compressed length too.
fn inflate(data: &[u8]) -> Result<(usize, Vec<u8>), Error> {
    const DAMAGED: Error = Error::Damaged("the settings cannot be decompressed");

    let mut decompress = Decompress::new(true);
    let mut plain = Vec::new();
    loop {
        plain.reserve(64 * 1024);
        let before = (decompress.total_in(), decompress.total_out());
        let status = decompress
            .decompress_vec(
                &data[before.0 as usize..],
                &mut plain,
                FlushDecompress::None,
            )
            .map_err(|_| DAMAGED)?;
        if plain.len() > MAX_PLAIN {
            return Err(Error::ConfigTooBig);
        }
        if status == Status::StreamEnd {
            return Ok((decompress.total_in() as usize, plain));
        }
        // No progress means the stream stops before its end.
        if before == (decompress.total_in(), decompress.total_out()) {
            return Err(DAMAGED);
        }
    }
}

type Version = (u16, u16, u16);

/// The machine field and file version of a PE image with `Pe`-sized headers.
fn pe_facts<Pe: ImageNtHeaders>(exe: &[u8]) -> Option<(u16, Option<Version>)> {
    let file = PeFile::<Pe>::parse(exe).ok()?;
    let machine = file.nt_headers().file_header().machine.get(LE).0;
    let sections = file.section_table();
    let version = match file
        .data_directories()
        .resource_directory(exe, &sections)
        .ok()?
    {
        Some(resources) => match version_resource(exe, &sections, resources)? {
            Some(info) => Some(file_version(info)?),
            None => None,
        },
        None => None,
    };
    Some((machine, version))
}

/// The data of the first RT_VERSION resource. The outer `None` means the
/// resources are damaged, the inner one that there is no version resource.
fn version_resource<'data>(
    exe: &'data [u8],
    sections: &SectionTable<'data>,
    resources: ResourceDirectory<'data>,
) -> Option<Option<&'data [u8]>> {
    let root = resources.root().ok()?;
    let Some(kind) = root
        .entries
        .iter()
        .find(|entry| entry.name_or_id().id() == Some(pe::RT_VERSION))
    else {
        return Some(None);
    };
    // Below the type are a name level and a language level; take the first of each.
    let names = kind.data(resources).ok()?.table()?;
    let name = names.entries.first()?;
    let languages = name.data(resources).ok()?.table()?;
    let language = languages.entries.first()?;
    let entry = language.data(resources).ok()?.data()?;
    sections
        .pe_data_at(exe, entry.offset_to_data.get(LE))
        .and_then(|data| data.get(..entry.size.get(LE) as usize))
        .map(Some)
}

/// The file version in the VS_FIXEDFILEINFO of a VS_VERSIONINFO structure.
fn file_version(info: &[u8]) -> Option<Version> {
    // Three words of lengths and type, the key "VS_VERSION_INFO\0" in UTF-16,
    // then padding to four bytes.
    const KEY: &[u8] = b"V\0S\0_\0V\0E\0R\0S\0I\0O\0N\0_\0I\0N\0F\0O\0\0\0";
    // dwSignature 0xFEEF04BD followed by dwStrucVersion 1.0.
    const HEADER: &[u8] = &[0xbd, 0x04, 0xef, 0xfe, 0x00, 0x00, 0x01, 0x00];
    if info.get(6..6 + KEY.len())? != KEY {
        return None;
    }
    let fixed = info.get(40..)?.strip_prefix(HEADER)?;
    let words: &[u8; 8] = fixed.first_chunk()?;
    let word = |i: usize| u16::from_le_bytes([words[i], words[i + 1]]);
    // dwFileVersionMS is (major << 16 | minor); dwFileVersionLS starts with build.
    Some((word(2), word(0), word(6)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const MARKER_LINE: &[u8] = b"###<Begin Embedded Config>\n";

    /// An unpacked base exe in miniature: `filler` bytes of slot in 64-byte lines.
    pub(crate) fn fake_base(filler: usize) -> Vec<u8> {
        let mut exe = b"JUNK".to_vec();
        exe.extend_from_slice(MARKER_LINE);
        exe.extend((0..filler).map(|i| if i % 64 == 63 { b'\n' } else { b'#' }));
        exe.extend_from_slice(b"\0TAIL");
        exe
    }

    /// Bytes that zlib cannot shrink (xorshift).
    pub(crate) fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn with_zip(mut exe: Vec<u8>, name: &str, content: &[u8]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content).unwrap();
        exe.extend(zip.finish().unwrap().into_inner());
        exe
    }

    /// File offset of the one section in `fake_pe`; the gap before it holds no headers.
    const RSRC_AT: usize = 0x400;
    const RSRC_RVA: u32 = 0x1000;

    fn put(exe: &mut [u8], at: usize, bytes: &[u8]) {
        exe[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn fixed_file_info() -> Vec<u8> {
        [0xfeef_04bd_u32, 0x0001_0000, 0x0000_004d, 0x0006_0000]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .chain([0; 36])
            .collect()
    }

    /// A `.rsrc` section holding one resource of type `kind`: a VS_VERSIONINFO for 0.77.6.
    fn resources(kind: u32) -> Vec<u8> {
        const SUBDIRECTORY: u32 = 0x8000_0000;
        let mut rsrc = vec![0u8; 88];
        // Three directory levels (type, name, language) of one entry each.
        for (at, id, target) in [
            (0, kind, SUBDIRECTORY | 24),
            (24, 1, SUBDIRECTORY | 48),
            (48, 0x409, 72),
        ] {
            put(&mut rsrc, at + 14, &1u16.to_le_bytes());
            put(&mut rsrc, at + 16, &id.to_le_bytes());
            put(&mut rsrc, at + 20, &target.to_le_bytes());
        }
        put(&mut rsrc, 72, &(RSRC_RVA + 88).to_le_bytes());
        put(&mut rsrc, 76, &92u32.to_le_bytes());
        // wLength, wValueLength, wType, then the key padded to four bytes.
        for word in [92u16, 52, 0] {
            rsrc.extend(word.to_le_bytes());
        }
        rsrc.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        rsrc.extend([0, 0]);
        rsrc.extend(fixed_file_info());
        rsrc
    }

    /// A minimal PE32+ (or PE32) image, with `rsrc` as its resource section.
    fn pe_image(machine: u16, pe32_plus: bool, rsrc: Option<&[u8]>) -> Vec<u8> {
        // Size of the optional header before its 16 data directories.
        let (magic, fixed): (u16, usize) = if pe32_plus { (0x20b, 112) } else { (0x10b, 96) };
        let optional = 0x58;
        let section = optional + fixed + 128;
        let mut exe = vec![0u8; RSRC_AT];
        put(&mut exe, 0, b"MZ");
        put(&mut exe, 0x3c, &0x40u32.to_le_bytes());
        put(&mut exe, 0x40, b"PE\0\0");
        put(&mut exe, 0x44, &machine.to_le_bytes());
        put(&mut exe, 0x46, &1u16.to_le_bytes());
        put(&mut exe, 0x54, &((fixed + 128) as u16).to_le_bytes());
        put(&mut exe, optional, &magic.to_le_bytes());
        put(&mut exe, optional + fixed - 4, &16u32.to_le_bytes());
        let size = rsrc.map_or(0, <[u8]>::len) as u32;
        if rsrc.is_some() {
            // Data directory 2 is the resource table.
            put(&mut exe, optional + fixed + 16, &RSRC_RVA.to_le_bytes());
            put(&mut exe, optional + fixed + 20, &size.to_le_bytes());
        }
        put(&mut exe, section, b".rsrc");
        for (at, value) in [(8, size), (12, RSRC_RVA), (16, size), (20, RSRC_AT as u32)] {
            put(&mut exe, section + at, &value.to_le_bytes());
        }
        exe.extend_from_slice(rsrc.unwrap_or_default());
        exe
    }

    /// A collector exe in miniature: a PE image of this version with `plain` as its settings.
    pub(crate) fn fake_collector(machine: u16, version: Option<Version>, plain: &[u8]) -> Vec<u8> {
        let mut exe = match version {
            Some((major, minor, patch)) => {
                let mut exe = fake_pe(machine);
                let at = memmem::find(&exe, &0xfeef_04bd_u32.to_le_bytes()).unwrap();
                for (offset, word) in [(8, minor), (10, major), (12, 0), (14, patch)] {
                    put(&mut exe, at + offset, &word.to_le_bytes());
                }
                exe
            }
            None => pe_image(machine, true, None),
        };
        exe.extend_from_slice(MARKER_LINE);
        exe.extend(compress(plain));
        exe.extend([b'#'; 64]);
        exe
    }

    /// Adds an inventory that lists one bundled tool.
    pub(crate) fn with_bundled_tool(exe: Vec<u8>, tool: &str) -> Vec<u8> {
        let csv = format!("ToolName,Filename\n{tool},uploads/{tool}\n");
        with_zip(exe, "uploads/inventory.csv", csv.as_bytes())
    }

    fn fake_pe(machine: u16) -> Vec<u8> {
        pe_image(machine, true, Some(&resources(16)))
    }

    #[test]
    fn round_trips() {
        let b = fake_base(4096);
        let o = write_block(&b, b"{\"a\":1}").unwrap();
        assert_eq!(read_block(&o).unwrap(), b"{\"a\":1}");
        assert_eq!(o.len(), b.len());
    }

    #[test]
    fn accepts_a_crlf_marker_line() {
        let mut b = b"###<Begin Embedded Config>\r\n".to_vec();
        b.extend_from_slice(&[b'#'; 128]);
        assert_eq!(find_slot(&b).unwrap().start, b.len() - 128);
    }

    #[test]
    fn skips_a_marker_that_does_not_end_its_line() {
        let mut b = b"###<Begin Embedded Config>\0".to_vec();
        b.extend(fake_base(128));
        assert_eq!(find_slot(&b).unwrap().capacity, 128);
    }

    #[test]
    fn only_touches_the_slot() {
        let b = fake_base(4096);
        let plain = b"{\"a\":1}";
        let o = write_block(&b, plain).unwrap();
        let start = find_slot(&b).unwrap().start;
        let end = start + compress(plain).len();
        assert_eq!(o[..start], b[..start]);
        assert_eq!(o[start..end], compress(plain));
        assert_eq!(o[end..], b[end..]);
    }

    #[test]
    fn packed_capacity_matches_unpacked() {
        let b = fake_base(4096);
        let unpacked = find_slot(&b).unwrap();
        let packed = find_slot(&write_block(&b, b"{\"a\":1}").unwrap()).unwrap();
        assert!(!unpacked.packed);
        assert!(packed.packed);
        assert_eq!(unpacked.capacity, 4096);
        assert_eq!(packed.capacity, unpacked.capacity);
        assert_eq!(packed.start, unpacked.start);
    }

    #[test]
    fn rewriting_a_packed_exe_leaves_nothing_of_the_old_block() {
        let b = fake_base(4096);
        let first = write_block(&b, &noise(2000)).unwrap();
        let second = write_block(&first, b"{}").unwrap();
        // The old stream's tail is filler again; everything else matches the base.
        let start = find_slot(&b).unwrap().start;
        let new_end = start + compress(b"{}").len();
        let old_end = start + compress(&noise(2000)).len();
        assert!(second[new_end..old_end].iter().all(|&c| c == b'#'));
        assert_eq!(second[old_end..], b[old_end..]);
        assert_eq!(find_slot(&second).unwrap().capacity, 4096);
        assert_eq!(read_block(&second).unwrap(), b"{}");
    }

    #[test]
    fn unpacked_is_not_configured() {
        assert!(matches!(
            read_block(&fake_base(4096)),
            Err(Error::NotConfigured)
        ));
    }

    #[test]
    fn no_marker() {
        assert!(matches!(
            find_slot(b"MZ nothing"),
            Err(Error::NotACollector)
        ));
    }

    #[test]
    fn too_large_reports_sizes() {
        let plain = noise(100 * 1024);
        match write_block(&fake_base(4096), &plain) {
            Err(Error::TooLarge { used, capacity }) => {
                assert_eq!(used, compress(&plain).len());
                assert_eq!(capacity, 4096);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn damaged_stream_errors() {
        let packed = write_block(&fake_base(4096), &noise(1000)).unwrap();
        let start = find_slot(&packed).unwrap().start;

        let truncated = &packed[..start + 500];
        assert!(matches!(read_block(truncated), Err(Error::Damaged(_))));

        let mut flipped = packed.clone();
        flipped[start + 500] ^= 0xff;
        assert!(matches!(read_block(&flipped), Err(Error::Damaged(_))));

        let empty = &packed[..start];
        assert!(matches!(read_block(empty), Err(Error::Damaged(_))));
    }

    #[test]
    fn decompression_bomb() {
        let zeros = vec![0u8; 11 * 1024 * 1024];
        let mut exe = fake_base(64 * 1024);
        let start = find_slot(&exe).unwrap().start;
        let bomb = compress(&zeros);
        exe[start..start + bomb.len()].copy_from_slice(&bomb);
        assert!(matches!(read_block(&exe), Err(Error::ConfigTooBig)));
        assert!(matches!(find_slot(&exe), Err(Error::ConfigTooBig)));
        assert!(matches!(
            write_block(&fake_base(64 * 1024), &zeros),
            Err(Error::ConfigTooBig)
        ));
    }

    #[test]
    fn exe_info_reads_machine_and_version() {
        let info = exe_info(&fake_pe(0x8664)).unwrap();
        assert_eq!(info.arch, Arch::Amd64);
        assert_eq!(info.version, Some((0, 77, 6)));
        assert_eq!(exe_info(&fake_pe(0x14c)).unwrap().arch, Arch::X86);
        assert_eq!(exe_info(&fake_pe(0xaa64)).unwrap().arch, Arch::Arm64);
        assert_eq!(exe_info(&fake_pe(0x200)).unwrap().arch, Arch::Other(0x200));
    }

    #[test]
    fn exe_info_reads_pe32() {
        let info = exe_info(&pe_image(0x14c, false, Some(&resources(16)))).unwrap();
        assert_eq!((info.arch, info.version), (Arch::X86, Some((0, 77, 6))));
    }

    #[test]
    fn exe_info_rejects_non_pe() {
        assert!(exe_info(b"MZ").is_err());
        assert!(exe_info(b"").is_err());
        let mut wild = fake_pe(0x8664);
        wild[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(exe_info(&wild).is_err());
    }

    #[test]
    fn exe_info_rejects_truncated_files() {
        let pe = fake_pe(0x8664);
        // Includes a cut right after the machine field, and cuts inside the resources.
        for len in 0..pe.len() {
            assert!(
                matches!(exe_info(&pe[..len]), Err(Error::Damaged(_))),
                "accepted {len} bytes"
            );
        }
    }

    #[test]
    fn exe_info_ignores_version_bytes_outside_the_resource() {
        let mut decoy = fixed_file_info();
        decoy[8] = 99;
        for rsrc in [Some(resources(16)), None] {
            let expected = rsrc.as_ref().map(|_| (0, 77, 6));
            let mut exe = pe_image(0x8664, true, rsrc.as_deref());
            put(&mut exe, 0x300, &decoy);
            exe.extend(&decoy);
            assert_eq!(exe_info(&exe).unwrap().version, expected);
        }
    }

    #[test]
    fn exe_info_without_a_version_resource() {
        // 24 is RT_MANIFEST.
        let exe = pe_image(0x8664, true, Some(&resources(24)));
        assert_eq!(exe_info(&exe).unwrap().version, None);
        let exe = pe_image(0x8664, true, None);
        assert_eq!(exe_info(&exe).unwrap().version, None);
    }

    #[test]
    fn exe_info_rejects_a_damaged_version_resource() {
        for (at, value) in [
            (20, u32::MAX),     // subdirectory outside the section
            (72, u32::MAX),     // data outside every section
            (76, u32::MAX),     // data longer than the section
            (76, 20),           // too short for the fixed info
            (128, 0x1234_5678), // wrong signature
        ] {
            let mut rsrc = resources(16);
            put(&mut rsrc, at, &value.to_le_bytes());
            let exe = pe_image(0x8664, true, Some(&rsrc));
            assert!(exe_info(&exe).is_err(), "accepted damage at {at}");
        }
    }

    #[test]
    fn finds_bundled_tools() {
        let csv = b"Filename,ToolName,Hash\nwinpmem.exe,WinPmem,ab\n\"a,b.exe\",\"Odd, Name\",cd\n";
        let exe = with_zip(fake_base(64), "uploads/inventory.csv", csv);
        assert_eq!(bundled_tools(&exe), ["WinPmem", "Odd, Name"]);
    }

    #[test]
    fn unreadable_inventory_still_counts_as_bundled() {
        let exe = with_zip(fake_base(64), "uploads/inventory.csv", b"Nothing\nuseful\n");
        assert_eq!(bundled_tools(&exe), [UNREADABLE]);
    }

    #[test]
    fn oversized_inventory_cut_between_records_is_unreadable() {
        // "ToolName\n" is 9 bytes and each record 8, so the limit falls between records.
        let mut csv = b"ToolName\n".to_vec();
        csv.extend(b"WinPmem\n".repeat((MAX_PLAIN - 9) / 8));
        csv.extend(vec![b'\n'; (MAX_PLAIN - 9) % 8]);
        csv.extend(b"Hidden\n");
        let exe = with_zip(fake_base(64), "uploads/inventory.csv", &csv);
        assert_eq!(bundled_tools(&exe), [UNREADABLE]);
    }

    #[test]
    fn tool_beyond_the_inventory_limit_is_not_lost() {
        let mut csv = b"ToolName\n".to_vec();
        csv.extend(vec![b'\n'; MAX_PLAIN]);
        csv.extend(b"WinPmem\n");
        let exe = with_zip(fake_base(64), "uploads/inventory.csv", &csv);
        assert_eq!(bundled_tools(&exe), [UNREADABLE]);
    }

    #[test]
    fn plain_exe_has_no_tools() {
        assert!(bundled_tools(&fake_base(64)).is_empty());
    }

    fn real_file(var: &str) -> Vec<u8> {
        std::fs::read(std::env::var(var).expect(var)).unwrap()
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE"]
    fn real_base_exe() {
        let exe = real_file("VELOREPACK_BASE_EXE");
        let slot = find_slot(&exe).unwrap();
        assert!(!slot.packed);
        assert_eq!(slot.capacity, 79_560);
        let info = exe_info(&exe).unwrap();
        assert_eq!((info.arch, info.version), (Arch::Amd64, Some((0, 77, 6))));
        assert!(bundled_tools(&exe).is_empty());
    }

    #[test]
    #[ignore = "needs VELOREPACK_SAMPLE"]
    fn real_sample_collector() {
        let exe = real_file("VELOREPACK_SAMPLE");
        let slot = find_slot(&exe).unwrap();
        assert!(slot.packed);
        assert_eq!(slot.capacity, 79_560);
        assert!(!read_block(&exe).unwrap().is_empty());
        let info = exe_info(&exe).unwrap();
        assert_eq!((info.arch, info.version), (Arch::Amd64, Some((0, 74, 5))));
        assert!(bundled_tools(&exe).is_empty());
    }
}
