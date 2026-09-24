//! Reads packet captures from `.pcap`/`.pcapng` files, and captures live from a network
//! interface.
//!
//! File reading uses `pcap-file` (a pure-Rust parser, no Npcap/libpcap install needed). Live
//! capture uses the `pcap` crate, which links against libpcap (Linux/macOS) or the Npcap SDK
//! (Windows) and needs the corresponding runtime installed to run.
//!
//! ## Windows: linking against the Npcap SDK
//!
//! On Windows, the `pcap` crate needs `wpcap.lib`/`Packet.lib` from the [Npcap
//! SDK](https://npcap.com/#download) to link, at build time only. Inside this workspace that's
//! satisfied by the vendored copy under `vendor/npcap-sdk/` plus the linker search path set in
//! the workspace's `.cargo/config.toml` — neither of which is visible to a downstream crate
//! depending on `fathom-capture` from crates.io. Consumers building on Windows must download the
//! Npcap SDK themselves and point the linker at it, e.g. via a `.cargo/config.toml` `rustflags`
//! entry (`-L <path-to-sdk>/Lib/x64`) or the `LIB` environment variable. Running live capture
//! additionally requires the Npcap *runtime* (driver + `wpcap.dll`) installed separately.

mod live;
mod write;

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

use pcap_file::DataLink;
use pcap_file::PcapError;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;

pub use live::{LiveCaptureStream, list_device_names, open_live_capture};
pub use write::{PcapStreamWriter, write_capture_file};

/// One captured frame: its raw link-layer bytes and capture timestamp.
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub timestamp: Duration,
    pub data: Vec<u8>,
}

/// A capture file's contents plus the link-layer type its frames start with.
#[derive(Debug, Clone)]
pub struct CaptureFile {
    pub linktype: LinkType,
    pub packets: Vec<CapturedPacket>,
}

/// Link-layer header type, narrowed to what Fathom's bundled start schemas understand
/// (plus a pass-through for everything else).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II (DLT_EN10MB) — the default and currently only fully wired start schema.
    Ethernet,
    /// Raw IP (DLT_RAW / DLT_NULL variants) — frames begin at the IP header.
    RawIp,
    /// BSD loopback (DLT_NULL).
    Null,
    /// Linux cooked capture v1 (DLT_LINUX_SLL).
    LinuxSll,
    /// Any other link type, preserved as the numeric DLT value.
    Other(u32),
}

impl LinkType {
    pub fn from_dlt(dlt: u32) -> Self {
        match dlt {
            1 => LinkType::Ethernet,
            101 | 12 | 14 | 228 | 229 => LinkType::RawIp,
            0 => LinkType::Null,
            113 => LinkType::LinuxSll,
            other => LinkType::Other(other),
        }
    }

    pub fn to_dlt(self) -> u32 {
        match self {
            LinkType::Ethernet => 1,
            LinkType::RawIp => 101,
            LinkType::Null => 0,
            LinkType::LinuxSll => 113,
            LinkType::Other(n) => n,
        }
    }

    /// Bundled start-schema name for this link type, if Fathom has one.
    pub fn default_start_schema(self) -> Option<&'static str> {
        match self {
            LinkType::Ethernet => Some("ethernet"),
            // Raw IP starts at IPv4/IPv6 — IPv4 is the only bundled IP schema today.
            LinkType::RawIp => Some("ipv4"),
            LinkType::Null | LinkType::LinuxSll | LinkType::Other(_) => None,
        }
    }
}

impl From<DataLink> for LinkType {
    fn from(dl: DataLink) -> Self {
        LinkType::from_dlt(u32::from(dl))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("failed to read capture file: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed capture file: {0}")]
    Pcap(#[from] PcapError),
    #[error("file too short to contain a valid pcap/pcapng header")]
    TooShort,
    #[error("not a recognized pcap or pcapng file (bad magic number)")]
    UnrecognizedFormat,
    #[error("live capture error: {0}")]
    Live(#[from] pcap::Error),
    #[error(
        "packet capture driver not found ({0}) — install Npcap (https://npcap.com/#download) \
         to use live capture"
    )]
    DriverNotInstalled(String),
}

const PCAP_MAGIC_LE: u32 = 0xa1b2c3d4;
const PCAP_MAGIC_BE: u32 = 0xd4c3b2a1;
const PCAP_MAGIC_NS_LE: u32 = 0xa1b23c4d;
const PCAP_MAGIC_NS_BE: u32 = 0x4d3cb2a1;
const PCAPNG_MAGIC: u32 = 0x0a0d0d0a;

/// Streaming reader over a `.pcap`/`.pcapng` file: yields one packet at a time from a
/// `BufReader` so multi-GB captures aren't loaded entirely into memory up front.
///
/// Prefer this over [`read_capture_file`] when you only need sequential access (CLI decode,
/// `-c N` short reads, live-style streaming `-w`). `read_capture_file` remains for callers
/// that need random access to the full packet list.
pub struct CaptureStream {
    inner: CaptureStreamInner,
    linktype: LinkType,
    /// Whether the first non-Ethernet pcapng IDB has updated `linktype` yet.
    linktype_fixed: bool,
}

enum CaptureStreamInner {
    Pcap(PcapReader<BufReader<File>>),
    PcapNg(PcapNgReader<BufReader<File>>),
}

impl CaptureStream {
    /// Open `path` for sequential packet reads. Detects pcap vs pcapng by magic number.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        use std::io::Seek;
        let mut file = File::open(path.as_ref())?;
        let mut magic = [0u8; 4];
        let n = file.read(&mut magic)?;
        if n < 4 {
            return Err(CaptureError::TooShort);
        }
        file.seek(std::io::SeekFrom::Start(0))?;
        let be = u32::from_be_bytes(magic);
        let buf = BufReader::with_capacity(64 * 1024, file);
        match be {
            PCAPNG_MAGIC => {
                let reader = PcapNgReader::new(buf)?;
                // Interface linktype comes from the first IDB, which we may not have seen
                // yet. Default Ethernet; first non-Ethernet IDB wins (multi-interface
                // pcapng is rare — see todo.md Phase 14).
                Ok(CaptureStream {
                    inner: CaptureStreamInner::PcapNg(reader),
                    linktype: LinkType::Ethernet,
                    linktype_fixed: false,
                })
            }
            PCAP_MAGIC_LE | PCAP_MAGIC_BE | PCAP_MAGIC_NS_LE | PCAP_MAGIC_NS_BE => {
                let mut reader = PcapReader::new(buf)?;
                let linktype = LinkType::from(reader.header().datalink);
                let _ = &mut reader;
                Ok(CaptureStream {
                    inner: CaptureStreamInner::Pcap(reader),
                    linktype,
                    linktype_fixed: true,
                })
            }
            _ => Err(CaptureError::UnrecognizedFormat),
        }
    }

    /// Link type reported for this capture (pcap header, or Ethernet default before the
    /// first pcapng Interface Description Block is observed).
    pub fn linktype(&self) -> LinkType {
        self.linktype
    }

    /// Next packet, or `None` at end of file. I/O / format errors end the stream.
    pub fn next_packet(&mut self) -> Option<Result<CapturedPacket, CaptureError>> {
        match &mut self.inner {
            CaptureStreamInner::Pcap(reader) => reader.next_packet().map(|r| {
                r.map(|p| CapturedPacket {
                    timestamp: p.timestamp,
                    data: p.data.into_owned(),
                })
                .map_err(CaptureError::from)
            }),
            CaptureStreamInner::PcapNg(reader) => {
                while let Some(block) = reader.next_block() {
                    match block {
                        Ok(block) => {
                            if let Some(idb) = block.as_interface_description() {
                                if !self.linktype_fixed {
                                    let lt = LinkType::from(idb.linktype);
                                    if !matches!(lt, LinkType::Ethernet) {
                                        self.linktype = lt;
                                        self.linktype_fixed = true;
                                    }
                                }
                                continue;
                            }
                            if let Some(epb) = block.as_enhanced_packet() {
                                return Some(Ok(CapturedPacket {
                                    timestamp: epb.timestamp,
                                    data: epb.data.to_vec(),
                                }));
                            }
                            if let Some(spb) = block.as_simple_packet() {
                                // SPB carries no timestamp; Duration::ZERO is the pcapng
                                // convention for "unknown" in this project.
                                return Some(Ok(CapturedPacket {
                                    timestamp: Duration::ZERO,
                                    data: spb.data.to_vec(),
                                }));
                            }
                            // Other blocks (ISB, custom, …) are skipped.
                        }
                        Err(e) => return Some(Err(CaptureError::from(e))),
                    }
                }
                None
            }
        }
    }
}

impl Iterator for CaptureStream {
    type Item = Result<CapturedPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_packet()
    }
}

/// Reads every packet out of a `.pcap` or `.pcapng` file, auto-detected by magic number.
///
/// Loads the whole file into memory; for large captures prefer [`CaptureStream`].
pub fn read_capture_file(path: impl AsRef<Path>) -> Result<CaptureFile, CaptureError> {
    let bytes = std::fs::read(path)?;
    if bytes.len() < 4 {
        return Err(CaptureError::TooShort);
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic {
        PCAPNG_MAGIC => read_pcapng(&bytes),
        PCAP_MAGIC_LE | PCAP_MAGIC_BE | PCAP_MAGIC_NS_LE | PCAP_MAGIC_NS_BE => read_pcap(&bytes),
        _ => Err(CaptureError::UnrecognizedFormat),
    }
}

fn read_pcap(bytes: &[u8]) -> Result<CaptureFile, CaptureError> {
    let mut reader = PcapReader::new(bytes)?;
    let linktype = LinkType::from(reader.header().datalink);
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet?;
        packets.push(CapturedPacket {
            timestamp: packet.timestamp,
            data: packet.data.into_owned(),
        });
    }
    Ok(CaptureFile { linktype, packets })
}

fn read_pcapng(bytes: &[u8]) -> Result<CaptureFile, CaptureError> {
    let mut reader = PcapNgReader::new(bytes)?;
    let mut packets = Vec::new();
    let mut interfaces: Vec<LinkType> = Vec::new();
    while let Some(block) = reader.next_block() {
        let block = block?;
        if let Some(idb) = block.as_interface_description() {
            interfaces.push(idb.linktype.into());
            continue;
        }
        // Enhanced Packet Blocks are what modern writers (Wireshark, tcpdump) emit;
        // Simple Packet Blocks and deprecated Packet Blocks carry no timestamps and are
        // skipped for now (documented gap — see todo.md Phase 14).
        if let Some(epb) = block.as_enhanced_packet() {
            packets.push(CapturedPacket {
                timestamp: epb.timestamp,
                data: epb.data.to_vec(),
            });
            continue;
        }
        // Simple Packet Blocks: no timestamp (Duration::ZERO), captured data only.
        if let Some(spb) = block.as_simple_packet() {
            packets.push(CapturedPacket {
                timestamp: Duration::ZERO,
                data: spb.data.to_vec(),
            });
        }
        // Deprecated Packet Blocks are still skipped (rare; no modern writer emits them).
    }
    // File-level link type = first interface's; multi-interface files are rare and
    // `CapturedPacket` does not carry a per-packet link type yet.
    let linktype = interfaces.into_iter().next().unwrap_or(LinkType::Ethernet);
    Ok(CaptureFile { linktype, packets })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_tiny_inputs() {
        let dir = std::env::temp_dir().join("fathom-capture-tests");
        std::fs::create_dir_all(&dir).unwrap();

        let short = dir.join("short.pcap");
        std::fs::write(&short, b"ab").unwrap();
        assert!(matches!(
            read_capture_file(&short),
            Err(CaptureError::TooShort)
        ));

        let junk = dir.join("junk.pcap");
        std::fs::write(&junk, b"notapcapfile").unwrap();
        assert!(matches!(
            read_capture_file(&junk),
            Err(CaptureError::UnrecognizedFormat)
        ));
    }

    #[test]
    fn reads_sample_pcap_with_ethernet_linktype() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sample.pcap"
        );
        let capture = read_capture_file(path).expect("sample.pcap should parse");
        assert_eq!(capture.linktype, LinkType::Ethernet);
        assert_eq!(capture.packets.len(), 2);
        assert!(!capture.packets[0].data.is_empty());
    }

    #[test]
    fn reads_sample_pcapng_with_ethernet_linktype() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sample.pcapng"
        );
        let capture = read_capture_file(path).expect("sample.pcapng should parse");
        assert_eq!(capture.linktype, LinkType::Ethernet);
        assert_eq!(capture.packets.len(), 1);
        assert_eq!(capture.packets[0].data.len(), 34);
    }

    #[test]
    fn capture_stream_reads_sample_pcap_and_pcapng() {
        let pcap_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sample.pcap"
        );
        let mut stream = CaptureStream::open(pcap_path).expect("sample.pcap should stream");
        assert_eq!(stream.linktype(), LinkType::Ethernet);
        let mut n = 0;
        while let Some(pkt) = stream.next_packet() {
            let pkt = pkt.expect("packet should decode");
            assert!(!pkt.data.is_empty());
            n += 1;
        }
        assert_eq!(n, 2);

        let pcapng_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sample.pcapng"
        );
        let mut stream = CaptureStream::open(pcapng_path).expect("sample.pcapng should stream");
        assert_eq!(stream.linktype(), LinkType::Ethernet);
        let mut n = 0;
        while let Some(pkt) = stream.next_packet() {
            let pkt = pkt.expect("packet should decode");
            assert_eq!(pkt.data.len(), 34);
            n += 1;
        }
        assert_eq!(n, 1);
    }

    #[test]
    fn capture_stream_rejects_tiny_and_junk_inputs() {
        let dir = std::env::temp_dir().join("fathom-capture-stream-tests");
        std::fs::create_dir_all(&dir).unwrap();

        let short = dir.join("short.pcap");
        std::fs::write(&short, b"ab").unwrap();
        assert!(matches!(
            CaptureStream::open(&short),
            Err(CaptureError::TooShort)
        ));

        let junk = dir.join("junk.pcap");
        std::fs::write(&junk, b"notapcapfile").unwrap();
        assert!(matches!(
            CaptureStream::open(&junk),
            Err(CaptureError::UnrecognizedFormat)
        ));
    }

    #[test]
    fn linktype_mapping_roundtrips_common_dlts() {
        for dlt in [0u32, 1, 101, 113, 12345] {
            assert_eq!(LinkType::from_dlt(dlt).to_dlt(), dlt);
        }
        assert_eq!(LinkType::Ethernet.default_start_schema(), Some("ethernet"));
        assert_eq!(LinkType::RawIp.default_start_schema(), Some("ipv4"));
        assert_eq!(LinkType::LinuxSll.default_start_schema(), None);
    }
}
