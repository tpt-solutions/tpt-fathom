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

use std::path::Path;
use std::time::Duration;

use pcap_file::PcapError;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;

pub use live::{list_device_names, open_live_capture};

/// One captured frame: its raw link-layer bytes and capture timestamp.
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub timestamp: Duration,
    pub data: Vec<u8>,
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

/// Reads every packet out of a `.pcap` or `.pcapng` file, auto-detected by magic number.
pub fn read_capture_file(path: impl AsRef<Path>) -> Result<Vec<CapturedPacket>, CaptureError> {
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

fn read_pcap(bytes: &[u8]) -> Result<Vec<CapturedPacket>, CaptureError> {
    let mut reader = PcapReader::new(bytes)?;
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet?;
        packets.push(CapturedPacket {
            timestamp: packet.timestamp,
            data: packet.data.into_owned(),
        });
    }
    Ok(packets)
}

fn read_pcapng(bytes: &[u8]) -> Result<Vec<CapturedPacket>, CaptureError> {
    let mut reader = PcapNgReader::new(bytes)?;
    let mut packets = Vec::new();
    while let Some(block) = reader.next_block() {
        let block = block?;
        // Enhanced Packet Blocks are what modern writers (Wireshark, tcpdump) emit; other
        // block types (interface descriptions, name resolution, ...) carry no frame bytes.
        if let Some(epb) = block.as_enhanced_packet() {
            packets.push(CapturedPacket {
                timestamp: epb.timestamp,
                data: epb.data.to_vec(),
            });
        }
    }
    Ok(packets)
}
