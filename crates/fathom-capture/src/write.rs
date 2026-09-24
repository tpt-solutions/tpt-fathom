//! Classic-pcap writing (`-w` / capture export), pure Rust via `pcap-file`.

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::{DataLink, Endianness};

use crate::{CaptureError, CapturedPacket, LinkType};

fn header_for(linktype: LinkType) -> PcapHeader {
    PcapHeader {
        datalink: DataLink::from(linktype.to_dlt()),
        endianness: Endianness::native(),
        ..Default::default()
    }
}

/// Writes every packet in `packets` to a new classic-pcap file at `path`.
pub fn write_capture_file(
    path: impl AsRef<Path>,
    linktype: LinkType,
    packets: &[CapturedPacket],
) -> Result<(), CaptureError> {
    let mut writer = PcapStreamWriter::create(path, linktype)?;
    for packet in packets {
        writer.write_packet(packet)?;
    }
    writer.flush()?;
    Ok(())
}

/// Streaming classic-pcap writer for live capture (`-w` while frames arrive).
pub struct PcapStreamWriter {
    writer: PcapWriter<BufWriter<File>>,
}

impl PcapStreamWriter {
    /// Creates `path` and writes a pcap global header for `linktype`.
    pub fn create(path: impl AsRef<Path>, linktype: LinkType) -> Result<Self, CaptureError> {
        let file = File::create(path)?;
        let writer = PcapWriter::with_header(BufWriter::new(file), header_for(linktype))?;
        Ok(PcapStreamWriter { writer })
    }

    pub fn write_packet(&mut self, packet: &CapturedPacket) -> Result<(), CaptureError> {
        let pcap_pkt = PcapPacket::new(
            packet.timestamp,
            packet.data.len() as u32,
            packet.data.as_slice(),
        );
        self.writer.write_packet(&pcap_pkt)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CaptureError> {
        self.writer.flush()?;
        Ok(())
    }
}
