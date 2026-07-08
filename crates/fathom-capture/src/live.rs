//! Live interface capture via the `pcap` crate (libpcap on Linux/macOS, Npcap on Windows),
//! exposed as an async `Stream` of decoded frames on top of a non-blocking `pcap` handle.

use std::time::Duration;

use futures::stream::{Stream, StreamExt};
use pcap::{Active, Capture, Device, Packet, PacketCodec};

use crate::{CaptureError, CapturedPacket};

/// Checks that the packet-capture driver's DLL is actually loadable before making any call
/// into the `pcap` crate.
///
/// `wpcap.dll`/`Packet.dll` are linked with `/DELAYLOAD` (see `.cargo/config.toml`) so that
/// `fathom-cli`/`fathom-gui` can start and do plain file-mode decoding without Npcap
/// installed. But the *default* delay-load failure behavior, if we skipped this check and let
/// the first `pcap` call trigger it, is to raise an unhandled SEH exception and hard-crash the
/// process — not a catchable Rust error. Probing with `LoadLibrary` ourselves turns "Npcap not
/// installed" into a normal, reportable [`CaptureError`].
#[cfg(windows)]
fn check_driver_available() -> Result<(), CaptureError> {
    for dll in ["wpcap.dll", "Packet.dll"] {
        if unsafe { libloading::Library::new(dll) }.is_err() {
            return Err(CaptureError::DriverNotInstalled(dll.to_string()));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_driver_available() -> Result<(), CaptureError> {
    Ok(())
}

/// Names of every capture-capable network interface pcap can see.
pub fn list_device_names() -> Result<Vec<String>, CaptureError> {
    check_driver_available()?;
    Ok(Device::list()?.into_iter().map(|d| d.name).collect())
}

struct OwnedPacketCodec;

impl PacketCodec for OwnedPacketCodec {
    type Item = CapturedPacket;

    fn decode(&mut self, packet: Packet<'_>) -> Self::Item {
        let ts = packet.header.ts;
        CapturedPacket {
            timestamp: Duration::new(ts.tv_sec as u64, (ts.tv_usec as u32) * 1000),
            data: packet.data.to_vec(),
        }
    }
}

/// Opens `device` (an interface name, as returned by [`list_device_names`]) for live capture
/// and returns each captured frame as an async stream, decoded starting from the link layer
/// exactly like [`crate::read_capture_file`] does for offline captures.
pub fn open_live_capture(
    device: &str,
) -> Result<impl Stream<Item = Result<CapturedPacket, CaptureError>>, CaptureError> {
    check_driver_available()?;
    let capture: Capture<Active> = Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .timeout(1000)
        .immediate_mode(true)
        .open()?
        .setnonblock()?;
    let stream = capture.stream(OwnedPacketCodec)?;
    Ok(stream.map(|result| result.map_err(CaptureError::from)))
}
