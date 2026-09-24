//! Runs live capture on a background thread (its own single-threaded tokio runtime) so the
//! `eframe` UI thread never blocks. Decoded frames arrive back on a plain `mpsc` channel that
//! Live capture on a background thread: opens a non-blocking pcap stream, forwards each
//! decoded frame over an `mpsc` channel to the UI thread, and wakes the UI via
//! `egui::Context::request_repaint`. The app's update loop drains each frame.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

use fathom_capture::{CapturedPacket, open_live_capture};
use futures::StreamExt;

pub enum CaptureEvent {
    Packet(CapturedPacket),
    Error(String),
}

pub struct LiveCapture {
    pub interface: String,
    rx: Receiver<CaptureEvent>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl LiveCapture {
    /// Starts capturing on `interface`. `ctx` is used to wake the UI as soon as a frame (or
    /// error) arrives, rather than relying on egui's regular repaint cadence.
    pub fn start(interface: String, ctx: egui::Context) -> Self {
        let (tx, rx): (Sender<CaptureEvent>, Receiver<CaptureEvent>) = channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let device = interface.clone();

        let handle = std::thread::spawn(move || {
            run_capture_thread(device, tx, stop_rx, ctx);
        });

        LiveCapture {
            interface,
            rx,
            stop_tx: Some(stop_tx),
            handle: Some(handle),
        }
    }

    /// Non-blocking drain of every event received since the last call.
    pub fn drain(&self) -> Vec<CaptureEvent> {
        self.rx.try_iter().collect()
    }

    pub fn stop(mut self) {
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run_capture_thread(
    device: String,
    tx: Sender<CaptureEvent>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
    ctx: egui::Context,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(format!(
                "failed to start capture runtime: {e}"
            )));
            return;
        }
    };

    runtime.block_on(async move {
        let live = match open_live_capture(&device, None) {
            Ok(live) => live,
            Err(e) => {
                let _ = tx.send(CaptureEvent::Error(e.to_string()));
                ctx.request_repaint();
                return;
            }
        };
        // Link type is available via `live.linktype` if the UI ever needs to switch start
        // schemas per interface; today the app always starts from Ethernet.
        let fathom_capture::LiveCaptureStream { stream, .. } = live;
        tokio::pin!(stream);

        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                item = stream.next() => {
                    match item {
                        Some(Ok(packet)) => {
                            if tx.send(CaptureEvent::Packet(packet)).is_err() {
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            if tx.send(CaptureEvent::Error(e.to_string())).is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                    ctx.request_repaint();
                }
            }
        }
    });
}
