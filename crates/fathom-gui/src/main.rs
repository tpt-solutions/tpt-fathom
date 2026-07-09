//! `fathom-gui`: a desktop viewer for `.pcap`/`.pcapng` files and live captures. Shows a packet
//! list synced to a hex dump and a field-tree detail pane, mirroring `fathom-cli`'s decode path.

mod app;
mod capture;
mod schemas;

use app::FathomApp;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_inner_size([1100.0, 750.0]),
        ..Default::default()
    };
    eframe::run_native(
        "TPT Fathom",
        options,
        Box::new(|_cc| Ok(Box::new(FathomApp::default()))),
    )
}
