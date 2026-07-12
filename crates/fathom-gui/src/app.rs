//! The `fathom-gui` `eframe::App`: a packet list synced to a hex dump and a field-tree detail
//! pane, plus actions to open a capture file or start/stop live capture on an interface.

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use fathom_capture::{CapturedPacket, list_device_names, read_capture_file};
use fathom_engine::{DecodedField, FieldValue, decode};
use fathom_schema::Schema;

use crate::capture::{CaptureEvent, LiveCapture};
use crate::schemas::{dispatch_registry, ethernet_schema, protocol_chain};
use fathom_engine::SchemaRegistry;

/// One captured frame plus its (already computed) decode result and list-view summary.
struct PacketRow {
    packet: CapturedPacket,
    fields: Result<Vec<DecodedField>, String>,
    protocol_summary: String,
}

/// A byte range in the selected packet's raw bytes, highlighted in the hex pane because it
/// corresponds to the field currently selected in the tree pane.
#[derive(Clone, Copy, PartialEq)]
struct ByteRange {
    start: usize,
    end: usize,
}

pub struct FathomApp {
    ethernet: Schema,
    registry: SchemaRegistry,
    packets: Vec<PacketRow>,
    selected_packet: Option<usize>,
    selected_range: Option<ByteRange>,
    live: Option<LiveCapture>,
    status: String,
    show_interface_picker: bool,
    interfaces: Vec<String>,
}

impl Default for FathomApp {
    fn default() -> Self {
        FathomApp {
            ethernet: ethernet_schema(),
            registry: dispatch_registry(),
            packets: Vec::new(),
            selected_packet: None,
            selected_range: None,
            live: None,
            status: "Ready.".to_string(),
            show_interface_picker: false,
            interfaces: Vec::new(),
        }
    }
}

impl FathomApp {
    fn decode_packet(&self, packet: CapturedPacket) -> PacketRow {
        match decode(&self.ethernet, &packet.data, &self.registry) {
            Ok(fields) => {
                let protocol_summary = protocol_chain(&fields).join(" > ");
                PacketRow {
                    packet,
                    fields: Ok(fields),
                    protocol_summary,
                }
            }
            Err(e) => PacketRow {
                packet,
                fields: Err(e.to_string()),
                protocol_summary: "decode error".to_string(),
            },
        }
    }

    fn open_file_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Packet captures", &["pcap", "pcapng"])
            .pick_file()
        else {
            return;
        };

        self.stop_capture();
        match read_capture_file(&path) {
            Ok(packets) => {
                self.packets = packets.into_iter().map(|p| self.decode_packet(p)).collect();
                self.selected_packet = None;
                self.selected_range = None;
                self.status = format!(
                    "Loaded {} packet(s) from {}",
                    self.packets.len(),
                    path.display()
                );
            }
            Err(e) => {
                self.status = format!("Failed to open '{}': {e}", path.display());
            }
        }
    }

    fn start_capture(&mut self, interface: String, ctx: &egui::Context) {
        self.stop_capture();
        self.packets.clear();
        self.selected_packet = None;
        self.selected_range = None;
        self.status = format!("Capturing on {interface}...");
        self.live = Some(LiveCapture::start(interface, ctx.clone()));
    }

    fn stop_capture(&mut self) {
        if let Some(live) = self.live.take() {
            self.status = format!("Stopped capture on {}.", live.interface);
            live.stop();
        }
    }

    fn drain_live_events(&mut self) {
        let Some(live) = &self.live else { return };
        let events = live.drain();
        if events.is_empty() {
            return;
        }
        for event in events {
            match event {
                CaptureEvent::Packet(packet) => {
                    let row = self.decode_packet(packet);
                    self.packets.push(row);
                }
                CaptureEvent::Error(e) => {
                    self.status = format!("Capture error: {e}");
                }
            }
        }
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Open pcap/pcapng...").clicked() {
                    self.open_file_dialog();
                    ui.close();
                }
            });
            ui.menu_button("Capture", |ui| {
                let capturing = self.live.is_some();
                if ui
                    .add_enabled(!capturing, egui::Button::new("Start..."))
                    .clicked()
                {
                    self.interfaces = list_device_names().unwrap_or_default();
                    self.show_interface_picker = true;
                    ui.close();
                }
                if ui
                    .add_enabled(capturing, egui::Button::new("Stop"))
                    .clicked()
                {
                    self.stop_capture();
                    ui.close();
                }
            });
            ui.separator();
            ui.label(&self.status);
        });

        if self.show_interface_picker {
            let mut open = true;
            let mut chosen = None;
            egui::Window::new("Select interface")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    if self.interfaces.is_empty() {
                        ui.label("No capture interfaces found (is Npcap installed?).");
                    }
                    for name in &self.interfaces {
                        if ui.button(name).clicked() {
                            chosen = Some(name.clone());
                        }
                    }
                });
            if let Some(interface) = chosen {
                self.show_interface_picker = false;
                self.start_capture(interface, ctx);
            } else if !open {
                self.show_interface_picker = false;
            }
        }
    }

    fn packet_list(&mut self, ui: &mut egui::Ui) {
        let row_height = ui.text_style_height(&egui::TextStyle::Body);
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .column(Column::auto().at_least(50.0))
            .column(Column::auto().at_least(90.0))
            .column(Column::auto().at_least(60.0))
            .column(Column::remainder())
            .header(row_height + 4.0, |mut header| {
                header.col(|ui| {
                    ui.strong("#");
                });
                header.col(|ui| {
                    ui.strong("Time");
                });
                header.col(|ui| {
                    ui.strong("Length");
                });
                header.col(|ui| {
                    ui.strong("Protocol");
                });
            })
            .body(|body| {
                let selected = self.selected_packet;
                body.rows(row_height + 4.0, self.packets.len(), |mut row| {
                    let index = row.index();
                    let packet_row = &self.packets[index];
                    row.set_selected(selected == Some(index));
                    row.col(|ui| {
                        ui.label(index.to_string());
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.6}", packet_row.packet.timestamp.as_secs_f64()));
                    });
                    row.col(|ui| {
                        ui.label(packet_row.packet.data.len().to_string());
                    });
                    row.col(|ui| {
                        ui.label(&packet_row.protocol_summary);
                    });
                    if row.response().clicked() {
                        self.selected_packet = Some(index);
                        self.selected_range = None;
                    }
                });
            });
    }

    fn field_tree(&mut self, ui: &mut egui::Ui) {
        let Some(index) = self.selected_packet else {
            ui.label("Select a packet to inspect its fields.");
            return;
        };
        let Some(row) = self.packets.get(index) else {
            return;
        };
        match &row.fields {
            Ok(fields) => {
                let mut clicked_range = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for field in fields {
                        field_tree_node(ui, field, &mut clicked_range);
                    }
                });
                if let Some(range) = clicked_range {
                    self.selected_range = Some(range);
                }
            }
            Err(e) => {
                ui.colored_label(egui::Color32::RED, format!("decode error: {e}"));
            }
        }
    }

    fn hex_dump(&mut self, ui: &mut egui::Ui) {
        let Some(index) = self.selected_packet else {
            ui.label("Select a packet to view its bytes.");
            return;
        };
        let Some(row) = self.packets.get(index) else {
            return;
        };
        let data = &row.packet.data;
        let highlight = self.selected_range;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.style_mut().override_text_style = Some(egui::TextStyle::Monospace);
            for (line_index, chunk) in data.chunks(16).enumerate() {
                let base = line_index * 16;
                ui.horizontal(|ui| {
                    ui.label(format!("{base:08x}"));
                    for (i, byte) in chunk.iter().enumerate() {
                        let offset = base + i;
                        let text = format!("{byte:02x}");
                        let is_highlighted = highlight
                            .map(|range| offset >= range.start && offset < range.end)
                            .unwrap_or(false);
                        if is_highlighted {
                            ui.colored_label(
                                egui::Color32::BLACK,
                                egui::RichText::new(text).background_color(egui::Color32::YELLOW),
                            );
                        } else {
                            ui.label(text);
                        }
                    }
                    let ascii: String = chunk
                        .iter()
                        .map(|&b| {
                            if (0x20..0x7f).contains(&b) {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    ui.label(ascii);
                });
            }
        });
    }
}

/// Renders one node of the decoded field tree, recursing into containers with a
/// `CollapsingHeader`. Leaf fields are clickable labels that report their byte range through
/// `clicked_range` so the hex pane can highlight it.
fn field_tree_node(ui: &mut egui::Ui, field: &DecodedField, clicked_range: &mut Option<ByteRange>) {
    let byte_range = ByteRange {
        start: (field.bit_offset / 8) as usize,
        end: field
            .bit_offset
            .div_ceil(8)
            .max((field.bit_offset + field.bit_length).div_ceil(8)) as usize,
    };

    match &field.value {
        FieldValue::Struct { fields } => {
            egui::CollapsingHeader::new(&field.name)
                .default_open(true)
                .show(ui, |ui| {
                    for child in fields {
                        field_tree_node(ui, child, clicked_range);
                    }
                });
        }
        FieldValue::Array { elements } => {
            egui::CollapsingHeader::new(format!("{} [{} elements]", field.name, elements.len()))
                .show(ui, |ui| {
                    for child in elements {
                        field_tree_node(ui, child, clicked_range);
                    }
                });
        }
        FieldValue::Variant { case, fields } => {
            egui::CollapsingHeader::new(format!("{}: variant {case}", field.name))
                .default_open(true)
                .show(ui, |ui| {
                    for child in fields {
                        field_tree_node(ui, child, clicked_range);
                    }
                });
        }
        FieldValue::ProtocolRef { schema, fields } => {
            egui::CollapsingHeader::new(format!("{} -> {schema}", field.name))
                .default_open(true)
                .show(ui, |ui| {
                    for child in fields {
                        field_tree_node(ui, child, clicked_range);
                    }
                });
        }
        FieldValue::Flags { raw, bits } => {
            let response = ui.selectable_label(false, format!("{}: 0x{raw:x}", field.name));
            if response.clicked() {
                *clicked_range = Some(byte_range);
            }
            ui.indent(field.name.as_str(), |ui| {
                for bit in bits {
                    field_tree_node(ui, bit, clicked_range);
                }
            });
        }
        leaf => {
            let text = leaf_value_text(&field.name, leaf, field.checksum.as_ref());
            let response = ui.selectable_label(false, text);
            if response.clicked() {
                *clicked_range = Some(byte_range);
            }
        }
    }
}

fn leaf_value_text(
    name: &str,
    value: &FieldValue,
    checksum: Option<&fathom_engine::ChecksumResult>,
) -> String {
    let value_text = match value {
        FieldValue::UInt { value } => value.to_string(),
        FieldValue::Int { value } => value.to_string(),
        FieldValue::Bool { value } => value.to_string(),
        FieldValue::Bytes { hex } => format!("0x{hex}"),
        FieldValue::String { value } => format!("{value:?}"),
        FieldValue::Enum { raw, name } => format!("{name} ({raw})"),
        FieldValue::Raw { schema_hint, hex } => {
            format!(
                "raw ({}) 0x{hex}",
                schema_hint.as_deref().unwrap_or("unknown")
            )
        }
        _ => unreachable!("containers are handled before leaf_value_text is called"),
    };
    let checksum_note = checksum
        .map(|c| {
            if c.valid {
                format!(" [checksum {} ok]", c.algorithm)
            } else {
                format!(
                    " [checksum {} INVALID expected=0x{:x} computed=0x{:x}]",
                    c.algorithm, c.expected, c.computed
                )
            }
        })
        .unwrap_or_default();
    format!("{name}: {value_text}{checksum_note}")
}

impl eframe::App for FathomApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_live_events();

        let default_list_height = ui.available_height() * 0.45;

        egui::Panel::top("menu_bar").show(ui, |ui| {
            self.menu_bar(ui, &ctx);
        });

        egui::Panel::top("packet_list")
            .resizable(true)
            .default_size(default_list_height)
            .show(ui, |ui| {
                self.packet_list(ui);
            });

        egui::Panel::right("field_tree")
            .resizable(true)
            .default_size(420.0)
            .show(ui, |ui| {
                ui.heading("Fields");
                self.field_tree(ui);
            });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Hex dump");
            self.hex_dump(ui);
        });

        if self.live.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}
