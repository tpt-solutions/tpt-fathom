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

const MAX_RECENT_FILES: usize = 8;
const MAX_ERROR_LOG: usize = 200;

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

/// Sort key for the packet-list table columns.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Index,
    Time,
    Length,
    Protocol,
}

struct RecentFiles {
    paths: Vec<std::path::PathBuf>,
}

impl RecentFiles {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn push(&mut self, path: std::path::PathBuf) {
        self.paths.retain(|p| p != &path);
        self.paths.insert(0, path);
        self.paths.truncate(MAX_RECENT_FILES);
    }

    fn clear(&mut self) {
        self.paths.clear();
    }
}

pub struct FathomApp {
    ethernet: Schema,
    registry: SchemaRegistry,
    packets: Vec<PacketRow>,
    /// Display-filter text (matches protocol summary / field values, case-insensitive).
    filter_text: String,
    /// Indices into `packets` that pass `filter_text` (None = show all).
    filtered_indices: Option<Vec<usize>>,
    selected_packet: Option<usize>,
    selected_range: Option<ByteRange>,
    selected_field_text: Option<String>,
    live: Option<LiveCapture>,
    status: String,
    show_interface_picker: bool,
    interfaces: Vec<String>,
    interface_error: Option<String>,
    recent: RecentFiles,
    show_error_log: bool,
    error_log: Vec<String>,
    sort_column: SortColumn,
    sort_ascending: bool,
    show_about: bool,
}

impl Default for FathomApp {
    fn default() -> Self {
        FathomApp {
            ethernet: ethernet_schema(),
            registry: dispatch_registry(),
            packets: Vec::new(),
            filter_text: String::new(),
            filtered_indices: None,
            selected_packet: None,
            selected_range: None,
            selected_field_text: None,
            live: None,
            status: "Ready.".to_string(),
            show_interface_picker: false,
            interfaces: Vec::new(),
            interface_error: None,
            recent: RecentFiles::new(),
            show_error_log: false,
            error_log: Vec::new(),
            sort_column: SortColumn::Index,
            sort_ascending: true,
            show_about: false,
        }
    }
}

impl FathomApp {
    fn log_error(&mut self, msg: String) {
        eprintln!("GUI error: {msg}");
        self.error_log.push(msg);
        if self.error_log.len() > MAX_ERROR_LOG {
            let excess = self.error_log.len() - MAX_ERROR_LOG;
            self.error_log.drain(0..excess);
        }
        self.show_error_log = true;
    }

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

    fn open_path(&mut self, path: std::path::PathBuf) {
        self.stop_capture();
        match read_capture_file(&path) {
            Ok(capture) => {
                self.packets = capture
                    .packets
                    .into_iter()
                    .map(|p| self.decode_packet(p))
                    .collect();
                self.recent.push(path.clone());
                self.selected_packet = None;
                self.selected_range = None;
                self.selected_field_text = None;
                self.apply_filter();
                self.status = format!(
                    "Loaded {} packet(s) from {}",
                    self.packets.len(),
                    path.display()
                );
            }
            Err(e) => {
                let msg = format!("Failed to open '{}': {e}", path.display());
                self.status = msg.clone();
                self.log_error(msg);
            }
        }
    }

    fn open_file_dialog(&mut self) {
        let mut dialog = rfd::FileDialog::new().add_filter("Packet captures", &["pcap", "pcapng"]);
        if let Some(last) = self.recent.paths.first().and_then(|p| p.parent()) {
            dialog = dialog.set_directory(last);
        }
        let Some(path) = dialog.pick_file() else {
            return;
        };
        self.open_path(path);
    }

    fn export_json(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("JSON", &["json"])
            .set_file_name("packets.json")
            .save_file()
        else {
            return;
        };

        let indices: Vec<usize> = match &self.filtered_indices {
            Some(list) => list.clone(),
            None => (0..self.packets.len()).collect(),
        };

        let mut output = Vec::with_capacity(indices.len());
        for &i in &indices {
            let row = &self.packets[i];
            let entry = serde_json::json!({
                "index": i,
                "timestamp_secs": row.packet.timestamp.as_secs_f64(),
                "length": row.packet.data.len(),
                "protocol": row.protocol_summary,
                "fields": row.fields.as_ref().ok(),
                "error": match &row.fields {
                    Ok(_) => None,
                    Err(e) => Some(e.clone()),
                },
            });
            output.push(entry);
        }

        match serde_json::to_string_pretty(&output) {
            Ok(json) => match std::fs::write(&path, json) {
                Ok(()) => {
                    self.status =
                        format!("Exported {} packet(s) to {}", indices.len(), path.display());
                }
                Err(e) => {
                    let msg = format!("Failed to write '{}': {e}", path.display());
                    self.status = msg.clone();
                    self.log_error(msg);
                }
            },
            Err(e) => {
                let msg = format!("Failed to serialize JSON: {e}");
                self.status = msg.clone();
                self.log_error(msg);
            }
        }
    }

    fn apply_filter(&mut self) {
        let query = self.filter_text.trim().to_lowercase();
        if query.is_empty() {
            self.filtered_indices = None;
            if let Some(sel) = self.selected_packet {
                if sel >= self.packets.len() {
                    self.selected_packet = None;
                    self.selected_range = None;
                    self.selected_field_text = None;
                }
            }
            return;
        }

        let mut matched = Vec::new();
        for (i, row) in self.packets.iter().enumerate() {
            let hay = format!(
                "{} {} {}",
                i,
                row.protocol_summary.to_lowercase(),
                row.fields
                    .as_ref()
                    .map(|f| flatten_field_text(f).to_lowercase())
                    .unwrap_or_else(|_| row.fields.as_ref().err().cloned().unwrap_or_default())
            );
            if hay.contains(&query) {
                matched.push(i);
            }
        }

        // Keep selection if still visible; otherwise clear it.
        if let Some(sel) = self.selected_packet {
            if !matched.contains(&sel) {
                self.selected_packet = None;
                self.selected_range = None;
                self.selected_field_text = None;
            }
        }
        self.filtered_indices = Some(matched);
    }

    fn visible_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = match &self.filtered_indices {
            Some(list) => list.clone(),
            None => (0..self.packets.len()).collect(),
        };
        let col = self.sort_column;
        let asc = self.sort_ascending;
        indices.sort_by(|&a, &b| {
            let ord = match col {
                SortColumn::Index => a.cmp(&b),
                SortColumn::Time => self.packets[a]
                    .packet
                    .timestamp
                    .cmp(&self.packets[b].packet.timestamp),
                SortColumn::Length => self.packets[a]
                    .packet
                    .data
                    .len()
                    .cmp(&self.packets[b].packet.data.len()),
                SortColumn::Protocol => self.packets[a]
                    .protocol_summary
                    .cmp(&self.packets[b].protocol_summary),
            };
            if asc { ord } else { ord.reverse() }
        });
        indices
    }

    fn toggle_sort(&mut self, col: SortColumn) {
        if self.sort_column == col {
            self.sort_ascending = !self.sort_ascending;
        } else {
            self.sort_column = col;
            self.sort_ascending = true;
        }
    }

    fn select_next_packet(&mut self, forward: bool) {
        let indices = self.visible_indices();
        if indices.is_empty() {
            return;
        }
        let next = match self.selected_packet {
            None => {
                if forward {
                    indices[0]
                } else {
                    *indices.last().unwrap()
                }
            }
            Some(cur) => {
                let pos = indices.iter().position(|&i| i == cur);
                match pos {
                    Some(p) => {
                        let np = if forward {
                            (p + 1).min(indices.len() - 1)
                        } else {
                            p.saturating_sub(1)
                        };
                        indices[np]
                    }
                    None => {
                        if forward {
                            indices[0]
                        } else {
                            *indices.last().unwrap()
                        }
                    }
                }
            }
        };
        self.selected_packet = Some(next);
        self.selected_range = None;
        self.selected_field_text = None;
    }

    fn start_capture(&mut self, interface: String, ctx: &egui::Context) {
        self.stop_capture();
        self.packets.clear();
        self.selected_packet = None;
        self.selected_range = None;
        self.selected_field_text = None;
        self.apply_filter();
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
                    let msg = format!("Capture error: {e}");
                    self.status = msg.clone();
                    self.error_log.push(msg);
                    if self.error_log.len() > MAX_ERROR_LOG {
                        let excess = self.error_log.len() - MAX_ERROR_LOG;
                        self.error_log.drain(0..excess);
                    }
                    self.show_error_log = true;
                }
            }
        }
        // Re-apply filter so newly captured packets respect the active query.
        if !self.filter_text.trim().is_empty() {
            self.apply_filter();
        }
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Open pcap/pcapng...").clicked() {
                    self.open_file_dialog();
                    ui.close();
                }
                if !self.recent.paths.is_empty() {
                    ui.separator();
                    ui.label(egui::RichText::new("Recent").weak());
                    let recent: Vec<_> = self.recent.paths.clone();
                    for path in recent {
                        let label = path
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| path.display().to_string());
                        if ui.button(label).clicked() {
                            self.open_path(path);
                            ui.close();
                        }
                    }
                    if ui.button("Clear recent").clicked() {
                        self.recent.clear();
                        ui.close();
                    }
                }
                ui.separator();
                if ui
                    .add_enabled(
                        !self.packets.is_empty(),
                        egui::Button::new("Export JSON..."),
                    )
                    .clicked()
                {
                    self.export_json();
                    ui.close();
                }
            });
            ui.menu_button("Capture", |ui| {
                let capturing = self.live.is_some();
                if ui
                    .add_enabled(!capturing, egui::Button::new("Start..."))
                    .clicked()
                {
                    match list_device_names() {
                        Ok(names) => {
                            self.interfaces = names;
                            self.interface_error = None;
                        }
                        Err(e) => {
                            self.interfaces.clear();
                            self.interface_error = Some(e.to_string());
                        }
                    }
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
            ui.menu_button("View", |ui| {
                if ui.checkbox(&mut self.show_error_log, "Error log").changed() {
                    ui.close();
                }
                if ui.button("Clear error log").clicked() {
                    self.error_log.clear();
                    ui.close();
                }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("About").clicked() {
                    self.show_about = true;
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
                    if let Some(err) = &self.interface_error {
                        ui.colored_label(egui::Color32::RED, err);
                    } else if self.interfaces.is_empty() {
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

        if self.show_error_log {
            let mut open = true;
            egui::Window::new("Error log")
                .open(&mut open)
                .default_width(520.0)
                .default_height(240.0)
                .show(ctx, |ui| {
                    if self.error_log.is_empty() {
                        ui.label("No errors.");
                    } else {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for msg in &self.error_log {
                                    ui.colored_label(egui::Color32::LIGHT_RED, msg);
                                }
                            });
                    }
                });
            if !open {
                self.show_error_log = false;
            }
        }

        if self.show_about {
            let mut open = true;
            egui::Window::new("About TPT Fathom")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.heading("TPT Fathom");
                    ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                    ui.label(
                        "Memory-safe, declarative-schema network protocol analyzer \
                         and packet inspection engine.",
                    );
                    ui.separator();
                    ui.label("Apache-2.0");
                });
            if !open {
                self.show_about = false;
            }
        }
    }

    fn sort_arrow(&self, col: SortColumn) -> &'static str {
        if self.sort_column != col {
            ""
        } else if self.sort_ascending {
            " ▲"
        } else {
            " ▼"
        }
    }

    fn packet_list(&mut self, ui: &mut egui::Ui) {
        let row_height = ui.text_style_height(&egui::TextStyle::Body);

        // Search / filter bar above the table.
        ui.horizontal(|ui| {
            ui.label("Filter:");
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.filter_text)
                    .desired_width(280.0)
                    .hint_text("protocol, field value, index…"),
            );
            if response.changed() {
                self.apply_filter();
            }
            if ui.button("Clear").clicked() {
                self.filter_text.clear();
                self.apply_filter();
            }
            let visible = match &self.filtered_indices {
                Some(list) => list.len(),
                None => self.packets.len(),
            };
            ui.label(egui::RichText::new(format!("{visible} / {}", self.packets.len())).weak());
        });

        let visible = self.visible_indices();
        let total_visible = visible.len();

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
                body.rows(row_height + 4.0, total_visible, |mut row| {
                    let pos = row.index();
                    let index = visible[pos];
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
                        self.selected_field_text = None;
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
                let mut clicked_text = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for field in fields {
                        field_tree_node(ui, field, &mut clicked_range, &mut clicked_text);
                    }
                });
                if let Some(range) = clicked_range {
                    self.selected_range = Some(range);
                }
                if let Some(text) = clicked_text {
                    self.selected_field_text = Some(text);
                }
                if self.selected_field_text.is_some() {
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Copy field value").clicked() {
                            if let Some(text) = self.selected_field_text.clone() {
                                ui.ctx().copy_text(text.clone());
                                self.status = format!("Copied: {text}");
                            }
                        }
                        if let Some(text) = &self.selected_field_text {
                            ui.label(egui::RichText::new(text).monospace().weak());
                        }
                    });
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

    fn handle_keyboard(&mut self, ctx: &egui::Context) {
        let mut copy_requested = false;
        ctx.input(|i| {
            if i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::J) {
                self.select_next_packet(true);
            }
            if i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::K) {
                self.select_next_packet(false);
            }
            if i.modifiers.command && i.key_pressed(egui::Key::C) {
                copy_requested = true;
            }
        });
        if copy_requested {
            if let Some(text) = self.selected_field_text.clone() {
                ctx.copy_text(text.clone());
                self.status = format!("Copied: {text}");
            }
        }
    }
}

/// Flatten a field tree into a single lowercase-friendly search string (names + leaf values).
fn flatten_field_text(fields: &[DecodedField]) -> String {
    let mut out = String::new();
    walk_field_text(fields, &mut out);
    out
}

fn walk_field_text(fields: &[DecodedField], out: &mut String) {
    for field in fields {
        out.push_str(&field.name);
        out.push(' ');
        match &field.value {
            FieldValue::UInt { value } => out.push_str(&value.to_string()),
            FieldValue::Int { value } => out.push_str(&value.to_string()),
            FieldValue::Bool { value } => out.push_str(if *value { "true" } else { "false" }),
            FieldValue::Bytes { hex } => out.push_str(hex),
            FieldValue::String { value } => out.push_str(value),
            FieldValue::Enum { raw, name } => {
                out.push_str(name);
                out.push(' ');
                out.push_str(&raw.to_string());
            }
            FieldValue::Raw { schema_hint, hex } => {
                if let Some(hint) = schema_hint {
                    out.push_str(hint);
                }
                out.push(' ');
                out.push_str(hex);
            }
            FieldValue::Flags { bits, .. } => walk_field_text(bits, out),
            FieldValue::Struct { fields } => walk_field_text(fields, out),
            FieldValue::Array { elements } => walk_field_text(elements, out),
            FieldValue::Variant { case, fields } => {
                out.push_str(case);
                out.push(' ');
                walk_field_text(fields, out);
            }
            FieldValue::ProtocolRef { schema, fields } => {
                out.push_str(schema);
                out.push(' ');
                walk_field_text(fields, out);
            }
        }
        out.push(' ');
    }
}

/// Renders one node of the decoded field tree, recursing into containers with a
/// `CollapsingHeader`. Leaf fields are clickable labels that report their byte range through
/// `clicked_range` so the hex pane can highlight it, and their display text through
/// `clicked_text` so the toolbar can copy it.
fn field_tree_node(
    ui: &mut egui::Ui,
    field: &DecodedField,
    clicked_range: &mut Option<ByteRange>,
    clicked_text: &mut Option<String>,
) {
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
                        field_tree_node(ui, child, clicked_range, clicked_text);
                    }
                });
        }
        FieldValue::Array { elements } => {
            egui::CollapsingHeader::new(format!("{} [{} elements]", field.name, elements.len()))
                .show(ui, |ui| {
                    for child in elements {
                        field_tree_node(ui, child, clicked_range, clicked_text);
                    }
                });
        }
        FieldValue::Variant { case, fields } => {
            egui::CollapsingHeader::new(format!("{}: variant {case}", field.name))
                .default_open(true)
                .show(ui, |ui| {
                    for child in fields {
                        field_tree_node(ui, child, clicked_range, clicked_text);
                    }
                });
        }
        FieldValue::ProtocolRef { schema, fields } => {
            egui::CollapsingHeader::new(format!("{} -> {schema}", field.name))
                .default_open(true)
                .show(ui, |ui| {
                    for child in fields {
                        field_tree_node(ui, child, clicked_range, clicked_text);
                    }
                });
        }
        FieldValue::Flags { raw, bits } => {
            let text = format!("{}: 0x{raw:x}", field.name);
            let response = ui.selectable_label(false, &text);
            if response.clicked() {
                *clicked_range = Some(byte_range);
                *clicked_text = Some(text);
            }
            ui.indent(field.name.as_str(), |ui| {
                for bit in bits {
                    field_tree_node(ui, bit, clicked_range, clicked_text);
                }
            });
        }
        leaf => {
            let text = leaf_value_text(&field.name, leaf, field.checksum.as_ref());
            let response = ui.selectable_label(false, &text);
            if response.clicked() {
                *clicked_range = Some(byte_range);
                *clicked_text = Some(text);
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
        // Containers are handled in `field_tree_node`; if one reaches here, render it
        // generically rather than panicking (a new FieldValue variant must not crash the GUI).
        other => format!("{other:?}"),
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
        self.handle_keyboard(&ctx);

        let default_list_height = ui.available_height() * 0.45;

        egui::Panel::top("menu_bar").show(ui, |ui| {
            self.menu_bar(ui, &ctx);
        });

        egui::Panel::top("packet_list")
            .resizable(true)
            .default_size(default_list_height)
            .show(ui, |ui| {
                // Sort toolbar (buttons need &mut self; do it before table body).
                ui.horizontal(|ui| {
                    ui.label("Sort:");
                    if ui
                        .selectable_label(
                            self.sort_column == SortColumn::Index,
                            format!("#{}", self.sort_arrow(SortColumn::Index)),
                        )
                        .clicked()
                    {
                        self.toggle_sort(SortColumn::Index);
                    }
                    if ui
                        .selectable_label(
                            self.sort_column == SortColumn::Time,
                            format!("Time{}", self.sort_arrow(SortColumn::Time)),
                        )
                        .clicked()
                    {
                        self.toggle_sort(SortColumn::Time);
                    }
                    if ui
                        .selectable_label(
                            self.sort_column == SortColumn::Length,
                            format!("Length{}", self.sort_arrow(SortColumn::Length)),
                        )
                        .clicked()
                    {
                        self.toggle_sort(SortColumn::Length);
                    }
                    if ui
                        .selectable_label(
                            self.sort_column == SortColumn::Protocol,
                            format!("Protocol{}", self.sort_arrow(SortColumn::Protocol)),
                        )
                        .clicked()
                    {
                        self.toggle_sort(SortColumn::Protocol);
                    }
                });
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
