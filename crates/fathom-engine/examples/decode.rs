//! Minimal library-consumer example: load a schema, decode raw frame bytes, print the tree.
//!
//! Run with:
//!
//! ```bash
//! cargo run -p fathom-engine --example decode
//! ```
//!
//! This is also the end-to-end rustdoc sample for `fathom-schema` + `fathom-engine`.

use fathom_engine::{SchemaRegistry, decode};
use fathom_schema::load_str;

fn main() {
    // A minimal IPv4-like schema (version, ihl, total_length) for illustration.
    let schema = load_str(
        r#"
protocol: Example
fields:
  - name: version_ihl
    type: flags
    length: { bytes: 1 }
    bits:
      - name: version
        bits: [4, 7]
      - name: ihl
        bits: [0, 3]
  - name: total_length
    type: u16
"#,
    )
    .expect("schema must parse and validate");

    // Raw frame bytes: version=4, ihl=5, total_length=40.
    let bytes = [0x45u8, 0x00, 0x28];

    let registry = SchemaRegistry::new();
    match decode(&schema, &bytes, &registry) {
        Ok(fields) => {
            println!("decoded {} top-level field(s):", fields.len());
            for field in &fields {
                println!("  {} = {:?}", field.name, field.value);
            }
            // Optional: pretty-print as JSON via fathom-engine's helper.
            // println!("{}", fathom_engine::to_json(&fields).unwrap());
        }
        Err(e) => {
            eprintln!("decode error: {e}");
            std::process::exit(1);
        }
    }
}
