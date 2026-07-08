//! Exercises the actual `fathom-cli` binary against `tests/fixtures/sample.pcap`, a real
//! classic-pcap file (see `tests/fixtures/gen_pcap_fixture.py`).

use std::path::Path;
use std::process::Command;

fn sample_pcap() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/sample.pcap")
        .to_str()
        .unwrap()
        .to_string()
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fathom-cli"))
}

#[test]
fn tree_mode_decodes_both_packets() {
    let output = cli()
        .arg(sample_pcap())
        .output()
        .expect("failed to run fathom-cli");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Packet #0"));
    assert!(stdout.contains("Packet #1"));
    assert!(stdout.contains("ether_type: IPv4"));
    assert!(stdout.contains("protocol: TCP"));
    assert!(stdout.contains("protocol: UDP"));
    assert!(stdout.contains("[checksum internet_checksum ok]"));
}

#[test]
fn json_mode_emits_valid_json_with_decoded_fields() {
    let output = cli()
        .arg(sample_pcap())
        .arg("--json")
        .output()
        .expect("failed to run fathom-cli");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout should be valid JSON");
    let packets = parsed.as_array().expect("top level should be an array");
    assert_eq!(packets.len(), 2);
    assert!(packets[0]["error"].is_null());
    assert!(packets[0]["fields"].is_array());
}

#[test]
fn missing_file_fails_cleanly_without_panicking() {
    let output = cli()
        .arg("does_not_exist.pcap")
        .output()
        .expect("failed to run fathom-cli");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to read"));
}

#[test]
fn no_arguments_prints_usage_without_panicking() {
    let output = cli().output().expect("failed to run fathom-cli");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage:"));
}
