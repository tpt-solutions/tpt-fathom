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
    // Nested TCP/UDP checksums use the IPv4 pseudo-header when parents are in context.
    assert!(
        stdout.matches("[checksum internet_checksum ok]").count() >= 3,
        "expected IPv4 + TCP/UDP checksum annotations in:\n{stdout}"
    );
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
    assert!(String::from_utf8_lossy(&output.stderr).contains("USAGE:"));
}

#[test]
fn version_flag_exits_zero() {
    let output = cli()
        .arg("--version")
        .output()
        .expect("failed to run fathom-cli");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("fathom-cli"));
}

#[test]
fn help_flag_exits_zero() {
    let output = cli()
        .arg("--help")
        .output()
        .expect("failed to run fathom-cli");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("USAGE:"));
}

#[test]
fn list_schemas_prints_bundled_names() {
    let output = cli()
        .arg("--list-schemas")
        .output()
        .expect("failed to run fathom-cli");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for name in [
        "ethernet", "ipv4", "ipv6", "tcp", "udp", "dns", "dhcp", "dhcpv6", "http", "tls", "arp",
        "icmp", "vlan",
    ] {
        assert!(stdout.contains(name), "missing {name} in {stdout}");
    }
}

#[test]
fn filter_selects_only_matching_packets() {
    let output = cli()
        .arg(sample_pcap())
        .arg("--filter")
        .arg("protocol==TCP")
        .output()
        .expect("failed to run fathom-cli");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Packet #0"),
        "TCP packet missing:\n{stdout}"
    );
    assert!(
        !stdout.contains("Packet #1"),
        "UDP packet should be filtered out:\n{stdout}"
    );
    assert!(stdout.contains("protocol: TCP"));
    assert!(!stdout.contains("protocol: UDP"));
}

#[test]
fn count_limits_packets_read() {
    let output = cli()
        .arg(sample_pcap())
        .arg("-c")
        .arg("1")
        .output()
        .expect("failed to run fathom-cli");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Packet #0"));
    assert!(!stdout.contains("Packet #1"));
}

#[test]
fn write_exports_readable_pcap() {
    let dir = std::env::temp_dir().join("fathom-cli-write-test");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("export.pcap");
    let _ = std::fs::remove_file(&out);

    let output = cli()
        .arg(sample_pcap())
        .arg("-c")
        .arg("1")
        .arg("-w")
        .arg(&out)
        .output()
        .expect("failed to run fathom-cli");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = std::fs::read(&out).expect("output pcap should exist");
    assert!(written.len() > 24, "pcap should have header + packet");
    // Re-read via the CLI itself: one packet, Ethernet magic path.
    let reread = cli()
        .arg(&out)
        .output()
        .expect("failed to re-run fathom-cli");
    assert!(
        reread.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reread.stderr)
    );
    let stdout = String::from_utf8(reread.stdout).unwrap();
    assert!(stdout.contains("Packet #0"));
    assert!(!stdout.contains("Packet #1"));
}

#[test]
fn invalid_filter_fails_cleanly() {
    let output = cli()
        .arg(sample_pcap())
        .arg("--filter")
        .arg("==broken")
        .output()
        .expect("failed to run fathom-cli");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid --filter"), "stderr: {stderr}");
}
