//! The binary as a caller sees it: its command line, its exit status and what it logs.

use sliplib_config::v2::Platform;
use sliplib_secrets::wireguard::fixture_key;
use sliplib_tool::test_support::{TwoNodes, Written, written};
use std::path::Path;
use std::process::Command;

/// `node-b` and `node-c` of `routeros`, both dialling `node-a`, of `talos`.
fn network() -> Written {
    let node_c = format!(
        "  node-c: {{platform: routeros, node_id: 0.0.0.3, underlay: {{wan: {{}}}}, \
         wireguard: {{private_key: \"{}\"}}}}",
        fixture_key("node-c")
    );
    let network = TwoNodes {
        nodes: &node_c,
        links: "    a-c: {type: wireguard, ends: {node-a: {}, node-c: {}}, wireguard: {port: 51821}}",
        ..Default::default()
    };
    written(&network.text(Platform::RouterOS))
}

/// A run of `args`, with no `ssh` to reach a device with, and what it logs: its standard error. Its
/// standard output, which holds only a diff, stays empty.
fn run(args: &[&str], file: &Path) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_slipmesh-routeros"))
        .args(args)
        .arg("--in")
        .arg(file)
        .env_remove("RUST_LOG")
        .env("PATH", file.parent().unwrap())
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.is_empty(), "{stdout}");
    (output.status.success(), log)
}

#[test]
fn apply_without_a_node_takes_every_node_of_routeros_and_stops_at_the_first_device() {
    let file = network();
    let (success, log) = run(&["apply", "--user", "ops"], &file.path());
    assert!(!success, "{log}");
    assert!(log.contains("slipmesh-routeros failed"), "{log}");
    assert!(
        log.contains("node-b") && log.contains("failed to run ssh"),
        "{log}"
    );
    assert!(!log.contains("node-c"), "{log}");
}
