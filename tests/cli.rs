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

/// A run of `args`, with only the file's directory on `PATH`: no `ssh` there but a test's own.
fn run(args: &[&str], file: &Path) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_slipmesh-routeros"))
        .args(args)
        .arg("--in")
        .arg(file)
        .env_remove("RUST_LOG")
        .env("PATH", file.parent().unwrap())
        .output()
        .unwrap();
    let log =
        String::from_utf8(output.stdout).unwrap() + &String::from_utf8(output.stderr).unwrap();
    (output.status.success(), log)
}

#[test]
fn a_failed_run_exits_nonzero_and_logs_the_whole_error_chain_naming_the_file_once() {
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("no-such-dir")
        .join("slipmesh.yaml");
    let (success, log) = run(&["apply"], &missing);
    assert!(!success, "{log}");
    assert!(log.contains("slipmesh-routeros failed"), "{log}");
    assert_eq!(log.matches(&*missing.to_string_lossy()).count(), 1, "{log}");
    assert!(log.contains("No such file or directory"), "{log}");
}

#[test]
fn apply_without_a_node_takes_every_node_of_routeros_and_stops_at_the_first_device() {
    let file = network();
    let (success, log) = run(&["apply"], &file.path());
    assert!(!success, "{log}");
    assert!(
        log.contains("node-b") && log.contains("failed to run ssh"),
        "{log}"
    );
    assert!(!log.contains("node-c"), "{log}");
}

#[test]
fn a_node_named_is_the_one_reached_as_the_user_given() {
    let file = network();
    let dir = file.path().parent().unwrap().to_owned();
    let ssh = dir.join("ssh");
    std::fs::write(
        &ssh,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$0.args\"\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let (success, log) = run(
        &["apply", "--node", "node-c", "--user", "ops"],
        &file.path(),
    );
    assert!(!success, "{log}");
    let args = std::fs::read_to_string(dir.join("ssh.args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert!(args.windows(2).any(|w| w == ["-l", "ops"]), "{args:?}");
    assert!(
        args.contains(&"node-c") && !args.contains(&"node-b"),
        "{args:?}"
    );
}

#[test]
fn a_node_of_talos_is_refused_naming_its_platform_before_any_device() {
    let file = network();
    let (success, log) = run(&["apply", "--node", "node-a"], &file.path());
    assert!(!success, "{log}");
    assert!(log.contains("node-a") && log.contains("talos"), "{log}");
    assert!(!log.contains("ssh"), "{log}");
}

#[test]
fn the_flags_are_refused_without_the_command_apply() {
    let file = network();
    let (success, log) = run(&["--node", "node-b"], &file.path());
    assert!(!success, "{log}");
    assert!(log.contains("unexpected argument '--node'"), "{log}");
}
