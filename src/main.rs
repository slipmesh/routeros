mod config;
mod converge;
mod diff;
mod mikrotik;
mod run;
#[cfg(test)]
mod test_support;

const SPEC: sliplib_tool::Spec = sliplib_tool::Spec {
    platform: sliplib_config::v2::Platform::RouterOS,
    command: "apply",
    about: "Converge the nodes to their state in slipmesh.yaml",
    ssh: true,
};

fn main() -> std::process::ExitCode {
    let cli = clap::command!()
        .name(env!("CARGO_BIN_NAME"))
        .bin_name(env!("CARGO_BIN_NAME"));
    sliplib_tool::main(cli, &SPEC, &run::RouterOs)
}
