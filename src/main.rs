mod config;
mod converge;
mod diff;
mod mikrotik;
mod run;
#[cfg(test)]
mod test_support;

fn main() -> std::process::ExitCode {
    let cli = clap::command!()
        .name(env!("CARGO_BIN_NAME"))
        .bin_name(env!("CARGO_BIN_NAME"));
    sliplib_tool::main(cli, sliplib_config::v2::Platform::RouterOS, run::converge)
}
