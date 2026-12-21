//! The one-shot pipeline: read the files of slipmesh.yaml once, converge the device, exit. No state
//! is carried between invocations.

use crate::cli::Cli;
use crate::config;
use crate::converge::{self, ConvergeReport};
use crate::slipmesh;
use anyhow::Context;
use sliplib_secrets::mask::Masker;
use sliplib_tool::ssh::Ssh;

/// The device may print back a value it was sent.
fn masked(masker: &Masker, error: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(masker.mask(&format!("{error:#}")))
}

pub fn run(cli: &Cli) -> anyhow::Result<ConvergeReport> {
    let configs =
        slipmesh::read_node(&cli.inputs, &cli.node).context("failed to read the node's configs")?;

    let device = Ssh::new(&cli.node, None);
    let converged = || {
        let physically_connected = crate::mikrotik::read_physically_connected_prefixes(&device)
            .context("failed to read physically-connected prefixes from the device")?;
        let desired = config::desired_state(&configs.awg, &configs.router, &physically_connected)?;
        converge::run(&device, &desired, cli.applies())
    };
    converged().map_err(|error| masked(&Masker::new(configs.awg.secrets()), error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::wg_key;

    #[test]
    fn a_secret_the_device_prints_back_is_masked_out_of_the_error() {
        let key = wg_key("own");
        let error = anyhow::anyhow!("failure: refused private-key=\"{key}\"")
            .context("interface wireguard");
        let masked = format!("{:#}", masked(&Masker::new([key.as_str()]), error));
        assert!(!masked.contains(&key), "{masked}");
        assert!(
            masked.contains("interface wireguard: failure: refused"),
            "{masked}"
        );
    }
}
