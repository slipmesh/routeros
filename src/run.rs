//! One node of a run: `sliplib_tool::main` reads the files and calls [`converge`] on each node it
//! takes. No state is carried between invocations.

use crate::config;
use crate::converge;
use anyhow::Context;
use sliplib_mesh::render::NodeConfigs;
use sliplib_secrets::mask::Masker;
use sliplib_tool::ssh::Ssh;
use sliplib_tool::{Converged, Targets};

/// The device may print back a value it was sent.
fn masked(masker: &Masker, error: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(masker.mask(&format!("{error:#}")))
}

fn writes(targets: &Targets) -> bool {
    !targets.check
}

/// One node: its device reached as `ssh <node>`, read, diffed and, unless `--check`, written.
pub fn converge(targets: &Targets, node: &str, configs: NodeConfigs) -> anyhow::Result<Converged> {
    let device = Ssh::new(node, targets.user.as_deref());
    let converged = || {
        let physically_connected = crate::mikrotik::read_physically_connected_prefixes(&device)
            .context("failed to read physically-connected prefixes from the device")?;
        let desired = config::desired_state(&configs.awg, &configs.router, &physically_connected)?;
        converge::run(&device, &desired, writes(targets))
    };
    converged().map_err(|error| masked(&Masker::new(configs.awg.secrets()), error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_secrets::wireguard::fixture_key;

    #[test]
    fn a_check_run_writes_nothing_and_any_other_run_writes() {
        let targets = |check| Targets {
            inputs: vec![],
            nodes: vec![],
            check,
            diff: true,
            user: None,
        };
        assert!(!writes(&targets(true)));
        assert!(writes(&targets(false)));
    }

    #[test]
    fn a_secret_the_device_prints_back_is_masked_out_of_the_error() {
        let key = fixture_key("own");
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
