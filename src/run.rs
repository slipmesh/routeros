//! The RouterOS part of a run: `sliplib_tool::main` reads the files, plans every node it takes,
//! then writes them. No state is carried between invocations.

use crate::config;
use crate::converge;
use crate::mikrotik::Batch;
use anyhow::Context;
use sliplib_mesh::render::node_configs;
use sliplib_secrets::mask::Masker;
use sliplib_tool::{Planned, Run, Tool, masked};

pub struct RouterOs;

/// A node's batches, and the secrets its errors are masked of.
pub struct Write {
    batches: Vec<Batch>,
    masker: Masker,
}

impl Tool for RouterOs {
    type Prepared = ();
    type Write = Write;

    fn prepare(&self, _: &Run<'_>) -> anyhow::Result<()> {
        Ok(())
    }

    /// The device reached as `ssh <node>`, every table read and diffed.
    fn plan(&self, run: &Run<'_>, (): &(), node: &str) -> anyhow::Result<Planned<Write>> {
        let configs = node_configs(run.mesh, node)?;
        let masker = Masker::new(configs.awg.secrets());
        let device = run.targets.ssh(node);
        let planned = || {
            let physically_connected = crate::mikrotik::read_physically_connected_prefixes(&device)
                .context("failed to read physically-connected prefixes from the device")?;
            let desired =
                config::desired_state(&configs.awg, &configs.router, &physically_connected)?;
            let current = converge::read(&device, &desired)?;
            anyhow::Ok(converge::plan(&desired, &current))
        };
        let planned = planned().map_err(|error| masked(&masker, error))?;
        Ok(Planned {
            converged: planned.converged,
            write: Write {
                batches: planned.write,
                masker,
            },
        })
    }

    fn write(&self, run: &Run<'_>, (): &(), node: &str, write: Write) -> anyhow::Result<()> {
        converge::write(&run.targets.ssh(node), &write.batches)
            .map_err(|error| masked(&write.masker, error))
    }
}
