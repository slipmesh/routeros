//! The one-shot pipeline: read the files of slipmesh.yaml once, converge the device, exit. No state
//! is carried between invocations.

use crate::cli::Cli;
use crate::config;
use crate::converge::{self, ConvergeReport};
use crate::slipmesh;
use anyhow::Context;
use sliplib_tool::ssh::Ssh;

pub fn run(cli: &Cli) -> anyhow::Result<ConvergeReport> {
    let configs =
        slipmesh::read_node(&cli.inputs, &cli.node).context("failed to read the node's configs")?;

    let device = Ssh::new(&cli.node, None);

    let physically_connected = crate::mikrotik::read_physically_connected_prefixes(&device)
        .context("failed to read physically-connected prefixes from the device")?;

    let desired = config::desired_state(&configs.awg, &configs.router, &physically_connected)?;

    converge::run(&device, &desired, cli.applies())
}
