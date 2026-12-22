# Code style

## Formatting and lints

- `cargo fmt` with [`rustfmt.toml`](../rustfmt.toml): edition 2024, Unix newlines, field-init and
  `?` shorthand.
- `cargo clippy --all-targets --all-features -- -D warnings` with [`clippy.toml`](../clippy.toml);
  the shared CI workflow runs it with `-D warnings`, so a warning fails CI.
- `cargo deny --locked check licenses bans sources` against [`deny.toml`](../deny.toml): the binary
  is MIT OR Apache-2.0, so every dependency's licence has to be one that can ship under both.
- Markdown follows [`.markdownlint-cli2.jsonc`](../.markdownlint-cli2.jsonc).

## Layout

- One binary crate. Every module but `main.rs` opens with a `//!` comment saying its role.
  `main.rs` hands `sliplib_tool::main` the tool's `Spec` and `run::RouterOs`: the command line,
  reading the files, the two passes over the nodes and the output are sliplib's.
- The logic that decides anything is in modules that take and return plain values: `config` (what
  the device should look like) and `diff` (the plan per table). The
  exceptions are `mikrotik`, which decides what a row read from the device means, which rows are
  this tool's and which console lines a plan becomes, and `converge::plan`, which counts the plan,
  records its lines and orders the writes.
- I/O stays in thin shims whose inputs and outputs are exactly what those modules take and give:
  `sliplib_tool::ssh` reaches the device, `mikrotik` reads and writes its tables, `run` plans and
  writes one node, and `converge::read` and `converge::write` read every table and send the
  batches.
- The mesh's config types and our other crates come from `sliplib`, by release tag; there is no
  local copy of their schema.

## Behaviour every change keeps

- The device is reached by `ssh` under its node's name and authenticates by the ssh
  configuration; a value written to it goes on `ssh`'s standard input, never on its command line,
  where a process listing would show it.
- A peer endpoint's host is checked by `sliplib_mesh::addressing::split_endpoint` before it reaches
  the device; names reach the device as the config's own checks leave them.
- A `--check` run does every read and every diff; only the writes are gated on it.

## Naming

- Types and functions say what they are for, not how.
- A new test is named for the behaviour it pins, as a sentence:
  `a_dialed_peer_takes_the_keepalive_its_entry_sets_and_none_for_zero_or_unset`. Older tests with
  short names keep them.

## Error handling

- `anyhow::Result` throughout: this is a binary, and the error ends as one logged chain.
- The file is parsed before the device is reached;
  `config::desired_state`'s checks run after the first read from the device and before any write.
  Every node is read and planned before any is written, so an error there writes nothing; an error
  while writing stops the run, and tables already written by then stay written.
- A new error names what it is about - the file, the node, the table row; an error
  from the device names its table. Most are built with `anyhow!`/`ensure!`, a source error added as
  text (`map_err(|e| anyhow!("…: {e}"))`); some add it as a cause with `.context(...)`.
- Two things are skipped without stopping the run: a value read back from the device that is
  missing or does not parse falls back to its default in a few places, and `mikrotik` skips a
  physically-connected address it cannot parse, with a warning.
- `unwrap`/`expect` only in tests.
- A type read from input has no `serde(flatten)`, `untagged` or internal `tag`: serde reads them
  through a buffer, and the refusal loses its key and line. Where one text holds several types'
  keys, each type is read from the text on its own.

## Tests

- Tests sit in `#[cfg(test)]` modules at the end of the file they test: `mod tests` in most; in
  `diff.rs` one named module per keyed table and a shared `singleton_tests`.
  `tests/cli.rs` runs the binary as a caller does, on `sliplib_tool::test_support::TwoNodes`.
- A test pins behaviour of this repository's code, not another crate's or anything that holds by
  construction. A unit test pins what an error names, not its wording; `tests/cli.rs` pins the log
  lines a caller sees, wording included, since that output is the binary's interface - and with
  them the operating system's text for a missing file.
- WireGuard keys in fixtures come from `sliplib_secrets::wireguard::fixture_key`, addresses and
  names from the documentation ranges; nothing is taken from a live config.
- Before a pull request, run `cargo mutants` on the changed code; what it may skip is listed with
  the reason in [`.cargo/mutants.toml`](../.cargo/mutants.toml). What reaches the device has no
  unit test: reading a table and sending its commands in `mikrotik`, `converge::read` and
  `converge::write`, and `RouterOs::plan` and `RouterOs::write`.

## Comments

A new or changed comment says only why the code has to be that way - an external constraint or a
non-obvious consequence, including how RouterOS or the device's console behaves - and tells no history
of how the code got here and points at no file or function in another repository; the code says
what it does.
