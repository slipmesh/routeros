# routeros

One-shot CLI tool that converges a MikroTik RouterOS device into the mesh's desired state:
WireGuard tunnels plus OSPF/iBGP dynamic routing, computed from the device's node in the files of
`slipmesh.yaml` by [`sliplib-mesh`](https://github.com/slipmesh/sliplib). It applies that state over
the system's `ssh`, reading each table as JSON and writing it with console commands, and needs no
Kubernetes: run it by hand, from cron or a systemd timer. It reads the files once, converges and
exits.

## Install

Binary from a release, amd64 or arm64:

```sh
gh release download <tag> --repo slipmesh/routeros --pattern slipmesh-routeros-linux-amd64 --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
install -D -m 0755 slipmesh-routeros-linux-amd64 "$HOME/.local/bin/slipmesh-routeros"
```

On arm64, `arm64` takes the place of `amd64`; the tags are listed on the
[Releases](https://github.com/slipmesh/routeros/releases) page. Or build it for the host:

```sh
cargo install --locked --git https://github.com/slipmesh/routeros --tag <tag> routeros
```

## Usage

```sh
slipmesh-routeros apply --in mesh.yaml secrets.yaml [--node router1]... [--check] [--diff] [--user ops]
```

- `--node` - a node to converge, of `platform: routeros`; may be repeated. Without it, every node of
  `routeros`. Every node is read and planned before any is written: a failure while planning writes
  nothing, one while writing stops the run at that node.
- `--in` - the files of `slipmesh.yaml` as plain text, one or several, laid over each other as
  sliplib's
  [several files](https://github.com/slipmesh/sliplib/blob/main/docs/slipmesh-yaml.md#several-files)
  says. They hold every node's private key: decrypt them for the run and remove the plaintext after.
- `--check` - compute the diff but don't apply it to the device.
- `--diff` - print each node's add/update/remove plan to stdout under its name (works with or
  without `--check`). Everything else the tool logs, the counts and a failure included, goes to
  stderr.
- `--user` - the device user to log in as, over the one the ssh configuration gives the node.

Requires:

- The files in format version 2, with `mesh.interface_prefix` and the `wireguard.private_key` of
  the node and of each of its peers; run `slipmesh mint` once to write them. Anything missing is a
  fatal error before the device is touched. A `template`, `patch` or `vars` document aimed at
  `routeros` is refused.
- RouterOS 7.21 or later.
- `ssh <node>` reaching the device without a prompt: the tool runs
  `ssh -o BatchMode=yes [-l <user>] -- <node>`, so the address, user, port and key come from the
  ssh configuration (`~/.ssh/config`) and an
  agent or key file, and the device's host key must already be known.
- A device user whose group has the `ssh`, `read` and `write` policies. The tool reads no secret
  from the device: it compares an interface's public key and writes its private key.
- An interface list `LAN` on the device. Every mesh interface becomes a member of it; the tool does
  not create the list.

## What it converges

WireGuard interfaces and their peers, a loopback bridge and its addresses, interface-list
membership, OSPFv3, BFD, the `bgp-networks` firewall address-list and the iBGP connections, in the
order `converge::plan` gives. Every table is read live from the device and diffed against the
desired state before anything is written.

A peer the device dials gets the `persistent_keepalive` of its entry in the node's `awg` config,
which the generator writes as 25 seconds for a link that sets none; `0`, or an entry without one,
sends none. A peer the device only waits for gets none.

The iBGP connection to a peer whose entry in the node's router config has `rr_client: true` gets
`local.role` `ibgp-rr`, which reflects routes to that peer; every other gets `ibgp`.

The interfaces of the node's links are named by `mesh.interface_prefix` and the peer's node name.
The tool owns the interfaces in `interface wireguard` and the rows other tables hold on them, so a
prefix that matches a port of the device takes nothing of that port. The tables it owns alone
(`interface wireguard[/peers]`, `routing bfd configuration`, `routing ospf interface-template`,
`routing bgp connection`) are converged remove-before-add; tables shared with the rest of the
device are touched row by row.

## License

MIT or Apache-2.0, at your option - see [`LICENSE-MIT`](./LICENSE-MIT) and
[`LICENSE-APACHE`](./LICENSE-APACHE). Each release carries the licenses and notices of what is
linked into the binary, rendered by [cargo-about](https://embarkstudios.github.io/cargo-about/) from
[`about.toml`](about.toml) and [`about.hbs`](about.hbs).

## Development

The code follows [docs/CODESTYLE.md](docs/CODESTYLE.md).

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo deny --locked check licenses bans sources
```

The Release PR workflow (Actions, then Release PR) opens the release commit, which moves
`Cargo.toml`'s `version` and regenerates `CHANGELOG.md`. Merging it builds
`slipmesh-routeros-linux-{amd64,arm64}`, tags the commit and attaches them with a `SHA256SUMS` to
the GitHub Release. Every other push and pull request only checks. Versions and the steps are in
[docs/RELEASING.md](docs/RELEASING.md).
