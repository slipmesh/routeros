# routeros

One-shot CLI tool that converges a MikroTik RouterOS device into the mesh's desired state:
WireGuard tunnels plus OSPF/iBGP dynamic routing, computed from the device's node in the files of
`slipmesh.yaml` by [`sliplib-mesh`](https://github.com/slipmesh/sliplib). It applies that state over
RouterOS's binary API ([`mikrotik-rs`](https://github.com/ferrohd/mikrotik-rs)), and needs no
Kubernetes: run it by hand, from cron or a systemd timer. It reads the files once, connects once,
converges and exits.

## Usage

```sh
slipmesh-routeros --node=router1 [--check] [--diff] --in mesh.yaml secrets.yaml
```

- `--node` - the device's node in the files, a node of `platform: routeros`.
- `--in` - the files of `slipmesh.yaml` as plain text, one or several, laid over each other as
  sliplib's
  [several files](https://github.com/slipmesh/sliplib/blob/main/docs/slipmesh-yaml.md#several-files)
  says. They hold every node's private key: decrypt them for the run and remove the plaintext after.
- `--check` - compute the diff but don't apply it to the device.
- `--diff` - print the computed add/update/remove plan to stdout (works with or without `--check`).

Requires:

- The files in format version 2, with `mesh.interface_prefix` and the `wireguard.private_key` of
  the node and of each of its peers; run `slipmesh mint` once to write them. Anything missing is a
  fatal error before the device is touched. A `template`, `patch` or `vars` document aimed at
  `routeros` is refused.
- The device's API credentials in the environment, never as flags:

  | variable | |
  | --- | --- |
  | `SLIPMESH_ROUTEROS_HOST` | required |
  | `SLIPMESH_ROUTEROS_PORT` | optional, `8729` (API-SSL) when unset |
  | `SLIPMESH_ROUTEROS_USERNAME` | required |
  | `SLIPMESH_ROUTEROS_PASSWORD` | optional; unset logs in without one, set and empty with an empty one |

- Network access to the device's API-SSL port, with a TLS certificate the host's own trust store
  validates.
- An interface list `LAN` on the device. Every mesh interface becomes a member of it; the tool does
  not create the list.

## What it converges

WireGuard interfaces and their peers, a loopback bridge and its addresses, interface-list
membership, OSPFv3, BFD, the `bgp-networks` firewall address-list and the iBGP connections, in the
order `converge.rs`'s module doc comment lists. Each table is read live from the device and diffed
against the desired state before anything is written.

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

AGPL-3.0-only - see [`LICENSE`](./LICENSE), because [`mikrotik-rs`](https://github.com/ferrohd/mikrotik-rs)
is. Each release carries the licenses and notices of what is linked into the binary, rendered by
[cargo-about](https://embarkstudios.github.io/cargo-about/) from [`about.toml`](about.toml) and
[`about.hbs`](about.hbs).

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
the GitHub Release. Every other push and pull request only checks. Release lines, versions and the
steps are in [docs/RELEASING.md](docs/RELEASING.md).
