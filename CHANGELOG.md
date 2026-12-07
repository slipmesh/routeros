# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [1.14.5+sm.3] - 2026-12-07

### Build system 🛠️

- Update non-major (release-1.14) (patch) (#111)
- Update serde_json to 1.0.157 (release-1.14) (#117)
- Update talos-extensions to v1.14.5+sm.5 (release-1.14) (#119)

## [1.14.5+sm.2] - 2026-12-03

### Build system 🛠️

- Update rust crate base64 to 0.23.1 (release-1.14) (#35)
- Update talos-extensions to v1.14.5+sm.2 (release-1.14) (#36)
- Update rust crate clap to 4.6.8 (release-1.14) (#65)
- Update talos-extensions to v1.14.5+sm.3 (release-1.14) (#66)
- Update rust crate clap to 4.6.9 (release-1.14) (#78)
- Update rust crate anyhow to 1.0.105 (release-1.14) (#83)
- Update non-major (release-1.14) (patch) (#87)
- Update talos-extensions to v1.14.5+sm.4 (release-1.14) (#105)

### CI/CD ⚙️

- Release-1.14 keeps the next line's alpha.0 out of its changelog, through slipmesh/.github@v2.4 (#31)
- Open the release PR as the organisation's ci app (release-1.14) (#69)
- Check licenses and ship notices through the shared workflows at v4.0.2 (release-1.14) (#76)

### Fixed 🐛

- Update url to 2.5.9 (#85)

### Miscellaneous 🧹

- Add the cargo-deny policy and mark the crate as never published (release-1.14) (#68)

## [1.14.5+sm.1] - 2026-11-02

### Build system 🛠️

- Commit Cargo.lock (#24)
- Follow the talos-extensions release lines (#28)

### CI/CD ⚙️

- Take the release notes from git-cliff through slipmesh/.github@v1.2 (#21)
- Build only the merged release PR, through the v2 shared workflows (#22)
- Mark the newest stable release latest, through slipmesh/.github@v2.1 (#23)
- Skip a release commit that is already tagged, through slipmesh/.github@v2.2 (#25)
- Call the shared workflows at slipmesh/.github@v2.3 (#26)

### Miscellaneous 🧹

- Hand dependency updates to renovate (#27)

## [0.2.4] - 2026-10-28

### CI/CD ⚙️

- Open release PRs from a workflow and release on their merge (#18)

### Fixed 🐛

- Clear a dropped wireguard port, keepalive or ospf passive flag (#19)

## [0.2.3] - 2026-10-27

### Build system 🛠️

- Require rustls 0.23.46, rustls-native-certs 0.8.5 and tokio 1.54.1 (#12)
- Require mikrotik-rs 0.10, spelling out empty attribute values (#13)

### CI/CD ⚙️

- Check every push and build releases through the shared workflows (#11)

### Fixed 🐛

- Keep wireguard private keys out of --diff output (#16)

## [0.2.2] - 2026-10-01

### Build system 🛠️

- Stop tracking Cargo.lock

### Documentation 📚

- Describe the patch file as slipmesh-taloscfg generates it

### Fixed 🐛

- Report a malformed patch file instead of a missing document
- Name the binary and its input correctly in --help

## [0.2.1] - 2026-09-19

### Fixed 🐛

- Make the managed link-locals replace the ones RouterOS generates (#7)

## [0.2.0] - 2026-09-08

### Added ✨

- Pin talos-extensions by release tag, not branch tip
- Converge the MikroTik side of BFD

### Build system 🛠️

- Pin talos-extensions v0.2.0, which carries the fields this reads

### Fixed 🐛

- Keep building against awg's metrics config and peer name

### Miscellaneous 🧹

- Raise the version to 0.2.0

### Tests ✅

- Cover the BFD configuration diff
- Cover toggling use-bfd on an interface template

## [0.1.2] - 2026-08-27

### Fixed 🐛

- Name the binary the way Cargo builds it

### Miscellaneous 🧹

- Move markdownlint config to the cli2 file

## [0.1.1] - 2026-08-26

### Documentation 📚

- Make the usage documentation work outside its home cluster
- State the facts instead of pointing at an unpublished file
- State the facts, drop how they were found

### Fixed 🐛

- Rename binary to slipmesh-routeros
- Link-local on the loopback bridge, and compare WireGuard keys clamped

### Miscellaneous 🧹

- Record the one gitleaks false positive
- Exclude build/ from markdownlint too
- Repoint the gitleaks fingerprint at the rewritten commit

## [0.1.0] - 2026-08-18

### Added ✨

- Parse router credentials and validate CRD-sourced strings
- Pure diff computation for all 8 RouterOS tables
- Compute desired RouterOS state from CRD state
- Loopback/link allocation and finalizer protocol
- Thin RouterOS device shim for all 12 tables
- Orchestrate the 13-step RouterOS convergence order
- Wire the one-shot pipeline together (cli/run/main)

### CI/CD ⚙️

- Add release CI, cross-compiled binaries attached to GitHub Releases

### Changed 🔧

- Migrate to NodeConfig/ClusterConfig, OSPFv3/RFC 8950 underlay
- Read desired state from a talos-extensions patch file, not Kubernetes

### Fixed 🐛

- Parse persistent-keepalive's time-unit suffix
- Show full row content on --diff removals, not a bare id
- Two real bugs found via live-device diff on real hardware
- Presence-style RouterOS flags need contains_key, not get()
- Apply mesh IPv4/link-local addresses, redistribute connected into OSPF, remove-before-add ordering
- Stop excluding mesh-* interfaces from the BGP announce candidate set
- Replace real node names in test/doc examples with placeholders

### Miscellaneous 🧹

- Scaffold repository
- Bump slipmesh-core pin, follow router_types rename
