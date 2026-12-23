# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [2.1.1] - 2026-12-23

### Changed 🔧

- Take the peer entry of sliplib v0.44.0 (#147)
- Mask an error's secrets with sliplib v0.45.0 (#149)

### Documentation 📚

- Add an install section to the readme (#146)

### Tests ✅

- Keep one test per break and pin what none caught (#148)

## [2.1.0] - 2026-12-22

### Added ✨

- Plan every node before writing any (#144)

### Fixed 🐛

- Leave the device's dynamic rows out of what the tool owns (#143)

## [2.0.0] - 2026-12-22

### Breaking changes 💥

- Reach the device over ssh instead of the RouterOS API (#137)
- Take the command apply and every node of routeros (#139)

### Added ✨

- Read no secret from the device (#138)

### Build system 🛠️

- Update pin-project-lite to 0.2.19 and serde to 1.0.230 (#135)
- Update rust crate tokio to 1.55.0 (main) (#136)

### CI/CD ⚙️

- Call the shared workflows from SvarogLab/.github v4.1.0 (#141)

### Documentation 📚

- Release routeros by its own semver (#140)

## [1.15.0-rc.0+sm.2] - 2026-12-20

### Build system 🛠️

- Update sliplib to v0.39.0 (main) (#125)
- Update sliplib to v0.40.0 (#130)
- Update sliplib to v0.41.0 (#133)

### Changed 🔧

- Pick the OSPF interfaces with a filter (#128)
- Hold each table's rows in the type they are compared with (#132)

### Fixed 🐛

- Send every compared field of the OSPF and BGP instances and the area (#131)

## [1.15.0-rc.0+sm.1] - 2026-12-16

### Added ✨

- Reflect iBGP routes to a node's clients (#124)

### Build system 🛠️

- Update rust crate mikrotik-rs to 0.10.1 (main) (#116)
- Update sliplib to v0.36.1 (main) (#121)
- Update non-major (main) (#122)

### CI/CD ⚙️

- Move the shared workflows to v4.0.3 (#118)

## [1.15.0-beta.0+sm.6] - 2026-12-04

### Added ✨

- Take the ospf timers and cost from the router config (#107)

### Build system 🛠️

- Update sliplib to v0.31.0 (main) (#101)
- Update sliplib to v0.32.0 (#104)
- Update non-major (main) (#102)
- Take sliplib v0.35.0 (#112)
- Update sliplib to v0.36.0 (main) (#108)
- Update rust crate rustls to 0.23.48 (main) (#110)

### Changed 🔧

- Take router-lo's addresses from the router config (#109)

### Documentation 📚

- Drop the pointer to the version 1 conversion (#103)
- Drop the comments that tell the ospf instance's rename (#113)

### Miscellaneous 🧹

- Keep clippy's default thresholds (#114)

## [1.15.0-beta.0+sm.5] - 2026-11-30

### Added ✨

- Negotiate ipv6 on the bgp connections alongside ipv4 (#99)

## [1.15.0-beta.0+sm.4] - 2026-11-30

### Breaking changes 💥

- Configure the routeros nodes of a file of format version 2 (#80)
- Build on sliplib v0.21.0 and name a peer as its entry names it (#81)
- Build on sliplib v0.23.0 and call its items in place of the copies (#84)
- Read the files of slipmesh.yaml with --in (#90)

### Build system 🛠️

- Update sliplib to v0.26.0 (#91)
- Take sliplib v0.27.0, which writes a dialed peer's keepalive explicitly (#93)
- Update sliplib to v0.28.1 (main) (#71)
- Update non-major (main) (#82)
- Update sliplib to v0.29.0 (main) (#94)
- Update sliplib to v0.30.0 (#97)

### Changed 🔧

- Colour the diff with anstream (#88)
- Apply every table through one generic step (#89)

### Documentation 📚

- Shorten the README (#96)

### Fixed 🐛

- Update curve25519-dalek to 5.1.0 (#95)

### Tests ✅

- Delete the duplicate tests and merge the rest into tables (#86)
- Take AS numbers from the documentation range (#92)

## [1.15.0-beta.0+sm.3] - 2026-11-21

### Added ✨

- Warn about a link of the node that loses data packets to random trailers (#72)
- Take a dialed peer's keepalive from its config entry (#73)

### Build system 🛠️

- Update sliplib to v0.17.0 (main) (#59)
- Update rust crate clap to 4.6.8 (main) (#64)
- Take sliplib 0.18.0 (#70)
- Raise the minor version for a breaking change before 1.0 (#74)
- Update rust crate clap to 4.6.9 (main) (#77)

### CI/CD ⚙️

- Open the release PR as the organisation's ci app (#67)
- Move the shared workflows to v4.0.2 (#75)

### Miscellaneous 🧹

- Put breaking changes in a changelog section of their own (#63)

## [1.15.0-beta.0+sm.2] - 2026-11-15

### Breaking changes 💥

- Take the router's credentials from the environment (#56)
- Read slipmesh.yaml instead of the patch file (#61)

### Documentation 📚

- Add the code style (#58)
- Keep comments to what the code cannot say (#60)

### Tests ✅

- Pin the flag decision that keeps a check run from applying (#57)

## [1.15.0-beta.0+sm.1] - 2026-11-12

### Added ✨

- Give each routeros wireguard interface the mtu its awg interface has (#50)

### Build system 🛠️

- Update rust crate base64 to 0.23.1 (main) (#33)
- Update talos-extensions to v1.14.5+sm.2 (main) (#34)
- Update sliplib to v0.12.0 (main) (#54)

### CI/CD ⚙️

- Call the shared workflows at slipmesh/.github@v2.4 (#30)
- Check licenses and ship third-party notices through slipmesh/.github@v3.1.0 (#39)

### Changed 🔧

- Take the private key type and clamping from sliplib-secrets (#38)
- Log through sliplib-runtime (#41)
- Take cidr parsing from sliplib-net (#44)
- Read the patch file through sliplib-yaml (#45)
- Take the patch format from sliplib-config (#49)

### Documentation 📚

- Tag alpha.0 when branching a line (#32)

### Fixed 🐛

- Name the patch file once in a read error (#42)
- Log info lines when rust_log is unset (#43)

### Tests ✅

- Tidy up fixtures (#51)

## [1.15.0-alpha.0] - 2026-11-02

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
