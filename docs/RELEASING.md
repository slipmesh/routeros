# Releasing

Releases are plain semver, cut from `main`. Before `v2.0.0` they followed the Talos release lines
(`vX.Y.Z+sm.N`); the tool has no tie to Talos.

## Cutting a release

1. Run Actions, then Release PR, on `main`, with the version or empty. Empty computes it from the
   conventional commits since the last tag: a breaking change (`feat!`, a `BREAKING CHANGE:`
   footer) raises the major version, a `feat` the minor, anything else the patch. The first release
   after the Talos lines, `v2.0.0`, is given by hand: the last tag, `v1.15.0-rc.0+sm.2`, is a
   pre-release, and from it the computed version would be another one.
2. The pull request it opens moves `Cargo.toml`'s `version` to the same number without the `v` and
   regenerates `CHANGELOG.md`. Merge it.
3. Only that push builds, once fmt, clippy, the tests and `cargo audit` pass:
   `slipmesh-routeros-linux-{amd64,arm64}`. Once the build succeeds, the commit is tagged and the
   GitHub Release gets the binaries with a `SHA256SUMS`. A failed build leaves no tag, so the same
   version can be released again after the fix. If a later step fails, Re-run failed jobs finishes
   the release while the run's artifacts last, 14 days.

Every other pull request and push runs the checks and builds nothing.

## Withdrawing a broken release

A published release stays: a deleted tag would be reused by the next run of the same version. Put
a warning at the top of its GitHub Release notes naming the release that replaces it, and fix
forward with the next version.
