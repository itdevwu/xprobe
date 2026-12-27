# Releasing

Work on a feature or fix branch and open a pull request for it, so the change is reviewed there and listed in the release notes. Land it locally: rebase onto `master`, fast-forward `master` to the branch (GitHub then marks the pull request merged), and tag that commit:

```bash
git fetch origin
git rebase origin/master                 # rewrites nothing when already on top
git push origin <branch>:master          # fast-forward; SHAs stay as on the branch
```

Don't use GitHub's "Rebase and merge" or "Squash and merge" buttons: they recreate every commit with a new SHA, even when `master` could fast-forward, which leaves tags pushed from the branch off `master`.

## 1. Bump versions

Update the version in:
- `Cargo.toml` and `CMakeLists.txt`
- `install.sh` (default version)
- Versioned links in `docs/installation.md`

`just test-interface` checks `Cargo.toml >= install.sh` and the versioned links in `docs/installation.md`.

Pre-releases use `X.Y.Z-dev.N` (CMake takes `X.Y.Z`, PyPI wheel uses PEP 440 `X.Y.Z.devN` so `pip install xprobe` skips them unless `--pre` or an exact version is requested). Tag pre-releases on the feature branch.

## 2. Run the live hardware suite

GitHub Actions runners have no GPU. Before tagging, run the full live suite on the NVIDIA development machine:

```bash
mamba env create --file environment-pytorch.yml
PYTORCH_ENV="$(mamba run -n xprobe-pytorch python -c 'import sys; print(sys.prefix)')" \
  just test-release-live
```

`environment-pytorch.yml` pins Python 3.11 + PyTorch + Triton + NumPy 1.x. `test-release-live` covers BPF/perf, CUDA 12 & 13 CUPTI, short captures, injection, NVTX, multi-source, triggers, external Python sampling, PyTorch, triage, and the GPU, aggregate, multiprocess, PyTorch, and CPU benchmarks (run `just benchmark-python-sampling` separately when Python sampling changed).

## 3. Package and test locally

A release archive bundles the CLI and one CUPTI Agent per supported CUDA major, for x86_64 or aarch64. Build it with Docker on a host of that architecture, the same way CI and the release workflow do:

```bash
just package        # scripts/build-release.sh
tests/install/test_install.sh dist/xprobe-*-linux-$(uname -m).tar.gz
```

`build-release.sh` builds the Agents in NVIDIA's `cuda:*-devel-rockylinux8` images and the CLI in `manylinux_2_28`, all glibc 2.28, then runs `package-release.sh`. That script checks both CUPTI SONAMEs, rejects build-time RPATHs, and enforces a `GLIBC_2.28` ceiling on the CLI and both Agents. `test_install.sh` checks glibc 2.28 acceptance / 2.27 rejection, install, Agents, and uninstall.

On tag push, the release workflow builds on an x86_64 and an aarch64 runner: each runs `build-release.sh`, packages and attests its archive + SPDX SBOM, and builds and tests its PyPI wheel (`scripts/build-wheel.py`, `tests/install/test_wheel.sh`). One job then publishes both archives to GitHub Releases, each architecture verifies its public archive, and both wheels go to PyPI via OIDC trusted publishing before their digests are checked against the build.

## 4. Verify the public release

A release is complete only after verifying the published archive:

```bash
scripts/verify-public-release.sh X.Y.Z
```

This downloads the public archive for the host's architecture and its checksum, checks the SBOM, repeats the installation test, and inspects every shipped ELF against the `GLIBC_2.28` ceiling. Run it on x86_64 and on aarch64.
