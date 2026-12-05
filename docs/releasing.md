# Releasing

Work on a feature or fix branch, rebase-merge into `master`, then tag the merged commit.

## 1. Bump versions

Update the version in:
- `Cargo.toml` and `CMakeLists.txt`
- `install.sh` (default version)
- Versioned links in `docs/installation.md`

`just test-agent-contract` checks `Cargo.toml >= install.sh` and the versioned links in `docs/installation.md`.

Pre-releases use `X.Y.Z-dev.N` (CMake takes `X.Y.Z`, PyPI wheel uses PEP 440 `X.Y.Z.devN` so `pip install xprobe` skips them unless `--pre` or an exact version is requested). Tag pre-releases on the feature branch.

## 2. Run the live hardware suite

GitHub Actions runners have no GPU. Before tagging, run the full live suite on the NVIDIA development machine:

```bash
mamba env create --file environment-pytorch.yml
PYTORCH_ENV="$(mamba run -n xprobe-pytorch python -c 'import sys; print(sys.prefix)')" \
  just test-release-live
```

`environment-pytorch.yml` pins Python 3.11 + PyTorch + Triton + NumPy 1.x. `test-release-live` covers BPF/perf, CUDA 12 & 13 CUPTI, injection, NVTX, multi-source, triggers, external Python sampling, PyTorch, triage, and the GPU, aggregate, multiprocess, PyTorch, and CPU benchmarks (run `just benchmark-python-sampling` separately when Python sampling changed).

## 3. Package and test locally

A release archive bundles the CLI and one CUPTI Agent per supported CUDA major. Build it with Docker, the same way CI and the release workflow do:

```bash
just package        # scripts/build-release.sh
tests/install/test_install.sh dist/xprobe-*-linux-x86_64.tar.gz
```

`build-release.sh` builds the Agents in NVIDIA's `cuda:*-devel-rockylinux8` images and the CLI in `manylinux_2_28`, all glibc 2.28, then runs `package-release.sh`. That script checks both CUPTI SONAMEs, rejects build-time RPATHs, and enforces a `GLIBC_2.28` ceiling on the CLI and both Agents. `test_install.sh` checks glibc 2.28 acceptance / 2.27 rejection, install, Agents, and uninstall.

On tag push, the release workflow runs `build-release.sh`, packages and attests the archive + SPDX SBOM, builds the PyPI wheel (`scripts/build-wheel.py`, tested by `tests/install/test_wheel.sh`), publishes to GitHub Releases, and publishes the wheel via PyPI OIDC trusted publishing before re-verifying the downloaded wheel.

## 4. Verify the public release

A release is complete only after verifying the published archive:

```bash
scripts/verify-public-release.sh X.Y.Z
```

This downloads the public archive and checksum, checks the SBOM, repeats the installation test, and inspects every shipped ELF against the `GLIBC_2.28` ceiling.
