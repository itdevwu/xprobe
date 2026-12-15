#!/usr/bin/env bash
# Build the release archive in glibc 2.28 containers: both CUPTI Agents in
# NVIDIA's Rocky Linux 8 CUDA images and the CLI in manylinux_2_28. CI, the
# release workflow, and local packaging all run this script, natively on
# x86_64 or aarch64 (the CUDA image digests are multi-arch indexes).
#
#   scripts/build-release.sh            # writes dist/xprobe-X.Y.Z-linux-ARCH.tar.gz
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "${root}"

cuda12_image=nvidia/cuda:12.9.1-devel-rockylinux8@sha256:4d8e976b2af924722f4d6eedf8a5dcf107dd9a4f66e8198aeecb72c96e40420e
cuda13_image=nvidia/cuda:13.3.0-devel-rockylinux8@sha256:13b2512e3697e4145894c651c5159da37a277bcc51ed0e6ad84cc3e821d1ea0f
case $(uname -m) in
  x86_64|amd64)
    cli_image=quay.io/pypa/manylinux_2_28_x86_64@sha256:13fcfc34ebda190dc5781b8abef30bb4ebd41b947cc9e48af93a21ce73492fd4
    ;;
  aarch64|arm64)
    cli_image=quay.io/pypa/manylinux_2_28_aarch64@sha256:daedec8eee37001857cff8e048a301ccb6b70ac8e3c7200b6c431a8748028e96
    ;;
  *)
    echo "unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

out=${XPROBE_RELEASE_BUILD_DIR:-build/release}
rm -rf "${out}"
mkdir -p "${out}/source"
out=$(cd "${out}" && pwd)
# Build from a copy of the tracked files so containers never write to the
# checkout.
git ls-files -z | xargs -0 cp --parents -t "${out}/source"

owner="$(id -u):$(id -g)"
run() {
  local image=$1
  shift
  docker run --rm -v "${out}:/work" -e OWNER="${owner}" "${image}" bash -euo pipefail -c "$*"
}

for major in 12 13; do
  image_var="cuda${major}_image"
  run "${!image_var}" "
    dnf install -y -q cmake make binutils
    cmake -S /work/source -B /tmp/build -DCMAKE_BUILD_TYPE=Release \
      -DXPROBE_BUILD_BPF=OFF -DXPROBE_BUILD_CUPTI=ON -DXPROBE_REQUIRE_CUPTI=ON \
      -DXPROBE_CUDA_MAJOR=${major}
    cmake --build /tmp/build --target xprobe-cupti xprobe-cupti-smoke
    ctest --test-dir /tmp/build --output-on-failure -R cupti-smoke
    install -D -m 0755 /tmp/build/cupti/libxprobe-cupti.so /work/cuda${major}/libxprobe-cupti.so
    chown -R \"\${OWNER}\" /work/cuda${major}
  "
done

run "${cli_image}" '
  dnf install -y -q clang llvm autoconf automake gettext-devel libtool flex bison gawk \
    pkgconfig zlib-devel
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain none >/dev/null
  . "${HOME}/.cargo/env"
  cd /work/source
  rustup toolchain install
  CARGO_TARGET_DIR=/tmp/target cargo build --release --locked -p xprobe-cli
  install -D -m 0755 /tmp/target/release/xprobe /work/cli/xprobe
  chown -R "${OWNER}" /work/cli
'

XPROBE_CLI="${out}/cli/xprobe" \
  XPROBE_CUPTI_AGENT_CUDA12="${out}/cuda12/libxprobe-cupti.so" \
  XPROBE_CUPTI_AGENT_CUDA13="${out}/cuda13/libxprobe-cupti.so" \
  scripts/package-release.sh
