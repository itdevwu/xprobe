set shell := ["bash", "-cu"]

cuda_smoke_image := "nvcr.io/nvidia/cuda:13.3.0-base-ubuntu24.04@sha256:bcf7d05f0b13b9bbb86d9a4cd039d331894b8f1145ad009d1af75023bcd1dc5c"
cuda12_devel_image := "nvidia/cuda:12.9.1-devel-ubuntu24.04@sha256:020bc241a628776338f4d4053fed4c38f6f7f3d7eb5919fecb8de313bb8ba47c"
cuda12_compat_build_image := "nvidia/cuda:12.9.1-devel-ubuntu22.04@sha256:bd4e2680a261c212f1e2fea241606f71497dc67a417f73175d794ec8212b5ba8"
cuda12_min_devel_image := "nvidia/cuda:12.0.1-devel-ubuntu22.04@sha256:0632323ec456b33654d489f3ddd336f3b3ea1c87e6421a91a37f6768e659f08c"
cuda13_devel_image := "nvcr.io/nvidia/cuda:13.3.0-devel-ubuntu24.04@sha256:ef2203909e80b8b976cfc672f7e2ae2b00bc0e25c404ee86d89e10a3802f1c52"
rocm_image := "rocm/dev-ubuntu-24.04:7.2.4"
pytorch_image := "nvcr.io/nvidia/pytorch:25.06-py3@sha256:3cb18e2c438db8af2d3a659ca27fac5da328640261c38c48a34edcd223c38af9"

default:
    @just --list

build:
    cargo build --workspace
    cmake -S . -B build -G Ninja
    cmake --build build

test: build
    cargo test --workspace
    ctest --test-dir build --output-on-failure
    python3 tests/interface/test_interface.py target/debug/xprobe
    python3 tests/interface/test_trace_analysis.py
    python3 tests/interface/test_multi_process_workflow.py
    python3 tests/interface/test_workflow_routes.py

test-interface: build
    python3 tests/interface/test_interface.py target/debug/xprobe
    python3 tests/interface/test_trace_analysis.py
    python3 tests/interface/test_multi_process_workflow.py
    python3 tests/interface/test_workflow_routes.py
    python3 tests/interface/test_pytorch_reference.py target/debug/xprobe

test-skill-install:
    tests/interface/test_skill_install.sh

test-install:
    sh -n install.sh tests/install/test_install.sh
    bash -n scripts/check-glibc-ceiling.sh scripts/verify-public-release.sh tests/install/test_glibc_ceiling.sh tests/install/test_wheel.sh
    python3 -I -m py_compile scripts/build-wheel.py
    python3 tests/install/test_release_sbom.py
    tests/install/test_glibc_ceiling.sh
    tests/install/test_install.sh

test-bpf:
    cmake -S . -B build -G Ninja -DXPROBE_BUILD_BPF=ON
    cmake --build build --target xprobe-bpf

test-bpf-live: build
    python3 tests/integration/test_uprobe.py "{{cuda_smoke_image}}"
    python3 tests/integration/test_linux.py "{{cuda_smoke_image}}"

test-cpu-live: build
    cargo test -p xprobe-cli --test cpu_sampling -- --ignored --test-threads=1

test-cupti:
    cmake -S . -B build -G Ninja -DXPROBE_BUILD_CUPTI=ON
    cmake --build build --target xprobe-cupti-smoke
    ctest --test-dir build --output-on-failure -R cupti

test-cupti-live: build
    python3 tests/integration/test_cupti.py "{{cuda13_devel_image}}" target/debug/xprobe

test-cupti-live-cuda12: build
    python3 tests/integration/test_cupti.py "{{cuda12_devel_image}}" target/debug/xprobe

test-cupti-live-cuda12-min: build
    python3 tests/integration/test_cuda12_compat.py "{{cuda12_compat_build_image}}" "{{cuda12_min_devel_image}}" target/debug/xprobe

# Inject a real CUDA 13 Agent into a process that does not use CUDA; needs
# no GPU, so it also runs on GPU-less x86_64 and aarch64 hosts.
test-inject-agent-live: build
    mkdir -p build/inject-agent
    docker run --rm -v "$PWD:/workspace" -w /workspace "{{cuda13_devel_image}}" bash -euc '\
      gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -fPIC -shared -pthread -O2 \
        -Wall -Wextra -Wpedantic -Werror -I/workspace/cupti/include \
        -isystem /usr/local/cuda/include /workspace/cupti/src/cupti_agent.c \
        -L/usr/local/cuda/lib64 -lcupti -o build/inject-agent/libxprobe-cupti.so; \
      cp -L /usr/local/cuda/lib64/libcupti.so.13 build/inject-agent/; \
      chown -R "$(stat -c %u:%g /workspace)" build/inject-agent'
    XPROBE_TEST_AGENT="$PWD/build/inject-agent/libxprobe-cupti.so" \
      XPROBE_TEST_CUPTI_DIR="$PWD/build/inject-agent" \
      cargo test -p xprobe-cli --test inject_agent -- --ignored

# Run the Agent against a stand-in CUPTI: STOP while a callback is held up,
# and on CUDA 12 the activity clock. Needs no GPU.
test-cupti-capture-stop image=cuda13_devel_image:
    docker run --rm -v "$PWD:/workspace:ro" -w /workspace "{{image}}" bash -euc '\
      gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -pthread -O2 \
        -Wall -Wextra -Wpedantic -Werror -Icupti/include \
        -isystem /usr/local/cuda/include cupti/tests/capture_stop.c -ldl -o /tmp/capture-stop; \
      timeout 60 /tmp/capture-stop'

test-cupti-capture-stop-cuda12:
    just test-cupti-capture-stop "{{cuda12_devel_image}}"

# Short and polled captures on a busy GPU: --timeout-ms below STOP's own time,
# the target's speed while --samples polls it, and a GPU that is never idle.
test-short-capture-live: build
    python3 tests/integration/test_short_capture.py "{{cuda13_devel_image}}"

test-short-capture-live-cuda12: build
    python3 tests/integration/test_short_capture.py "{{cuda12_devel_image}}"

# Neither ROCm recipe needs an AMD GPU. The image lacks libdw, which
# rocprofiler-sdk links.
[private]
rocm-test-image base=rocm_image:
    printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq gcc libdw1 >/dev/null\n' "{{base}}" \
      | docker build -q -t "xprobe-rocm-test:$(echo "{{base}}" | tr -c 'A-Za-z0-9.\n' -)" - >/dev/null

# Run the ROCm Agent against a stand-in rocprofiler-sdk: every record kind and
# capture mode, and what happens when the SDK misbehaves.
test-rocm-agent base=rocm_image flags="-O2": (rocm-test-image base)
    docker run --rm --security-opt seccomp=unconfined -v "$PWD:/workspace:ro" -w /workspace \
      "xprobe-rocm-test:$(echo "{{base}}" | tr -c 'A-Za-z0-9.\n' -)" rocm/tests/run-agent-test.sh {{flags}}

# Inject the ROCm Agent into a process already using a real HIP runtime.
test-rocm-inject-live base=rocm_image: build (rocm-test-image base)
    python3 tests/integration/test_rocm_inject.py "xprobe-rocm-test:$(echo "{{base}}" | tr -c 'A-Za-z0-9.\n' -)"

test-injection-live: build
    python3 tests/integration/test_inject.py "{{cuda13_devel_image}}"

test-injection-live-cuda12: build
    python3 tests/integration/test_inject.py "{{cuda12_devel_image}}"

test-cupti-burst-live: build
    python3 tests/integration/test_cupti_burst.py "{{cuda13_devel_image}}" 50000

test-cupti-burst-live-cuda12: build
    python3 tests/integration/test_cupti_burst.py "{{cuda12_devel_image}}" 50000

test-cupti-graph-stress-live: build
    python3 tests/integration/test_cupti_graph_stress.py "{{cuda13_devel_image}}" 50 24

test-cupti-graph-stress-live-cuda12: build
    python3 tests/integration/test_cupti_graph_stress.py "{{cuda12_devel_image}}" 100 24

test-cupti-graph-trace-live: build
    python3 tests/integration/test_cupti_graph_trace.py "{{cuda13_devel_image}}" 50

test-cupti-graph-trace-live-cuda12: build
    python3 tests/integration/test_cupti_graph_trace.py "{{cuda12_devel_image}}" 50

test-multisource-live: build
    python3 tests/integration/test_multisource.py "{{cuda13_devel_image}}" target/debug/xprobe

test-python-sample-live: build
    python3 tests/integration/test_python_sample.py

test-trigger-live: build
    python3 tests/integration/test_trigger.py "{{cuda13_devel_image}}" target/debug/xprobe

test-multisource-live-cuda12: build
    python3 tests/integration/test_multisource.py "{{cuda12_devel_image}}" target/debug/xprobe

test-pytorch-symbols: build
    python3 tests/integration/test_pytorch_symbols.py --python "${PYTORCH_PYTHON:?set PYTORCH_PYTHON to a Python with torch}"

test-pytorch-live: build
    if [[ -n "${PYTORCH_ENV:-}" ]]; then python3 tests/integration/test_pytorch.py "{{cuda_smoke_image}}" "${PYTORCH_ENV}"; else python3 tests/integration/test_pytorch.py "{{pytorch_image}}"; fi

test-pytorch-cuda-live: build
    if [[ -n "${PYTORCH_ENV:-}" ]]; then python3 tests/integration/test_pytorch_cuda.py --image "{{cuda12_devel_image}}" --pytorch-env "${PYTORCH_ENV}"; else python3 tests/integration/test_pytorch_cuda.py --image "{{pytorch_image}}"; fi

test-pytorch-profiler-live: build
    python3 tests/integration/test_pytorch_profiler_handoff.py "{{pytorch_image}}"

capture-pytorch-fixtures: build
    python3 tests/integration/capture_pytorch_fixtures.py --image "{{pytorch_image}}"

test-triage-live: build
    if [[ -n "${PYTORCH_ENV:-}" ]]; then python3 tests/integration/test_triage.py --image "{{cuda12_devel_image}}" --pytorch-env "${PYTORCH_ENV}"; else python3 tests/integration/test_triage.py --image "{{pytorch_image}}"; fi

test-nvtx-live: build
    python3 tests/integration/test_nvtx.py --image "{{cuda13_devel_image}}"

test-nvtx-live-cuda12: build
    python3 tests/integration/test_nvtx.py --image "{{cuda12_devel_image}}"

test-release-live:
    [[ -n "${PYTORCH_ENV:-}" ]] || { echo "set PYTORCH_ENV to an existing environment with PyTorch" >&2; exit 2; }
    just test-bpf-live
    just test-cpu-live
    just test-cupti-capture-stop-cuda12
    just test-cupti-live-cuda12
    just test-cupti-burst-live-cuda12
    just test-cupti-graph-stress-live-cuda12
    just test-cupti-graph-trace-live-cuda12
    just test-nvtx-live-cuda12
    just test-cupti-live-cuda12-min
    just test-short-capture-live-cuda12
    just test-injection-live-cuda12
    just test-multisource-live-cuda12
    just test-cupti-capture-stop
    just test-cupti-live
    just test-cupti-burst-live
    just test-cupti-graph-stress-live
    just test-cupti-graph-trace-live
    just test-nvtx-live
    just test-short-capture-live
    just test-injection-live
    just test-multisource-live
    just test-trigger-live
    just test-python-sample-live
    just test-pytorch-live
    just test-pytorch-cuda-live
    just test-pytorch-profiler-live
    just test-triage-live
    just benchmark-gpu
    just benchmark-aggregate
    just benchmark-multiprocess
    just benchmark-pytorch
    just benchmark-cpu

benchmark-gpu:
    python3 benchmarks/cuda-callback/run.py "{{cuda13_devel_image}}"

benchmark-aggregate:
    python3 benchmarks/cuda-aggregate/run.py "{{cuda13_devel_image}}"

benchmark-multiprocess:
    python3 benchmarks/cuda-multiprocess/run.py "{{cuda13_devel_image}}"

benchmark-pytorch: build
    if [[ -n "${PYTORCH_ENV:-}" ]]; then python3 benchmarks/pytorch/run.py --image "{{cuda12_devel_image}}" --pytorch-env "${PYTORCH_ENV}"; else python3 benchmarks/pytorch/run.py --image "{{pytorch_image}}"; fi

benchmark-python-sampling: build
    python3 benchmarks/python-sampling/run.py

benchmark-cpu: build
    python3 benchmarks/cpu-inventory/run-container.py "{{cuda12_devel_image}}"

benchmark-cpu-host: build
    python3 benchmarks/cpu-inventory/run.py

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

# Commit messages on this branch that are not on master yet.
lint-commits range="origin/master..HEAD":
    gitlint --commits {{range}}

# Known vulnerabilities in the locked dependencies (needs cargo-audit).
audit:
    cargo audit

lint:
    cargo clippy --workspace --all-targets -- -D warnings

schemas:
    cargo run --package xprobe-protocol --bin generate-schemas

package:
    scripts/build-release.sh

gpu-smoke:
    docker run --rm --runtime=nvidia --gpus all {{cuda_smoke_image}} nvidia-smi --query-gpu=name,driver_version,compute_cap --format=csv,noheader
