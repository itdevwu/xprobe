#!/usr/bin/env bash
# Inside a CUDA image: captures that end quickly or poll a running capture,
# against targets that keep the GPU busy.
set -euo pipefail

output=$1
build=/tmp/xprobe-short-capture
cuda_root=/usr/local/cuda
xprobe=/workspace/target/debug/xprobe
arch=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | sed -n '1s/\.//p')

mkdir -p "${build}"
gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -fPIC -shared -pthread -O2 \
  -Wall -Wextra -Wpedantic -Werror -I/workspace/cupti/include \
  -isystem "${cuda_root}/include" /workspace/cupti/src/cupti_agent.c \
  -L"${cuda_root}/lib64" -Wl,-rpath,"${cuda_root}/lib64" -lcupti -o "${build}/agent.so"
nvcc -std=c++17 -O2 -gencode="arch=compute_${arch},code=sm_${arch}" \
  /workspace/cupti/tests/cuda_busy_fixture.cu -o "${build}/target"

start_target() {
  rm -f "${build}/agent.sock" "${build}/stop"
  XPROBE_CUPTI_SOCKET="${build}/agent.sock" CUDA_INJECTION64_PATH="${build}/agent.so" \
    "${build}/target" "$1" "${build}/stop" >"${output}/$1.rates" 2>"${output}/$1.stderr" &
  target_pid=$!
  for _ in $(seq 100); do
    [[ -S "${build}/agent.sock" ]] && grep -q ready "${output}/$1.rates" && return
    sleep 0.1
  done
  echo "the $1 target did not start" >&2
  exit 1
}
stop_target() {
  touch "${build}/stop"
  wait "${target_pid}"
}
trap 'kill "${target_pid}" 2>/dev/null || true; chmod -R a+rX "${output}"' EXIT

measure() {
  "${xprobe}" measure --pid "${target_pid}" --cupti-socket "${build}/agent.sock" \
    --match exact --json --non-interactive --no-color "$@"
}
now_ms() {
  awk '{printf "%d\n", $1 * 1000}' /proc/uptime
}
kernels=(--from cuda:kernel_start --to cuda:kernel_end)
nothing=(--from 'cuda:kernel_start:name~nonexistent' --to 'cuda:kernel_end:name~nonexistent')

start_target short
sleep 1.5
now_ms >"${output}/polling.start"
# No pair ever matches, so the capture is polled until its timeout.
measure "${nothing[@]}" --samples 1 --timeout-ms 1500 >"${output}/polling.json" || true
now_ms >"${output}/polling.end"
# The Agent needs about as long to stop as this capture lasts.
measure "${nothing[@]}" --samples 1 --timeout-ms 150 >"${output}/brief.json" || true
measure "${kernels[@]}" --samples 50 >"${output}/after-brief.json"
stop_target

start_target queued
for round in 1 2 3; do
  measure "${kernels[@]}" --samples 20 --timeout-ms 10000 >"${output}/queued-${round}.json"
done
stop_target
