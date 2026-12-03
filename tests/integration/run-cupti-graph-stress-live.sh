#!/usr/bin/env bash
# Arm and stop GPU kernel captures over and over while the target replays a
# CUDA Graph in a tight loop, and fail if a capture or the target hangs.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: run-cupti-graph-stress-live.sh <output-directory> <rounds> <nodes>" >&2
  exit 2
fi
output=$1
rounds=$2
nodes=$3
build_dir=/tmp/xprobe-graph-stress
cuda_root=/usr/local/cuda
agent="${build_dir}/libxprobe-cupti.so"
fixture="${build_dir}/xprobe-graph-replay"
socket="${build_dir}/cupti.sock"
heartbeat="${build_dir}/heartbeat"
mkdir -p "${build_dir}"
rm -f "${build_dir}"/{ready,stop} "${heartbeat}" "${socket}"

compute_capability=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | sed -n '1p')
compute_arch=${compute_capability//./}
gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -fPIC -shared -pthread -O2 \
  -Wall -Wextra -Wpedantic -Werror \
  -I/workspace/cupti/include -isystem "${cuda_root}/include" \
  /workspace/cupti/src/cupti_agent.c \
  -L"${cuda_root}/lib64" -Wl,-rpath,"${cuda_root}/lib64" -lcupti -o "${agent}"
nvcc -std=c++17 -O2 -gencode="arch=compute_${compute_arch},code=sm_${compute_arch}" \
  /workspace/cupti/tests/cuda_graph_replay_fixture.cu -o "${fixture}"

XPROBE_CUPTI_SOCKET="${socket}" CUDA_INJECTION64_PATH="${agent}" \
  "${fixture}" "${build_dir}/ready" "${build_dir}/stop" "${heartbeat}" "${nodes}" \
  2>"${output}/graph-stress-target.stderr" &
target=$!
trap 'touch "${build_dir}/stop"; kill "${target}" 2>/dev/null || true' EXIT
for _ in $(seq 1 1000); do
  [[ -e "${build_dir}/ready" ]] && break
  sleep 0.01
done
[[ -e "${build_dir}/ready" ]] || { echo "fixture did not become ready" >&2; exit 1; }

beats() { cat "${heartbeat}" 2>/dev/null || echo 0; }
completed=0
for round in $(seq 1 "${rounds}"); do
  before=$(beats)
  set +e
  timeout 40 /workspace/target/debug/xprobe measure --pid "${target}" \
    --cupti-socket "${socket}" --from cuda:kernel_start --to cuda:kernel_end \
    --match exact --aggregate --duration-ms 50 --max-groups 16 --timeout-ms 20000 \
    >"${output}/graph-stress-round.json" 2>>"${output}/graph-stress-measure.stderr"
  status=$?
  set -e
  # A deadlocked target never beats again; a briefly stalled host only delays
  # the next beat. Wait up to 10 s and record any wait over 1 s.
  waited=0
  after=$(beats)
  while [[ ${after} -le ${before} && ${waited} -lt 200 ]]; do
    sleep 0.05
    waited=$((waited + 1))
    after=$(beats)
  done
  if [[ ${waited} -gt 20 ]]; then
    echo "round ${round}: heartbeat advanced after $((waited * 50)) ms" \
      >>"${output}/graph-stress-stalls"
  fi
  if [[ ${status} -ne 0 || ${after} -le ${before} ]]; then
    echo "round ${round}: measure exit ${status}, heartbeat ${before} -> ${after}" \
      >"${output}/graph-stress-failure"
    cp "${output}/graph-stress-round.json" "${output}/graph-stress-failed-round.json"
    break
  fi
  completed=${round}
done
echo "${completed}" >"${output}/graph-stress-completed"
touch "${build_dir}/stop"
# A hung target never sees stop; leave it to the container teardown.
for _ in $(seq 1 500); do
  kill -0 "${target}" 2>/dev/null || break
  sleep 0.01
done
if kill -0 "${target}" 2>/dev/null; then
  echo "target did not exit after stop" >>"${output}/graph-stress-failure"
fi
chmod 0644 "${output}"/graph-stress-*
