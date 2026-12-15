#!/usr/bin/env bash
# Measure CUDA Graph launches traced as a whole. The target starts with the
# Agent and XPROBE_CUPTI_GRAPH_TRACE=1, replays a graph in a tight loop, and
# instantiates a fresh executable graph every 2000 replays, so new graphs
# appear while graph tracing is off between captures. xprobe measures graph
# durations with snapshots, pairs cudaGraphLaunch with graph starts, records
# the same graph's kernels in a kernel capture, then arms and stops graph
# captures repeatedly. A target without graph tracing must be refused.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: run-cupti-graph-trace-live.sh <output-directory> <rounds>" >&2
  exit 2
fi
output=$1
rounds=$2
build_dir=/tmp/xprobe-graph-trace
cuda_root=/usr/local/cuda
agent="${build_dir}/libxprobe-cupti.so"
fixture="${build_dir}/xprobe-graph-replay"
xprobe=/workspace/target/debug/xprobe
mkdir -p "${build_dir}"

compute_capability=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | sed -n '1p')
compute_arch=${compute_capability//./}
gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -fPIC -shared -pthread -O2 \
  -Wall -Wextra -Wpedantic -Werror \
  -I/workspace/cupti/include -isystem "${cuda_root}/include" \
  /workspace/cupti/src/cupti_agent.c \
  -L"${cuda_root}/lib64" -Wl,-rpath,"${cuda_root}/lib64" -lcupti -o "${agent}"
nvcc -std=c++17 -O2 -gencode="arch=compute_${compute_arch},code=sm_${compute_arch}" \
  /workspace/cupti/tests/cuda_graph_replay_fixture.cu -o "${fixture}"

# start_target <name> <graph-trace>: sets target_pid, socket, and heartbeat
start_target() {
  local name=$1 trace=$2
  socket="${build_dir}/${name}.sock"
  heartbeat="${build_dir}/${name}.heartbeat"
  rm -f "${build_dir}/${name}".{ready,stop} "${heartbeat}" "${socket}"
  env XPROBE_CUPTI_SOCKET="${socket}" CUDA_INJECTION64_PATH="${agent}" \
    ${trace:+XPROBE_CUPTI_GRAPH_TRACE=1} \
    "${fixture}" "${build_dir}/${name}.ready" "${build_dir}/${name}.stop" "${heartbeat}" 24 2000 \
    2>"${output}/graph-trace-${name}.stderr" &
  target_pid=$!
  for _ in $(seq 1 1000); do
    [[ -e "${build_dir}/${name}.ready" ]] && return 0
    sleep 0.01
  done
  echo "${name} target did not become ready" >&2
  exit 1
}
stop_target() {
  touch "${build_dir}/$1.stop"
  wait "$2" || echo "$1 target exited $?" >>"${output}/graph-trace-failure"
}

start_target traced 1
traced=${target_pid}
traced_socket=${socket}
traced_heartbeat=${heartbeat}
trap 'touch "${build_dir}"/*.stop 2>/dev/null; kill ${traced} 2>/dev/null || true' EXIT

measure() {
  timeout 60 "${xprobe}" measure --pid "${traced}" --cupti-socket "${traced_socket}" "$@" \
    2>>"${output}/graph-trace-measure.stderr"
}
# CUDA 12 delivers graph records only at STOP: snapshots (--samples) are
# refused there, and duration captures are used instead.
cuda_major=$(nvcc --version | sed -n 's/.*release \([0-9]*\)\..*/\1/p')
echo "${cuda_major}" >"${output}/graph-trace-cuda-major"
if [[ ${cuda_major} -ge 13 ]]; then
  window=(--samples 2000)
else
  window=(--duration-ms 300)
  measure --from cuda:graph_start --to cuda:graph_end --match exact --samples 100 \
    --timeout-ms 20000 >"${output}/graph-trace-samples-refused.json" || true
fi
measure --from cuda:graph_start --to cuda:graph_end --match exact "${window[@]}" --evidence full \
  --max-events 100000 --timeout-ms 20000 >"${output}/graph-trace-duration.json" || true
# The launch and the graph are on different clocks; CUPTI's GPU timestamps
# can drift from the host clock, so a fixed sample count may never be
# reached. Measure a window and count inverted pairs too.
measure --from cuda:runtime_api:cudaGraphLaunch:entry --to cuda:graph_start \
  --match exact --duration-ms 300 --max-events 100000 --timeout-ms 20000 \
  >"${output}/graph-trace-launch.json" || true
# With graph tracing off between graph captures, kernels of graph launches
# are recorded one by one.
measure --from cuda:kernel_start --to cuda:kernel_end --match exact --aggregate \
  --duration-ms 100 --max-groups 16 --timeout-ms 20000 \
  >"${output}/graph-trace-kernels.json" || true
# Every node of every replay: each graph launch's kernels share its
# correlation ID, so a launch inside the window has all 24 of them.
measure --from cuda:kernel_start --to cuda:kernel_end --match exact \
  --duration-ms 30 --max-events 400000 --timeout-ms 20000 \
  --events-out "${output}/graph-trace-node-kernels.jsonl" \
  >"${output}/graph-trace-node-kernels.json" || true

beats() { cat "${traced_heartbeat}" 2>/dev/null || echo 0; }
completed=0
clock_rounds=0
for round in $(seq 1 "${rounds}"); do
  before=$(beats)
  if ! measure --from cuda:graph_start --to cuda:graph_end --match exact \
      --duration-ms 50 --max-events 100000 --timeout-ms 20000 \
      >"${output}/graph-trace-round.json"; then
    # On virtualized hosts such as WSL2, CUPTI before 13.0 timestamps can be
    # off by more than this 50 ms window, moving a whole round before ARM.
    # That must be reported as such, never as an empty capture.
    if [[ ${cuda_major} -lt 13 ]] &&
        grep -q '"code": "CLOCK_ALIGNMENT_FAILED"' "${output}/graph-trace-round.json" &&
        grep -q '"records_before_arm"' "${output}/graph-trace-round.json"; then
      clock_rounds=$((clock_rounds + 1))
    else
      echo "round ${round}: measure failed" >>"${output}/graph-trace-failure"
      cat "${output}/graph-trace-round.json" >>"${output}/graph-trace-failure"
      break
    fi
  fi
  # A crashed or deadlocked target never beats again.
  waited=0
  while [[ $(beats) -le ${before} && ${waited} -lt 200 ]]; do
    sleep 0.05
    waited=$((waited + 1))
  done
  if [[ $(beats) -le ${before} ]]; then
    echo "round ${round}: target stopped advancing" >>"${output}/graph-trace-failure"
    break
  fi
  completed=${round}
done
echo "${completed}" >"${output}/graph-trace-completed"
echo "${clock_rounds}" >"${output}/graph-trace-clock-rounds"
beats >"${output}/graph-trace-replays"
stop_target traced "${traced}"

# Without XPROBE_CUPTI_GRAPH_TRACE the Agent refuses graph endpoints.
start_target untraced ""
untraced=${target_pid}
set +e
timeout 60 "${xprobe}" measure --pid "${untraced}" --cupti-socket "${socket}" \
  --from cuda:graph_start --to cuda:graph_end --match exact --samples 10 \
  --timeout-ms 10000 >"${output}/graph-trace-untraced.json" 2>/dev/null
echo $? >"${output}/graph-trace-untraced-exit"
set -e
stop_target untraced "${untraced}"
chmod 0644 "${output}"/graph-trace-*
