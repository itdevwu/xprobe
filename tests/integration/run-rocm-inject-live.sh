#!/usr/bin/env bash
# Inside a ROCm image: build the ROCm Agent, inject it into a process that is
# already calling HIP, and measure those calls. Needs no GPU: without one HIP
# returns errors, but its calls still go through the dispatch table
# rocprofiler-sdk wraps.
set -euo pipefail

output=$1
rocm=${ROCM_PATH:-/opt/rocm}
[[ -d ${rocm}/include/rocprofiler-sdk ]] || rocm=$(echo /opt/rocm/core*)
xprobe=/workspace/target/debug/xprobe
agent=/tmp/xprobe-rocm/libxprobe-rocm.so
export LD_LIBRARY_PATH=${rocm}/lib

mkdir -p /tmp/xprobe-rocm
gcc -std=c11 -D_GNU_SOURCE -D__HIP_PLATFORM_AMD__=1 -fPIC -shared -pthread -O2 \
  -Wall -Wextra -Wpedantic -Werror -I/workspace/cupti/include -I/workspace/cupti/src \
  -isystem "${rocm}/include" /workspace/rocm/src/rocm_agent.c \
  -ldl -Wl,--no-undefined -o "${agent}"
gcc -O2 -Wall -Wextra -Werror /workspace/rocm/tests/hip_api_fixture.c -ldl -o /tmp/hip-target

target_pid=
start_target() {
  rm -f /tmp/target.out
  "$@" /tmp/hip-target >/tmp/target.out 2>"${output}/target.stderr" &
  target_pid=$!
  for _ in $(seq 100); do
    grep -q ready /tmp/target.out 2>/dev/null && return
    sleep 0.1
  done
  echo "the HIP target did not start" >&2
  cat "${output}/target.stderr" >&2
  exit 1
}
stop_target() {
  kill -0 "${target_pid}" # it survived
  kill "${target_pid}"
  wait "${target_pid}" || true
}
trap 'kill "${target_pid}" 2>/dev/null || true; chmod -R a+rX "${output}"' EXIT

call=hip:runtime_api:hipGetDeviceCount
measure() {
  "${xprobe}" measure --pid "${target_pid}" --agent "${agent}" --timeout-ms 20000 \
    --json --non-interactive --no-color "$@"
}

start_target env
"${xprobe}" validate --pid "${target_pid}" --from hip:kernel_start --to hip:kernel_end \
  --match exact >"${output}/validate.json"
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  --events-out "${output}/late.jsonl" >"${output}/late-1.json"
# The Agent stays loaded and serves another capture.
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/late-2.json"
measure --from hip:kernel_start --to hip:kernel_end --match exact --aggregate \
  --duration-ms 200 >"${output}/kernels.json"
# With events, the Agent also follows HIP streams. No kernel runs, so there is
# no pair; the target must keep calling HIP.
measure --from hip:kernel_start --to hip:kernel_end --match exact \
  --duration-ms 200 >"${output}/streams.json" || true
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/after-streams.json"
measure --from hip:runtime_api:hipNoSuchCall:entry --to hip:runtime_api:hipNoSuchCall:exit \
  --match exact --samples 1 >"${output}/misspelled.json" || true
# A gap trigger arms on HIP activity for this target; nothing fires here.
mkdir -p "${output}/trigger"
"${xprobe}" measure --pid "${target_pid}" --agent "${agent}" --timeout-ms 1000 --json \
  --non-interactive --no-color --trigger-gap-ms 1 --events-out "${output}/trigger" \
  >"${output}/trigger.json" || true
stop_target

# The same Agent loaded by rocprofiler-sdk at startup.
start_target env ROCP_TOOL_LIBRARIES="${agent}"
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/startup.json"
stop_target
# Asks for rocprofiler's attach library, which keeps queues and code objects
# from the start. It loads once HSA is up, so only with a GPU.
start_target env ROCP_TOOL_ATTACH=1
grep -o 'librocprofiler-sdk-attach.*' "/proc/${target_pid}/maps" | sort -u \
  >"${output}/attach-library.txt" || true
"${xprobe}" validate --pid "${target_pid}" --from hip:kernel_start --to hip:kernel_end \
  --match exact >"${output}/attach-validate.json"
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/attach.json"
measure --from hip:kernel_start --to hip:kernel_end --match exact --aggregate \
  --duration-ms 200 >"${output}/attach-kernels.json"
stop_target

# Another tool holds the SDK. From 1.4.1 on the SDK takes the Agent as well.
gcc -std=c11 -D__HIP_PLATFORM_AMD__=1 -fPIC -shared -O2 -Wall -Wextra -Werror \
  -isystem "${rocm}/include" /workspace/rocm/tests/other_tool.c \
  -L"${rocm}/lib" -lrocprofiler-sdk -o /tmp/xprobe-rocm/libother-tool.so
readlink -f "${rocm}/lib/librocprofiler-sdk.so.1" >"${output}/sdk.txt"
start_target env ROCP_TOOL_LIBRARIES=/tmp/xprobe-rocm/libother-tool.so
"${xprobe}" validate --pid "${target_pid}" --from "${call}:entry" --to "${call}:exit" \
  --match exact >"${output}/shared-validate.json"
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/shared.json" || true
stop_target

# Both from the start. Before ROCm 10.3 the SDK drops the last name of a
# list that does not end with a colon.
start_target env ROCP_TOOL_LIBRARIES="/tmp/xprobe-rocm/libother-tool.so:${agent}:"
measure --from "${call}:entry" --to "${call}:exit" --match exact --samples 50 \
  >"${output}/both.json"
stop_target
