#!/bin/sh
set -eu

output_dir=$1
agent="${output_dir}/libxprobe-cupti.so"
fixture="${output_dir}/nvtx-range-fixture"
xprobe=/workspace/target/debug/xprobe
pids=

gcc -std=c11 -D_GNU_SOURCE -DXPROBE_HAS_CUPTI=1 -fPIC -shared -pthread \
  -O2 -Wall -Wextra -Wpedantic -Werror \
  -I/workspace/cupti/include -isystem /usr/local/cuda/include \
  /workspace/cupti/src/cupti_agent.c \
  -L/usr/local/cuda/lib64 -Wl,-rpath,/usr/local/cuda/lib64 -lcupti \
  -o "${agent}"

g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -fPIC -shared \
  -isystem /usr/local/cuda/include \
  /workspace/cupti/tests/nvtx_late_library.cpp -ldl \
  -o "${output_dir}/libxprobe-nvtx-late.so"

g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -fPIC -shared \
  -DXPROBE_LATE_RANGE='"xprobe_relative"' -isystem /usr/local/cuda/include \
  /workspace/cupti/tests/nvtx_late_library.cpp -ldl \
  -o "${output_dir}/libxprobe-nvtx-relative.so"

g++ -std=c++17 -pthread -O2 -Wall -Wextra -Wpedantic -Werror \
  -isystem /usr/local/cuda/include \
  /workspace/cupti/tests/nvtx_range_fixture.cpp \
  -L"${output_dir}" -Wl,-rpath,"${output_dir}" -lxprobe-nvtx-late -ldl \
  -o "${fixture}"

trap 'chmod 0644 "${output_dir}"/* 2>/dev/null || true; for p in ${pids}; do kill "${p}" 2>/dev/null || true; wait "${p}" 2>/dev/null || true; done' EXIT

# start_fixture <name> <startup|online>: sets pid and mode.
start_fixture()
{
  mode="${output_dir}/$1.mode"
  printf '%s\n' nested >"${mode}"
  # From the output directory, so ./libxprobe-nvtx-relative.so resolves.
  if [ "$2" = startup ]; then
    (cd "${output_dir}" && exec env NVTX_INJECTION64_PATH="${agent}" "${fixture}" "${mode}" \
      >"${output_dir}/$1.log" 2>"${output_dir}/$1.stderr") &
  else
    (cd "${output_dir}" && exec "${fixture}" "${mode}" \
      >"${output_dir}/$1.log" 2>"${output_dir}/$1.stderr") &
  fi
  pid=$!
  pids="${pids} ${pid}"
  attempt=0
  while ! grep -q '^ready$' "${output_dir}/$1.log"; do
    if ! kill -0 "${pid}" 2>/dev/null; then
      set +e
      wait "${pid}"
      status=$?
      set -e
      echo "NVTX fixture $1 exited before readiness with status ${status}" >&2
      exit 1
    fi
    attempt=$((attempt + 1))
    if [ "${attempt}" -ge 100 ]; then
      echo "timed out waiting for NVTX fixture $1" >&2
      exit 1
    fi
    sleep 0.01
  done
}

set_mode()
{
  printf '%s\n' "$1" >"${mode}.next"
  mv "${mode}.next" "${mode}"
  sleep 0.05
}

# measure <result> <fixture mode> <selector filter> [max events]
measure()
{
  set_mode "$2"
  "${xprobe}" measure \
    --evidence full \
    --pid "${pid}" \
    --agent "${agent}" \
    --from "cuda:nvtx_range_start:$3" \
    --to "cuda:nvtx_range_end:$3" \
    --match exact \
    --samples 8 \
    --max-events "${4:-4096}" \
    --timeout-ms 30000 \
    --events-out "${output_dir}/$1.jsonl" \
    --json --non-interactive --no-color >"${output_dir}/$1.json"
}

start_fixture startup startup
measure nested nested 'name~^xprobe_outer$'
measure extended nested 'name~^xprobe_inner_ex$'
measure registered nested 'name~^xprobe_registered$'
measure cross cross 'name~^xprobe_cross_thread$'
measure domain domain 'domain=xprobe_domain:name~^xprobe_domain_push$'
measure domain_registered domain 'name~^xprobe_domain_registered$'
measure domain_process domain 'domain=xprobe_c_domain:name~^xprobe_domain_start$'
measure late late 'name~^xprobe_late$'

set +e
measure limit nested 'name~^xprobe_outer$' 1
limit_status=$?
set -e
if [ "${limit_status}" -eq 0 ]; then
  echo "NVTX record limit capture unexpectedly succeeded" >&2
  exit 1
fi

measure long long 'name~^xprobe_long_range_.*'

# Online attach: no NVTX_INJECTION64_PATH, so measure injects the Agent and
# ARM attaches it to the fixture's NVTX v3 copy. xprobe_registered was
# registered before that and stays unnamed; the domains are created after.
start_fixture online online
measure online_nested nested 'name~^xprobe_outer$'
measure online_domain domain 'domain=xprobe_domain:name~^xprobe_domain_push$'
measure online_domain_registered domain 'name~^xprobe_domain_registered$'
measure online_domain_process domain 'domain=xprobe_c_domain:name~^xprobe_domain_start$'
# The late library made no NVTX call before the first ARM attached it.
measure online_late late 'name~^xprobe_late$'
# A library the fixture opens by a relative name after the first attach.
measure online_relative relative 'name~^xprobe_relative$'
