#!/usr/bin/env bash
# Build and run agent_test.c in a ROCm image. Arguments are compiler flags,
# such as "-O1 -fsanitize=thread".
set -euo pipefail

rocm=${ROCM_PATH:-/opt/rocm}
[[ -d ${rocm}/include/rocprofiler-sdk ]] || rocm=$(echo /opt/rocm/core*)
flags=(-std=c11 -D_GNU_SOURCE -D__HIP_PLATFORM_AMD__=1 -pthread -g
  -Wall -Wextra -Wpedantic -Werror -Icupti/include -Icupti/src
  -isystem "${rocm}/include" "$@")
build=$(mktemp -d)

gcc "${flags[@]}" -fPIC -shared rocm/tests/fake_sdk.c \
  -Wl,-soname,librocprofiler-sdk.so.1 -o "${build}/librocprofiler-sdk.so.1"
gcc "${flags[@]}" rocm/tests/agent_test.c "${build}/librocprofiler-sdk.so.1" \
  -Wl,-rpath,"${build}" -ldl -o "${build}/agent-test"
# ThreadSanitizer needs a fixed address space layout.
timeout 120 setarch -R "${build}/agent-test"
