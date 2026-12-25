# The ROCm Agent needs rocprofiler-sdk's headers to build and nothing of ROCm
# to link: it loads the target's own SDK.
find_path(
  XPROBE_ROCPROFILER_INCLUDE_DIR
  NAMES rocprofiler-sdk/rocprofiler.h
  HINTS "$ENV{ROCM_PATH}" "/opt/rocm" "/opt/rocm/core"
  PATH_SUFFIXES include
)
if(NOT XPROBE_ROCPROFILER_INCLUDE_DIR)
  message(FATAL_ERROR "rocprofiler-sdk headers were not found; set ROCM_PATH")
endif()

find_package(Threads REQUIRED)
add_library(xprobe-rocm SHARED src/rocm_agent.c)
target_include_directories(
  xprobe-rocm
  PRIVATE "${PROJECT_SOURCE_DIR}/cupti/include" "${PROJECT_SOURCE_DIR}/cupti/src"
)
target_include_directories(
  xprobe-rocm SYSTEM PRIVATE "${XPROBE_ROCPROFILER_INCLUDE_DIR}"
)
target_compile_definitions(xprobe-rocm PRIVATE _GNU_SOURCE __HIP_PLATFORM_AMD__=1)
target_compile_features(xprobe-rocm PRIVATE c_std_11)
target_compile_options(xprobe-rocm PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_libraries(xprobe-rocm PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
target_link_options(xprobe-rocm PRIVATE -Wl,--no-undefined)
install(TARGETS xprobe-rocm LIBRARY DESTINATION lib/xprobe/rocm)
