cmake_minimum_required(VERSION 3.20)

project(xprobe VERSION 0.7.8 LANGUAGES C)

include(CTest)

option(XPROBE_BUILD_BPF "Build the eBPF probes" ON)
option(XPROBE_BUILD_CUPTI "Build the CUPTI agent" ON)
option(XPROBE_BUILD_ROCM "Build the experimental ROCm agent" OFF)

if(XPROBE_BUILD_BPF)
  add_subdirectory(bpf)
endif()

if(XPROBE_BUILD_CUPTI)
  add_subdirectory(cupti)
endif()

if(XPROBE_BUILD_ROCM)
  add_subdirectory(rocm)
endif()

add_subdirectory(tests)
