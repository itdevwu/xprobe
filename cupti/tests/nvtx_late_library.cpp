// A library with its own NVTX v3 copy that makes no NVTX call until the
// fixture enters "late" mode. Online attach finds it before its first call;
// its nvtxInitialize must not undo the attach.
#include <nvtx3/nvToolsExt.h>

#ifndef XPROBE_LATE_RANGE
#define XPROBE_LATE_RANGE "xprobe_late"
#endif

extern "C" void xprobe_late_ranges()
{
    nvtxInitialize(nullptr);
    nvtxRangePushA(XPROBE_LATE_RANGE);
    nvtxRangePop();
}
