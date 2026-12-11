#include <nvtx3/nvtx3.hpp>

#include <dlfcn.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

extern "C" void xprobe_late_ranges();

namespace {

std::string read_mode(const char *path)
{
    std::ifstream input(path);
    std::string mode;
    input >> mode;
    return mode;
}

void nested_ranges()
{
    nvtxRangePushA("xprobe_outer");
    nvtxEventAttributes_t attributes = {};
    attributes.version = NVTX_VERSION;
    attributes.size = NVTX_EVENT_ATTRIB_STRUCT_SIZE;
    attributes.messageType = NVTX_MESSAGE_TYPE_ASCII;
    attributes.message.ascii = "xprobe_inner_ex";
    nvtxRangePushEx(&attributes);
    std::this_thread::sleep_for(std::chrono::microseconds(100));
    nvtxRangePop();
    nvtxRangePop();
}

void cross_thread_range()
{
    nvtxRangeId_t id = nvtxRangeStartA("xprobe_cross_thread");
    std::thread end_thread([id] {
        std::this_thread::sleep_for(std::chrono::microseconds(100));
        nvtxRangeEnd(id);
    });
    end_thread.join();
}

void long_range()
{
    static const std::string name =
        "xprobe_long_range_" + std::string(180, 'x');
    nvtxRangePushA(name.c_str());
    std::this_thread::sleep_for(std::chrono::microseconds(100));
    nvtxRangePop();
}

struct xprobe_domain {
    static constexpr char const *name{"xprobe_domain"};
};

struct xprobe_domain_message {
    static constexpr char const *message{"xprobe_domain_registered"};
};

// Domain ranges as NVTX3 C++ and the Python nvtx package emit them. The C++
// domain and its registered string are created on first use, so an Agent
// attached before the fixture enters this mode sees both.
void domain_ranges()
{
    {
        nvtx3::scoped_range_in<xprobe_domain> range{"xprobe_domain_push"};
        std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
    {
        auto &name = nvtx3::registered_string_in<xprobe_domain>::get<
            xprobe_domain_message>();
        nvtx3::scoped_range_in<xprobe_domain> range{name};
    }
    // CUPTI returns a new handle for every nvtxDomainCreateA call.
    nvtxDomainHandle_t domain = nvtxDomainCreateA("xprobe_c_domain");
    nvtxEventAttributes_t attributes = {};
    attributes.version = NVTX_VERSION;
    attributes.size = NVTX_EVENT_ATTRIB_STRUCT_SIZE;
    attributes.messageType = NVTX_MESSAGE_TYPE_ASCII;
    attributes.message.ascii = "xprobe_domain_start";
    nvtxRangeId_t id = nvtxDomainRangeStartEx(domain, &attributes);
    nvtxDomainRangeEnd(domain, id);
    // The same name in the default domain, which domain= must exclude.
    nvtxRangePushA("xprobe_domain_push");
    nvtxRangePop();
}

void registered_range()
{
    static const nvtxStringHandle_t name =
        nvtxDomainRegisterStringA(nullptr, "xprobe_registered");
    nvtxEventAttributes_t attributes = {};
    attributes.version = NVTX_VERSION;
    attributes.size = NVTX_EVENT_ATTRIB_STRUCT_SIZE;
    attributes.messageType = NVTX_MESSAGE_TYPE_REGISTERED;
    attributes.message.registered = name;
    nvtxRangePushEx(&attributes);
    nvtxRangePop();
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::cerr << "usage: nvtx_range_fixture <mode-file>\n";
        return 2;
    }
    nvtxRangePushA("xprobe_init");
    nvtxRangePop();
    std::cout << "ready" << std::endl;

    for (;;) {
        const std::string mode = read_mode(argv[1]);
        registered_range();
        if (mode == "nested") {
            nested_ranges();
        } else if (mode == "cross") {
            cross_thread_range();
        } else if (mode == "long") {
            long_range();
        } else if (mode == "domain") {
            domain_ranges();
        } else if (mode == "late") {
            xprobe_late_ranges();
        } else if (mode == "relative") {
            // A library opened by a relative name, as dlopen("./x.so") does.
            static void (*relative_ranges)() = [] {
                void *library = dlopen("./libxprobe-nvtx-relative.so", RTLD_NOW);
                return library == nullptr
                           ? nullptr
                           : reinterpret_cast<void (*)()>(
                                 dlsym(library, "xprobe_late_ranges"));
            }();
            if (relative_ranges == nullptr) {
                std::cerr << "cannot load ./libxprobe-nvtx-relative.so\n";
                return 4;
            }
            relative_ranges();
        } else {
            std::cerr << "unknown mode: " << mode << '\n';
            return 3;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
