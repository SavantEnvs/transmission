// Shared setup for the transmission fuzz harnesses.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <libtransmission/log.h>

// Parsers log every rejected input; silence them once. The level is never changed by an input.
#define TR_FUZZ_QUIET_INIT()                                         \
    extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) \
    {                                                                \
        tr_logSetLevel(TR_LOG_OFF);                                  \
        return 0;                                                    \
    }

inline std::string_view tr_fuzz_sv(uint8_t const* data, size_t size)
{
    return { reinterpret_cast<char const*>(data), size };
}
