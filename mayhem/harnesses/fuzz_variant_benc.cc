// Generic bencode deserializer (resume files, tracker replies, LTEP, transmission-edit) + re-serialize.
#include <libtransmission/variant.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto serde = tr_variant_serde::benc();
    if (auto var = serde.parse(tr_fuzz_sv(data, size)); var)
    {
        (void)serde.to_string(*var);
        (void)tr_variant_serde::json().to_string(*var);
    }
    return 0;
}
