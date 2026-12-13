// JSON deserializer (settings.json, RPC bodies) + re-serialize as JSON and bencode.
#include <libtransmission/variant.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto serde = tr_variant_serde::json();
    if (auto var = serde.parse(tr_fuzz_sv(data, size)); var)
    {
        (void)serde.to_string(*var);
        (void)tr_variant_serde::benc().to_string(*var);
    }
    return 0;
}
