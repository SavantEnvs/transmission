// magnet: link parser (btih/btmh hashes, tr=, ws=, dn=).
#include <libtransmission/transmission.h>
#include <libtransmission/magnet-metainfo.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto mm = tr_magnet_metainfo{};
    if (mm.parseMagnet(tr_fuzz_sv(data, size)))
    {
        (void)mm.magnet();
        (void)mm.announce_list().to_string();
    }
    return 0;
}
