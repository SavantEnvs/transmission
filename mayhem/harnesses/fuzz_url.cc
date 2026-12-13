// URL / tracker-URL parsers and the text form of an announce list (tracker list from RPC/GUI).
#include <libtransmission/transmission.h>
#include <libtransmission/announce-list.h>
#include <libtransmission/web-utils.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto const sv = tr_fuzz_sv(data, size);
    if (auto const parsed = tr_urlParse(sv); parsed)
    {
        (void)parsed->sitename;
    }
    (void)tr_urlParseTracker(sv);
    (void)tr_urlIsValid(sv);
    (void)tr_urlIsValidTracker(sv);
    (void)tr_urlPercentDecode(sv);
    (void)tr_urlTrackerLogName(sv);
    auto al = tr_announce_list{};
    if (al.parse(sv))
    {
        (void)al.to_string();
    }
    return 0;
}
