// HTTP tracker announce / scrape reply parsers (benc body, compact peers/peers6, dict peer lists).
// Byte 0 selects announce (even) or scrape (odd); the rest is the reply body.
#include <libtransmission/transmission.h>
#define LIBTRANSMISSION_ANNOUNCER_MODULE // as tests/libtransmission/announcer-test.cc does
#include <libtransmission/announcer-common.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    auto const body = tr_fuzz_sv(data + 1, size - 1);
    if ((data[0] & 1) == 0)
    {
        auto response = tr_announce_response{};
        tr_announcerParseHttpAnnounceResponse(response, body, "fuzz");
    }
    else
    {
        // the announcer asks for up to TrMultiscrapeMax hashes and pre-fills the rows with them
        auto response = tr_scrape_response{};
        response.row_count = 2;
        for (size_t i = 0; i < response.row_count; ++i)
        {
            response.rows[i] = {};
            response.rows[i].info_hash.fill(static_cast<std::byte>('A' + i));
        }
        tr_announcerParseHttpScrapeResponse(response, body, "fuzz");
    }
    return 0;
}
