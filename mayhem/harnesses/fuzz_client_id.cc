// Peer-id -> client name decoder; the peer id comes from the remote's handshake.
// Bytes 0..19 are the peer id; byte 20 (optional) picks the output buffer length.
#include <algorithm>
#include <cstring>
#include <vector>

#include <libtransmission/transmission.h>
#include <libtransmission/clients.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto id = tr_peer_id_t{};
    if (size < std::size(id))
    {
        return -1;
    }
    std::memcpy(std::data(id), data, std::size(id));
    size_t buflen = 128;
    if (size > std::size(id))
    {
        buflen = std::max<size_t>(1, data[std::size(id)]);
    }
    auto buf = std::vector<char>(buflen);
    tr_clientForId(std::data(buf), std::size(buf), id);
    return 0;
}
