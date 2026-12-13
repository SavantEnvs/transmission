// uTP: UDP datagrams from a remote peer, handed to tr_utp_packet (tr-utp.cc) exactly as the
// session's UDP reader does (tr-udp.cc) for anything that is not a DHT or UDP-tracker packet.
// Reaches libutp's packet parser and connection state machine (SYN/STATE/DATA/FIN/RESET, the
// selective-ACK extension), and on an accepted SYN transmission's own uTP glue: utp_on_accept,
// tr_peer_socket_utp and the incoming peer handshake that tr_session::addIncoming starts on it.
//
// Input format: a sequence of datagrams, each a 2-byte big-endian length followed by that many
// bytes (a short tail is one last datagram). All of an input's datagrams come from one source
// address, and tr_utp_packet runs on the session thread, as in the real reader.
//
// State kept across inputs, on purpose: one tr_session with uTP enabled (DHT/LPD/PEX/RPC/port
// forwarding off, no torrents). libutp keys every connection on the source address plus the
// connection id, and each input uses a source address no earlier input used (127.0.0.0/8 address
// and port, counted up per input), so no input can reach a connection an earlier input opened.
// Those connections are closed by libutp's own timeouts on the session thread. Replies go to that
// loopback source address, where nothing listens.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <string>

#include <libtransmission/transmission.h>
#include <libtransmission/session.h>
#include <libtransmission/tr-utp.h>
#include <libtransmission/variant.h>

#include "common.h"

namespace
{
tr_session* g_session = nullptr;
uint64_t g_input_count = 0;
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_lib_init();
    tr_logSetLevel(TR_LOG_OFF);
    char const* tmp = std::getenv("TMPDIR");
    auto dir = std::string{ tmp != nullptr && *tmp != '\0' ? tmp : "/tmp" } + "/tr-utp-XXXXXX";
    if (mkdtemp(std::data(dir)) == nullptr)
    {
        std::abort();
    }

    auto settings = tr_variant::Map{};
    settings.insert_or_assign(TR_KEY_download_dir, dir + "/Downloads");
    settings.insert_or_assign(TR_KEY_port_forwarding_enabled, false);
    settings.insert_or_assign(TR_KEY_dht_enabled, false);
    settings.insert_or_assign(TR_KEY_lpd_enabled, false);
    settings.insert_or_assign(TR_KEY_utp_enabled, true);
    settings.insert_or_assign(TR_KEY_pex_enabled, false);
    settings.insert_or_assign(TR_KEY_rpc_enabled, false);
    settings.insert_or_assign(TR_KEY_message_level, static_cast<int64_t>(TR_LOG_OFF));
    g_session = tr_sessionInit(dir, false, tr_variant{ std::move(settings) });
    if (g_session == nullptr || g_session->utp_context == nullptr)
    {
        std::abort();
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    // a source address no earlier input used: 127.x.y.z, port 1024..65535
    auto const n = g_input_count++;
    auto from = sockaddr_in{};
    from.sin_family = AF_INET;
    from.sin_port = htons(static_cast<uint16_t>(1024U + n % 64512U));
    from.sin_addr.s_addr = htonl((uint32_t{ 127 } << 24) | static_cast<uint32_t>((n / 64512U + 1U) & 0xFFFFFFU));

    auto done = std::promise<void>{};
    g_session->queue_session_thread(
        [&]()
        {
            auto const* walk = data;
            auto left = size;
            while (left > 0)
            {
                auto len = left;
                if (left >= 2)
                {
                    len = std::min<size_t>(left - 2, (size_t{ walk[0] } << 8) | walk[1]);
                    walk += 2;
                    left -= 2;
                }
                tr_utp_packet(walk, len, reinterpret_cast<sockaddr const*>(&from), sizeof(from), g_session);
                walk += len;
                left -= len;
            }
            tr_utp_issue_deferred_acks(g_session);
            done.set_value();
        });
    done.get_future().wait();
    return 0;
}
