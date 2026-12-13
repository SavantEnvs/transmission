// Peer handshake: the bytes a remote peer sends on an incoming BitTorrent connection, read by
// tr_handshake (handshake.cc): the plaintext BEP 3 handshake (protocol name, reserved/extension
// bits, info hash, peer id) and Message Stream Encryption (peer-mse.cc: Ya, PadA, the req1/req2/req3
// hashes, VC, crypto_provide, PadC, IA, then the encrypted BT handshake).
//
// Setup follows upstream's tests/libtransmission/handshake-test.cc: a socketpair, one end wrapped
// by tr_peerIo::new_incoming, a Mediator mock that knows one torrent, and the fixed DH private key
// that test uses, so its recorded encrypted handshake (a seed here) completes. Per input the bytes
// are written to the peer end, which is then shut down, so the handshake ends on success, on a
// protocol error, or on EOF. The harness waits for the done callback.
//
// Not covered here: the peer wire messages that follow a successful handshake (peer-msgs.cc). A
// tr_peerMsgs exists only inside a live swarm (tr_peerMgr's create_bit_torrent_peer), and a
// disconnected peer leaves it only through the swarm's periodic purge, so it cannot be reset per input.
//
// State kept across inputs, on purpose: one tr_session (as in fuzz_resume: no listening sockets,
// DHT/LPD/uTP/PEX/RPC off), read-only here. The tr_handshake, its tr_peerIo and the socketpair are
// created on the session thread for each input and destroyed there before the next one starts.
// The mediator is read-only and its pad() and private_key() are fixed, so the handshake's output
// depends only on the input.
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <event2/util.h>

#include <libtransmission/transmission.h>
#include <libtransmission/crypto-utils.h>
#include <libtransmission/handshake.h>
#include <libtransmission/net.h>
#include <libtransmission/peer-io.h>
#include <libtransmission/peer-mse.h>
#include <libtransmission/peer-socket-tcp.h>
#include <libtransmission/session.h>
#include <libtransmission/variant.h>

#include "common.h"

using namespace std::literals;

namespace
{
tr_session* g_session = nullptr;

class MediatorMock final : public tr_handshake::Mediator
{
public:
    explicit MediatorMock(tr_session* session)
        : session_{ session }
    {
        // the key from handshake-test.cc's incomingEncrypted test
        auto const str = tr_base64_decode("0EYKCwBWQ4Dg9kX3c5xxjVtBDKw="sv);
        if (std::size(str) != std::size(private_key_))
        {
            std::abort();
        }
        std::copy_n(reinterpret_cast<std::byte const*>(std::data(str)), std::size(str), std::begin(private_key_));

        auto peer_id = tr_peer_id_t{};
        std::ranges::copy("-TR4100-fuzzfuzzfuzz"sv, std::begin(peer_id));
        torrent_ = TorrentInfo{
            .info_hash = *tr_sha1_from_string("2c6b6858d61da9543d4231a71db4b1c9264b0685"sv),
            .client_peer_id = peer_id,
            .id = tr_torrent_id_t{ 101 },
            .is_done = false,
            .is_running = true,
        };
    }

    [[nodiscard]] std::optional<TorrentInfo> torrent(tr_sha1_digest_t const& info_hash) const override
    {
        return info_hash == torrent_.info_hash ? std::optional{ torrent_ } : std::nullopt;
    }

    [[nodiscard]] std::optional<TorrentInfo> torrent_from_obfuscated(tr_sha1_digest_t const& obfuscated) const override
    {
        return obfuscated == tr_sha1::digest("req2"sv, torrent_.info_hash) ? std::optional{ torrent_ } : std::nullopt;
    }

    [[nodiscard]] tr::TimerMaker& timer_maker() override
    {
        return session_->timerMaker();
    }

    [[nodiscard]] bool allows_dht() const override
    {
        return false;
    }

    [[nodiscard]] size_t pad(void* setme, size_t maxlen) const override
    {
        auto const len = std::min(maxlen, size_t{ 10 });
        std::fill_n(static_cast<char*>(setme), len, ' ');
        return len;
    }

    [[nodiscard]] tr_message_stream_encryption::DH::private_key_bigend_t private_key() const override
    {
        return private_key_;
    }

    void set_utp_failed(tr_sha1_digest_t const& /*info_hash*/, tr_socket_address const& /*socket_address*/) override
    {
    }

private:
    tr_session* const session_;
    TorrentInfo torrent_ = {};
    tr_message_stream_encryption::DH::private_key_bigend_t private_key_ = {};
};

MediatorMock* g_mediator = nullptr;

template<typename F>
void run_on_session_thread(F&& func)
{
    auto done = std::promise<void>{};
    g_session->queue_session_thread(
        [&]()
        {
            func();
            done.set_value();
        });
    done.get_future().wait();
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_lib_init();
    tr_logSetLevel(TR_LOG_OFF);
    char const* tmp = std::getenv("TMPDIR");
    auto dir = std::string{ tmp != nullptr && *tmp != '\0' ? tmp : "/tmp" } + "/tr-handshake-XXXXXX";
    if (mkdtemp(std::data(dir)) == nullptr)
    {
        std::abort();
    }

    auto settings = tr_variant::Map{};
    settings.insert_or_assign(TR_KEY_download_dir, dir + "/Downloads");
    settings.insert_or_assign(TR_KEY_port_forwarding_enabled, false);
    settings.insert_or_assign(TR_KEY_dht_enabled, false);
    settings.insert_or_assign(TR_KEY_lpd_enabled, false);
    settings.insert_or_assign(TR_KEY_utp_enabled, false);
    settings.insert_or_assign(TR_KEY_pex_enabled, false);
    settings.insert_or_assign(TR_KEY_rpc_enabled, false);
    settings.insert_or_assign(TR_KEY_message_level, static_cast<int64_t>(TR_LOG_OFF));
    settings.insert_or_assign(TR_KEY_ip_endpoints_ipv4, tr_variant::Vector{});
    settings.insert_or_assign(TR_KEY_ip_endpoints_ipv6, tr_variant::Vector{});
    g_session = tr_sessionInit(dir, false, tr_variant{ std::move(settings) });
    if (g_session == nullptr)
    {
        std::abort();
    }
    g_mediator = new MediatorMock{ g_session };
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto sockpair = std::array<evutil_socket_t, 2>{ -1, -1 };
    if (evutil_socketpair(AF_UNIX, SOCK_STREAM, 0, std::data(sockpair)) != 0 ||
        evutil_make_socket_nonblocking(sockpair[0]) != 0)
    {
        std::abort();
    }
    // a unix socket's buffer holds the whole input; the peer end then signals EOF
    auto const* walk = data;
    for (auto left = size; left > 0;)
    {
        auto const n = send(sockpair[1], walk, left, 0);
        if (n < 0)
        {
            std::abort();
        }
        walk += n;
        left -= static_cast<size_t>(n);
    }
    shutdown(sockpair[1], SHUT_WR);

    auto result = std::promise<void>{};
    auto finished = false;
    auto handshake = std::unique_ptr<tr_handshake>{};
    run_on_session_thread(
        [&]()
        {
            auto const peer_addr = tr_socket_address{ *tr_address::from_string("127.0.0.1"sv), tr_port::from_host(8080) };
            auto io = tr_peerIo::new_incoming(
                g_session,
                &g_session->top_bandwidth_,
                tr_peer_socket_tcp::create(*g_session, peer_addr, static_cast<tr_socket_t>(sockpair[0])));
            handshake = std::make_unique<tr_handshake>(
                g_mediator,
                std::move(io),
                TR_CLEAR_PREFERRED,
                [&](tr_handshake::Result const& /*res*/)
                {
                    if (!finished)
                    {
                        finished = true;
                        result.set_value();
                    }
                    return true;
                });
            // An incoming io is first read when bandwidth is allocated, which tr_peerMgr's
            // bandwidth_pulse does every 500 ms; make that same call now. Reads are then
            // driven by the socket's read events.
            g_session->top_bandwidth_.allocate(500);
        });
    result.get_future().wait();
    run_on_session_thread([&]() { handshake.reset(); });
    tr_net_close_socket(sockpair[1]);
    return 0;
}
