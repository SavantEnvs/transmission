// UDP tracker (BEP 15) replies: tr_announcer_udp::handle_message(), which the session's UDP socket
// calls for every datagram it receives (session-udp / tr_session::on_udp_message). Reaches
// announcer-udp.cc: connect/announce/scrape/error reply parsing, compact peer lists, and the
// tracker's connection/request state machine.
//
// Like upstream's tests/libtransmission/announcer-udp-test.cc, a mock Mediator stands in for the
// socket and DNS (it resolves the tracker to 127.0.0.1 and records what the announcer sends). Each
// input gets a fresh announcer, so nothing carries over between inputs.
//
// Input: byte 0 picks the request (bit 0: scrape instead of announce; bits 1-3: number of info
// hashes to scrape - 1). Then datagrams, each [mode:1][len:2 big-endian][payload:len], delivered in
// order from the tracker's address. If mode bit 0 is set, the transaction id of the announcer's
// latest request is inserted after the 4-byte action, as a tracker echoes it (BEP 15); the id is a
// random nonce the announcer picks (tr_rand_obj), so a fuzzer could never reproduce it otherwise.
// With the bit clear the payload is delivered as-is (the mismatched-id path).
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string_view>
#include <thread>
#include <vector>

#include <sys/socket.h>

#define LIBTRANSMISSION_ANNOUNCER_MODULE

#include <libtransmission/transmission.h>
#include <libtransmission/announcer.h>
#include <libtransmission/announcer-common.h>
#include <libtransmission/net.h>
#include <libtransmission/utils.h>

#include "common.h"

using namespace std::literals;

namespace
{
class FuzzMediator final : public tr_announcer_udp::Mediator
{
public:
    void sendto(void const* buf, size_t buflen, sockaddr const* sa, socklen_t salen) override
    {
        auto const* const bytes = static_cast<uint8_t const*>(buf);
        last_sent_.assign(bytes, bytes + buflen);
        std::memcpy(&to_, sa, salen);
        tolen_ = salen;
        ++n_sent_;
    }

    [[nodiscard]] std::optional<tr_address> announce_ip() const override
    {
        return {};
    }

    [[nodiscard]] std::optional<tr_socket_address> dns_lookup(
        tr_address_type const ip_protocol,
        std::string_view /*name*/,
        uint16_t const service,
        std::string_view /*log_name*/) const override
    {
        if (ip_protocol != TR_AF_INET)
        {
            return {};
        }
        return tr_socket_address{ *tr_address::from_string("127.0.0.1"sv), tr_port::from_host(service) };
    }

    std::vector<uint8_t> last_sent_;
    sockaddr_storage to_ = {};
    socklen_t tolen_ = 0;
    size_t n_sent_ = 0;
};

constexpr auto TrackerUrl = "udp://127.0.0.1:6969/announce"sv;
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_lib_init();
    tr_logSetLevel(TR_LOG_OFF); // never changed by an input
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    tr_timeUpdate(1700000000); // fixed clock: every input sees the same timestamps

    auto mediator = FuzzMediator{};
    auto announcer = tr_announcer_udp::create(mediator);

    auto const flags = data[0];
    if ((flags & 1U) != 0U)
    {
        auto req = tr_scrape_request{};
        req.scrape_url = TrackerUrl;
        req.info_hash_count = std::min<size_t>(1U + ((flags >> 1U) & 7U), TrMultiscrapeMax);
        for (size_t i = 0; i < req.info_hash_count; ++i)
        {
            req.info_hash[i].fill(static_cast<std::byte>(0x11 * (i + 1)));
        }
        announcer->scrape(req, [](tr_scrape_response const& r) { (void)r.row_count; });
    }
    else
    {
        auto req = tr_announce_request{};
        req.event = TR_ANNOUNCE_EVENT_STARTED;
        req.port = tr_port::from_host(51413);
        req.key = 0x12345678U;
        req.numwant = 80;
        req.leftUntilComplete = 1000;
        req.announce_url = TrackerUrl;
        req.peer_id.fill('A');
        req.info_hash.fill(std::byte{ 0x22 });
        announcer->announce(
            req,
            [](tr_announce_response const& r) { (void)(std::size(r.pex) + std::size(r.pex6) + r.seeders.value_or(0)); });
    }

    // The DNS lookup runs on a std::async thread (announcer-udp.cc); the announcer sends its
    // connect request on the upkeep after it completes, as the session's upkeep timer drives it.
    for (int i = 0; i < 100000 && mediator.n_sent_ == 0; ++i)
    {
        announcer->upkeep();
        if (mediator.n_sent_ == 0)
        {
            std::this_thread::yield();
        }
    }
    if (mediator.n_sent_ == 0)
    {
        return 0;
    }
    auto const from = mediator.to_;
    auto const fromlen = mediator.tolen_;

    size_t pos = 1;
    while (pos + 3 <= size)
    {
        auto const mode = data[pos];
        auto const len = std::min<size_t>((size_t{ data[pos + 1] } << 8U) | data[pos + 2], size - pos - 3);
        auto const* const payload = data + pos + 3;
        pos += 3 + len;

        auto msg = std::vector<uint8_t>{};
        if ((mode & 1U) != 0U && std::size(mediator.last_sent_) >= 16)
        {
            // [action:4][transaction id echoed from our latest request:4][rest of payload]
            auto const head = std::min<size_t>(len, 4);
            msg.insert(std::end(msg), payload, payload + head);
            msg.resize(4);
            msg.insert(std::end(msg), std::begin(mediator.last_sent_) + 12, std::begin(mediator.last_sent_) + 16);
            msg.insert(std::end(msg), payload + head, payload + len);
        }
        else
        {
            msg.assign(payload, payload + len);
        }
        (void)announcer->handle_message(
            std::data(msg),
            std::size(msg),
            reinterpret_cast<sockaddr const*>(&from),
            fromlen);
        announcer->upkeep();
    }
    return 0;
}
