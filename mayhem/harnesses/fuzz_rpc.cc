// JSON-RPC request handling: tr_rpc_request_exec(), the entry point the RPC HTTP server hands each
// request body to (rpc-server.cc). Reaches rpcimpl.cc request/batch validation, the legacy-API
// conversion in api-compat.cc, and the read-only method handlers (torrent-get field/ids/format
// parsing, session-get, session-stats, group-get, free-space) and their response serialization.
//
// State kept across inputs, on purpose: one tr_session (created once in LLVMFuzzerInitialize on a
// scratch config dir, with DHT/LPD/uTP/PEX/port forwarding/RPC server off and no listening
// sockets) holding one paused torrent, as in upstream's tests/libtransmission/rpc-test.cc fixture.
// To keep each input's result dependent only on that input, only methods that do not change the
// session are run (the allow-list below is checked on the parsed request, after the same legacy-API
// conversion rpcimpl.cc applies, so no spelling of a mutating method gets through). Requests with any
// other method are rejected with -1.
#include <cstdlib>
#include <string>
#include <string_view>

#include <libtransmission/transmission.h>
#include <libtransmission/api-compat.h>
#include <libtransmission/crypto-utils.h>
#include <libtransmission/quark.h>
#include <libtransmission/rpcimpl.h>
#include <libtransmission/utils.h>
#include <libtransmission/variant.h>

#include "common.h"

using namespace std::literals;

namespace
{
tr_session* g_session = nullptr;

// upstream's zero-filled 3-file test torrent (tests/libtransmission/test-fixtures.h, zeroTorrentInit)
constexpr auto ZeroTorrentBase64 =
            "ZDg6YW5ub3VuY2UzMTpodHRwOi8vd3d3LmV4YW1wbGUuY29tL2Fubm91bmNlMTA6Y3JlYXRlZCBi"
            "eTI1OlRyYW5zbWlzc2lvbi8yLjYxICgxMzQwNykxMzpjcmVhdGlvbiBkYXRlaTEzNTg3MDQwNzVl"
            "ODplbmNvZGluZzU6VVRGLTg0OmluZm9kNTpmaWxlc2xkNjpsZW5ndGhpMTA0ODU3NmU0OnBhdGhs"
            "NzoxMDQ4NTc2ZWVkNjpsZW5ndGhpNDA5NmU0OnBhdGhsNDo0MDk2ZWVkNjpsZW5ndGhpNTEyZTQ6"
            "cGF0aGwzOjUxMmVlZTQ6bmFtZTI0OmZpbGVzLWZpbGxlZC13aXRoLXplcm9lczEyOnBpZWNlIGxl"
            "bmd0aGkzMjc2OGU2OnBpZWNlczY2MDpRiEMYSbRhMVL9e9umo/8KT9ZCS1GIQxhJtGExUv1726aj"
            "/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8KT9ZCS1GIQxhJtGExUv17"
            "26aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8KT9ZCS1GIQxhJtGEx"
            "Uv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8KT9ZCS1GIQxhJ"
            "tGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8KT9ZCS1GI"
            "QxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8KT9ZC"
            "S1GIQxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9umo/8K"
            "T9ZCS1GIQxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9e9um"
            "o/8KT9ZCS1GIQxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRhMVL9"
            "e9umo/8KT9ZCS1GIQxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMYSbRh"
            "MVL9e9umo/8KT9ZCS1GIQxhJtGExUv1726aj/wpP1kJLUYhDGEm0YTFS/XvbpqP/Ck/WQktRiEMY"
            "SbRhMVL9e9umo/8KT9ZCS1GIQxhJtGExUv1726aj/wpP1kJLOlf5A+Tz30nMBVuNM2hpV3wg/103"
            "OnByaXZhdGVpMGVlZQ==";

bool method_allowed(tr_variant const& req)
{
    auto const* map = req.get_if<tr_variant::Map>();
    if (map == nullptr)
    {
        return true; // rejected by rpcimpl before any method runs
    }
    auto copy = tr_variant{};
    copy.merge(req);
    if (map->value_if<std::string_view>(TR_KEY_jsonrpc) != "2.0"sv)
    {
        tr::api_compat::convert_incoming_data(copy); // what rpcimpl.cc does for legacy requests
    }
    auto const* cmap = copy.get_if<tr_variant::Map>();
    if (cmap == nullptr)
    {
        return false;
    }
    auto const method = tr_quark_new(cmap->value_if<std::string_view>(TR_KEY_method).value_or(""sv));
    switch (method)
    {
    case TR_KEY_torrent_get:
    case TR_KEY_session_get:
    case TR_KEY_session_stats:
    case TR_KEY_group_get:
    case TR_KEY_free_space:
        return true;
    default:
        // unknown names only produce METHOD_NOT_FOUND; anything rpcimpl knows besides the above mutates
        return method >= TR_N_KEYS;
    }
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_lib_init(); // as upstream's test fixture does: registers the settings converters
    tr_logSetLevel(TR_LOG_OFF);
    char const* tmp = std::getenv("TMPDIR");
    auto dir = std::string{ tmp != nullptr && *tmp != '\0' ? tmp : "/tmp" } + "/tr-rpc-XXXXXX";
    if (mkdtemp(std::data(dir)) == nullptr)
    {
        std::abort();
    }

    auto settings = tr_variant::Map{};
    settings.insert_or_assign(TR_KEY_download_dir, dir + "/Downloads");
    settings.insert_or_assign(TR_KEY_incomplete_dir, dir + "/Incomplete");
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

    auto const benc = tr_base64_decode(ZeroTorrentBase64);
    auto* const ctor = tr_ctorNew(g_session);
    if (!tr_ctorSetMetainfo(ctor, std::data(benc), std::size(benc), nullptr))
    {
        std::abort();
    }
    tr_ctorSetPaused(ctor, TR_FORCE, true);
    if (tr_torrentNew(ctor, nullptr) == nullptr)
    {
        std::abort();
    }
    tr_ctorFree(ctor);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    // the same parse tr_rpc_request_exec(session, string_view) does; a parse error is answered there
    auto serde = tr_variant_serde::json();
    serde.inplace();
    auto const body = std::string{ tr_fuzz_sv(data, size) };
    auto request = serde.parse(body);
    if (!request)
    {
        tr_rpc_request_exec(g_session, std::string_view{ body }, [](tr_variant&& /*response*/) {});
        return 0;
    }

    if (auto const* vec = request->get_if<tr_variant::Vector>(); vec != nullptr)
    {
        for (auto const& req : *vec)
        {
            if (!method_allowed(req))
            {
                return -1;
            }
        }
    }
    else if (!method_allowed(*request))
    {
        return -1;
    }

    auto response = std::string{};
    tr_rpc_request_exec(
        g_session,
        *request,
        [&response](tr_variant&& resp) { response = tr_variant_serde::json().to_string(resp); });
    return 0;
}
