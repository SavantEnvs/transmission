// Resume files: the .resume a session reads back for each torrent when it is added or restarted
// (resume.cc tr_resume::load via tr_torrent::init). Reaches resume.cc's loaders for peers/peers6
// compact lists, progress/bitfields, file priorities and wanted flags, labels, speed limits, ratio
// and idle settings, filenames and group, and bitfield.cc / completion.cc.
//
// State kept across inputs, on purpose: one tr_session (created once in LLVMFuzzerInitialize on a
// scratch config dir, DHT/LPD/uTP/PEX/port forwarding/RPC server off, no listening sockets), as in
// upstream's tests/libtransmission/test-fixtures.h SessionTest. Per input the bytes are written as
// <config>/resume/<info hash>.resume for upstream's zero-filled test torrent, the torrent is added
// paused (which loads that file), and then removed; the harness waits on the session thread until
// the removal has run, so the next input starts with no torrent in the session.
#include <cstdio>
#include <cstdlib>
#include <future>
#include <string>

#include <libtransmission/transmission.h>
#include <libtransmission/crypto-utils.h>
#include <libtransmission/session.h>
#include <libtransmission/torrent.h>
#include <libtransmission/torrent-ctor.h>
#include <libtransmission/torrent-metainfo.h>
#include <libtransmission/utils.h>
#include <libtransmission/variant.h>

#include "common.h"

namespace
{
tr_session* g_session = nullptr;
std::string g_benc;
std::string g_resume_file;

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

void drain_session_thread()
{
    auto done = std::promise<void>{};
    g_session->queue_session_thread([&done]() { done.set_value(); });
    done.get_future().wait();
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_lib_init(); // as upstream's test fixture does: registers the settings converters
    tr_logSetLevel(TR_LOG_OFF);
    char const* tmp = std::getenv("TMPDIR");
    auto dir = std::string{ tmp != nullptr && *tmp != '\0' ? tmp : "/tmp" } + "/tr-resume-XXXXXX";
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

    g_benc = tr_base64_decode(ZeroTorrentBase64);
    auto tm = tr_torrent_metainfo{};
    if (!tm.parse_benc(g_benc))
    {
        std::abort();
    }
    g_resume_file = tm.resume_file(g_session->resumeDir());
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    if (FILE* f = std::fopen(g_resume_file.c_str(), "wb"); f != nullptr)
    {
        std::fwrite(data, 1, size, f);
        std::fclose(f);
    }
    else
    {
        std::abort();
    }

    auto* const ctor = tr_ctorNew(g_session);
    if (!tr_ctorSetMetainfo(ctor, std::data(g_benc), std::size(g_benc), nullptr))
    {
        std::abort();
    }
    tr_ctorSetPaused(ctor, TR_FORCE, true);
    auto* const tor = tr_torrentNew(ctor, nullptr); // loads g_resume_file
    tr_ctorFree(ctor);
    if (tor != nullptr)
    {
        (void)tr_torrentStat(tor);
        tr_torrentRemove(tor, false, nullptr);
    }
    drain_session_thread();
    return 0;
}
