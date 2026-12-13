// Blocklist import: the PeerGuardian (P2P plaintext), eMule DAT and CIDR line parsers, range merge,
// the .bin save and its reload — the path tr_blocklistSetContent() and blocklist-update take with a
// downloaded list. Each input starts from an empty blocklist folder, so no state carries over.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>

#include <libtransmission/transmission.h>
#include <libtransmission/blocklist.h>
#include <libtransmission/net.h>

#include "common.h"

namespace
{
std::string g_folder;
std::string g_input;
} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    tr_logSetLevel(TR_LOG_OFF);
    char const* tmp = std::getenv("TMPDIR");
    auto tmpl = std::string{ tmp != nullptr && *tmp != '\0' ? tmp : "/tmp" } + "/tr-blocklist-XXXXXX";
    if (mkdtemp(std::data(tmpl)) == nullptr)
    {
        std::abort();
    }
    g_folder = tmpl + "/blocklists";
    g_input = tmpl + "/input.txt";
    std::filesystem::create_directories(g_folder);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto ec = std::error_code{};
    for (auto const& entry : std::filesystem::directory_iterator{ g_folder, ec })
    {
        std::filesystem::remove_all(entry.path(), ec);
    }
    if (FILE* f = std::fopen(g_input.c_str(), "wb"); f != nullptr)
    {
        std::fwrite(data, 1, size, f);
        std::fclose(f);
    }
    else
    {
        std::abort();
    }

    auto lists = tr::Blocklists{};
    lists.load(g_folder, true);
    if (lists.update_primary_blocklist(g_input, true))
    {
        (void)lists.num_rules();
        for (auto const* addr : { "1.2.3.4", "10.0.0.1", "255.255.255.255", "::1", "2001:db8::1" })
        {
            if (auto const a = tr_address::from_string(addr); a)
            {
                (void)lists.contains(*a);
            }
        }
        // reload from the saved .bin, as a restarted session does
        auto reloaded = tr::Blocklists{};
        reloaded.load(g_folder, true);
        (void)reloaded.num_rules();
    }
    return 0;
}
