// .torrent metainfo parser (the parser transmission-show / tr_ctorSetMetainfo use).
#include <string>

#include <libtransmission/transmission.h>
#include <libtransmission/torrent-metainfo.h>

#include "common.h"

TR_FUZZ_QUIET_INIT()

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size)
{
    auto tm = tr_torrent_metainfo{};
    if (!tm.parse_benc(tr_fuzz_sv(data, size)))
    {
        return 0;
    }
    // touch what callers read from a parsed torrent
    auto const magnet = tm.magnet();
    auto const n_files = tm.file_count();
    for (tr_file_index_t i = 0; i < n_files; ++i)
    {
        (void)tm.file_subpath(i);
        (void)tm.file_size(i);
    }
    (void)tm.announce_list().to_string();
    (void)tm.piece_count();
    (void)tm.total_size();
    (void)magnet.size();
    return 0;
}
