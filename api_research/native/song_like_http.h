#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Web.Http.h>

namespace ncm {
enum class SongWriteOperation { None, SongLike, RadioLike, PlaylistTracks };

SongWriteOperation IdentifySongWriteRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
winrt::Windows::Web::Http::HttpRequestMessage
PrepareSongWriteRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;

enum class SongWritePrepStatus : std::uint64_t {
    NotSeen,
    UnsupportedHttp,
    NoExplicitSession,
    UnsupportedContent,
    FormUnchanged,
    CommitFailed,
    Converted
};

using SongWriteRefusalObserver = std::function<void(winrt::Windows::Data::Json::JsonObject const&)>;
void ObserveSongWriteResponse(SongWriteOperation operation,
                              winrt::Windows::Web::Http::HttpResponseMessage const& response,
                              SongWriteRefusalObserver const& onRefusal = {},
                              winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest = nullptr) noexcept;
} // namespace ncm

// Three groups (songLike, radioLike, playlistTracks) x 5:
// count, HTTP status, business code, readable message present, non-success responses.
// No user, track, playlist identifier, or server text is retained.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteResults[15];
// Three groups x 6: original field/string bits, placeholder bits,
// encoding (0 unknown / 1 JSON / 2 EAPI), reason class, adaptations, errors.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteErrorDetails[18];
// Non-secret session bitmask per operation (same bit layout as NcmCommentSessionFlags).
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteSessionFlags[3];
// Last preparation stage (SongWritePrepStatus) and observed wire protocol (0 unseen, 1 eapi, 2 weapi).
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWritePrepResult[3];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteWireProtocol[3];
// UA flags per operation (same layout as NcmCommentUaFlags).
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteUaFlags[3];
