#pragma once
#define NOMINMAX
#include <Windows.h>
#include <winstring.h>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>

namespace ncm {
using JsonObject = winrt::Windows::Data::Json::JsonObject;
using Transport = std::function<JsonObject(std::wstring const&, JsonObject const&)>;

struct CompletionResult {
    std::wstring json;
    std::uint32_t expected{};
    std::uint32_t received{};
    std::uint32_t detailRequests{};
};

// Call on a background MTA thread. This function accepts a successful legacy
// playlist response, preserves its envelope, and throws on partial results.
// It never changes track permissions or downloads audio.
CompletionResult CompletePlaylist(std::wstring_view sourceJson, Transport const& transport,
                                  std::uint32_t batchSize = 400);

// Fixed-host verified HTTPS. Cookie is supplied explicitly, never read from the
// installed UWP. The automatic cookie store and persistent HTTP cache are disabled.
Transport MakeHttpsTransport(std::wstring cookieHeader);
std::wstring FetchPlaylist(std::int64_t playlistId, Transport const& transport);
} // namespace ncm

extern "C" __declspec(dllexport) HRESULT __stdcall NcmCompletePlaylistJson(HSTRING originalJson, HSTRING cookieHeader,
                                                                           HSTRING* completedJson) noexcept;
