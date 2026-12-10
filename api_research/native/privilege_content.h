#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <functional>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Storage.Streams.h>
#include "playlist_core.h"

using NcmPrivilegeComCall2 = HRESULT(__stdcall*)(void*, void*);
// 0 matched, 1 wrapped, 2 unsupportedRequest, 3 materialized, 4 completed,
// 5 failed, 6 originalError, 7 lastOriginalCount, 8 lastCompletedCount,
// 9 lastTrackCount, 10 lastApiCode, 11 lastFailureHresult.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmPrivilegeCounters[12];
HRESULT NcmDispatchPrivilegeContent(void* self, void* output, NcmPrivilegeComCall2 original, unsigned slot,
                                    bool* handled) noexcept;

namespace ncm {
struct PrivilegeRequest {
    std::int64_t playlistId{};
    std::wstring cookieHeader;
};
PrivilegeRequest DecodePrivilegeRequest(std::wstring const& form);
winrt::Windows::Storage::Streams::IBuffer EncodeEapiResponse(winrt::Windows::Data::Json::JsonObject const& body,
                                                             bool encrypted);
winrt::Windows::Storage::Streams::IBuffer EncodeEapiResponseRaw(std::wstring_view json, bool encrypted);
winrt::Windows::Data::Json::JsonObject DecodeEapiResponse(winrt::Windows::Storage::Streams::IBuffer const& body,
                                                          bool& encrypted);
std::wstring DecodeEapiResponseRaw(winrt::Windows::Storage::Streams::IBuffer const& body, bool& encrypted);
// For tests, pass a transport factory returning public fixtures. Production
// always uses verified fixed-host HTTPS with the exact original request cookies.
using PrivilegeTransportFactory = std::function<Transport(std::wstring const&)>;
winrt::Windows::Web::Http::IHttpContent
MakePrivilegeContent(winrt::Windows::Web::Http::IHttpContent const& originalResponse,
                     winrt::Windows::Web::Http::IHttpContent const& originalRequest, std::uint64_t authEpoch,
                     PrivilegeTransportFactory factory = {});
} // namespace ncm
