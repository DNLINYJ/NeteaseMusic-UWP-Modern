#pragma once
#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <winrt/Windows.Web.Http.h>

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmBannerCounters[4];

namespace ncm {
// Rewrites EAPI form payloads for /api/batch (only the /api/v2/banner/get sub-request)
// and /api/v2/banner/get from legacy frozen clientType="uwp" to live-updated "ipad",
// which preserves the exact UWP banner response schema (pic 1080x420, titleColor, song).
// Returns std::nullopt when no change is needed or input is not a verified banner EAPI form.
std::optional<std::wstring> RewriteBannerEapiForm(std::wstring const& form, std::wstring const& internalPath);

// In-place rewrite of matching WinRT HttpRequestMessage content before send.
// Fail-safe: any error or non-matching request leaves the request completely unchanged.
bool RewriteBannerClientType(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
} // namespace ncm
