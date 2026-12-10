#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>
#include <winrt/Windows.Web.Http.h>

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshGrantCounters[16];
// Marked requests, eligible HTTP responses, matched credentials, committed
// account bindings, stale responses, ambiguous/unsupported records, errors.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmNativeLoginGrantCounters[7];
namespace ncm {
void MarkNativeLoginRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request, std::uint64_t epoch) noexcept;
// Failure means the legacy header getter must fail before exposing the
// collection. A path-scoped grant must never enter the legacy flat cookie map.
HRESULT CaptureNativeLoginGrant(winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                std::uint64_t epoch) noexcept;
void BeginGrantLogin(std::uint64_t epoch) noexcept;
void CaptureGrantAtVerifiedLogin(std::uint64_t epoch) noexcept;
void CaptureQrLoginGrant(std::vector<std::wstring> const& scopedUpdates, std::uint64_t epoch) noexcept;
void DisqualifyAnonymousGrantCapture(std::uint64_t epoch) noexcept;
std::wstring RefreshGrantForRequest(std::wstring const& exactHttpsUri, std::wstring const& musicU,
                                    std::uint64_t epoch) noexcept;
void ApplyRefreshGrantUpdates(std::wstring const& exactHttpsUri, std::wstring const& musicU, std::uint64_t epoch,
                              std::vector<std::wstring> const& updates) noexcept;
void AcknowledgeGrantRotation(std::wstring const& oldMusicUHash, std::wstring const& confirmedNewMusicU,
                              std::uint64_t epoch) noexcept;
void ClearGrantOnLogout() noexcept;
} // namespace ncm
