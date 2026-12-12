#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include <winrt/Windows.Web.Http.h>

// Fixed layout for read-only non-secret runtime diagnostics.
// [0]=todayObserved, [1]=localArchiveWrites, [2]=cloudRecentFetches,
// [3]=cloudRecentDatesCount, [4]=cloudDetailFetches, [5]=localDetailLoads,
// [6]=interceptedResponses, [7]=uiButtonsAttached, [8]=switchReloads, [9]=errors,
// [10]=lastUiAttachStage, [11]=lastScopeSource, [12]=lastReloadResult
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmDailyHistoryCounters[13];

namespace ncm {

struct HistoryDateEntry {
    std::wstring date;
    bool cloud{};
    bool local{};
};

struct CloudRecentResult {
    bool ok{};
    int code{};
    std::vector<std::wstring> dates;
    std::wstring description;
    std::wstring noHistoryMessage;
};

struct DailyHistorySnapshot {
    std::wstring selectedDate;
    bool selectedIsCloud{};
    std::wstring todayDate;
    bool cloudLoaded{};
    bool cloudLoading{};
    std::wstring description;
    std::wstring noHistoryMessage;
    std::vector<HistoryDateEntry> dates;
};

struct DailyHistoryLoadResult {
    bool ok{};
    bool isCloud{};
    std::wstring v1Json;
    std::wstring errorMessage;
};

struct DailyDislikeRequestInfo {
    std::int64_t resType{};
    std::int64_t resId{};
    std::optional<bool> wantsEncrypted;
    std::wstring headerJson;
    bool stringHeader{};
    std::wstring cookieHeader;
};

// Pure testable helpers (no user data, no UI, no network).
std::wstring DailyRecommendDateFromUtcSeconds(std::uint64_t utcSeconds);
bool IsValidHistoryDate(std::wstring_view date) noexcept;
CloudRecentResult ParseHistoryRecentJson(std::wstring_view json);
std::wstring ConvertHistoryDetailToV1RecommendJson(std::wstring_view detailJson,
                                                   std::wstring_view extraPrivilegesJson = {});
std::vector<std::wstring> MissingPrivilegeSongIds(std::wstring_view detailJson);
std::vector<HistoryDateEntry> MergeHistoryDates(std::vector<std::wstring> const& cloudDates,
                                                std::vector<std::wstring> const& localDates,
                                                std::wstring const& todayDate);
std::wstring ExtractAccountScopeIdFromUserSettingsJson(std::wstring_view accountJson);
std::optional<DailyDislikeRequestInfo> ParseDailyDislikeEapiForm(std::wstring_view form) noexcept;
std::optional<std::wstring> BuildDailyDislikeResponseJson(std::wstring_view recommendJson,
                                                          std::set<std::int64_t> const& excludedIds,
                                                          std::wstring* updatedRecommendJsonOut = nullptr) noexcept;

// Testable local-archive primitives parameterized by directory.
bool SaveLocalDailyArchiveFile(std::wstring const& directory, std::wstring const& date, std::wstring const& jsonUtf16,
                               std::size_t maxFiles = 60);
std::vector<std::wstring> ListLocalDailyArchiveDates(std::wstring const& directory);
std::optional<std::wstring> ReadLocalDailyArchiveFile(std::wstring const& directory, std::wstring const& date);

// HTTP dispatch integration (expiry_dispatch.cpp).
bool IsDailyRecommendRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
bool IsDailyRecommendDislikeRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
winrt::Windows::Web::Http::HttpResponseMessage
TryServeDailyHistoryRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request, std::uint64_t epoch) noexcept;
void ObserveDailyRecommendTodayResponse(winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                        std::uint64_t epoch) noexcept;
void NormalizeDailyRecommendDislikeResponse(winrt::Windows::Web::Http::HttpRequestMessage const& request,
                                            winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                            std::uint64_t epoch) noexcept;

// UI <-> Core bridge (implemented in daily_history.cpp, consumed by daily_history_ui.cpp).
DailyHistorySnapshot GetDailyHistorySnapshot(std::uint64_t epoch);
void RefreshDailyHistoryListAsync(std::uint64_t epoch, std::function<void()> onUpdated = {});
DailyHistoryLoadResult LoadDailyHistoryDateBlocking(std::wstring const& date, bool preferCloud, std::uint64_t epoch);
void ActivateDailyHistorySelection(std::wstring date, bool isCloud, std::wstring v1Json, std::uint64_t epoch);
void ClearDailyHistorySelection() noexcept;

// Implemented by daily_history_ui.cpp in UWP builds (or stubbed in console tests).
void ScheduleDailyHistoryUi(std::uint64_t epoch) noexcept;

} // namespace ncm
