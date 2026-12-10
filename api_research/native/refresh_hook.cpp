#include "refresh_hook.h"
#include "refresh_core.h"
#include "refresh_state.h"
#include "refresh_writeback.h"
#include "refresh_grant.h"
#include "web_refresh.h"
#include "expired_request.h"
#include "expiry_dispatch.h"
#include <condition_variable>
#include <chrono>
#include <atomic>
#include <exception>
#include <mutex>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.System.Threading.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.System.Profile.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::System::Threading;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;

static_assert(sizeof(std::atomic<std::uint64_t>) == 8);
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshCounters[18]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAcknowledged{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAuthorityState[4]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshTokenRotations[2]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshLastResult[4]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshTransportInfo[5]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshScopeCounts[16]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshMusicUScopes[2]{};
// Each group records an attempt, HTTP status, outer code, inner bizCode,
// rotation supplied and scoped grant attached. Groups are EAPI, API and web.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshRoutes[18]{};
// Per-cascade-route counters: 5 groups x 6 uint64s
// (attempts, httpStatus, outerCode, innerBizCode, updateIssued, pathGrantSent).
// 0=eapi_iphone, 1=eapi_pc, 2=weapi_pc, 3=eapi_legacy, 4=api_legacy
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshCascade[30]{};
// [0]=persistedCooldownSkips, [1]=persistedAckWrites, [2]=timerTicks,
// [3]=timerRefreshLaunches, [4]=grantlessExpiryAttempts, [5]=cascadeFallbacks
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAutoInfo[6]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshOnlyInfo[8]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshWriteback[4]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmExpiryCounters[16]{};
extern "C" __declspec(dllexport) std::uint64_t __stdcall NcmRefreshCounter(unsigned index) noexcept {
    return index < 18 ? NcmRefreshCounters[index].load(std::memory_order_relaxed) : 0;
}

namespace {
std::mutex gate;
std::condition_variable refreshCompleted;
ncm::RefreshState state;
struct Counts {
    std::atomic<std::uint64_t>& observed{NcmRefreshCounters[0]};
    std::atomic<std::uint64_t>& noCookie{NcmRefreshCounters[1]};
    std::atomic<std::uint64_t>& fromSettings{NcmRefreshCounters[2]};
    std::atomic<std::uint64_t>& loginBlocked{NcmRefreshCounters[3]};
    std::atomic<std::uint64_t>& wrongHost{NcmRefreshCounters[4]};
    std::atomic<std::uint64_t>& sensitive{NcmRefreshCounters[5]};
    std::atomic<std::uint64_t>& liveMismatch{NcmRefreshCounters[6]};
    std::atomic<std::uint64_t>& scheduled{NcmRefreshCounters[7]};
    std::atomic<std::uint64_t>& completed{NcmRefreshCounters[8]};
    std::atomic<std::uint64_t>& renewed{NcmRefreshCounters[9]};
    std::atomic<std::uint64_t>& rejected{NcmRefreshCounters[10]};
    std::atomic<std::uint64_t>& discarded{NcmRefreshCounters[11]};
    std::atomic<std::uint64_t>& injected{NcmRefreshCounters[12]};
    std::atomic<std::uint64_t>& failures{NcmRefreshCounters[13]};
    std::atomic<std::uint64_t>& http2xx{NcmRefreshCounters[14]};
    std::atomic<std::uint64_t>& http3xx{NcmRefreshCounters[15]};
    std::atomic<std::uint64_t>& http4xx{NcmRefreshCounters[16]};
    std::atomic<std::uint64_t>& http5xx{NcmRefreshCounters[17]};
} counts;
std::wstring Hash(std::wstring const& token) {
    auto sha = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Sha256());
    return std::wstring(CryptographicBuffer::EncodeToHexString(
        sha.HashData(CryptographicBuffer::ConvertStringToBinary(hstring(token), BinaryStringEncoding::Utf8))));
}
bool Sensitive(std::wstring const& path) {
    for (auto needle : {L"/login", L"/logout", L"/register", L"/bind", L"/back/", L"/sns/"})
        if (path.find(needle) != std::wstring::npos) return true;
    return false;
}
struct Authority {
    std::wstring raw, cookieHeader, token;
};
Authority CurrentAuthority() {
    auto settings = Windows::Storage::ApplicationData::Current().LocalSettings();
    auto containers = settings.Containers();
    std::uint64_t flags = 1;
    if (settings.Values().HasKey(L"cookies")) flags |= 512;
    NcmRefreshAuthorityState[0] = flags;
    NcmRefreshAuthorityState[1] = containers.Size();
    NcmRefreshAuthorityState[2] = 0;
    NcmRefreshAuthorityState[3] = 0;
    if (!containers.HasKey(L"usersettings")) return {};
    flags |= 2;
    NcmRefreshAuthorityState[0] = flags;
    auto values = containers.Lookup(L"usersettings").Values();
    NcmRefreshAuthorityState[2] = values.Size();
    if (!values.HasKey(L"cookies")) return {};
    flags |= 4;
    NcmRefreshAuthorityState[0] = flags;
    auto raw = std::wstring(unbox_value<hstring>(values.Lookup(L"cookies")));
    flags |= 8;
    if (!raw.empty()) flags |= 16;
    if (raw.find(L"MUSIC_U=") != raw.npos) flags |= 32;
    auto entries = ncm::SplitSetCookieHeader(raw);
    NcmRefreshAuthorityState[3] = entries.size();
    auto header = ncm::NormalizeStoredCookieHeader(raw);
    auto pairs = ncm::ParseCookieHeader(header);
    auto token = pairs.find(L"MUSIC_U");
    if (token != pairs.end()) flags |= 64;
    if (token != pairs.end()) flags |= 128;
    if (token != pairs.end() && !token->second.empty()) flags |= 256;
    NcmRefreshAuthorityState[0] = flags;
    return {std::move(raw), std::move(header), token == pairs.end() ? L"" : token->second};
}
std::wstring NativeRefreshCookies(std::wstring const& authorityCookies) {
    auto fields = ncm::ParseCookieHeader(authorityCookies);
    auto containers = Windows::Storage::ApplicationData::Current().LocalSettings().Containers();
    if (!containers.HasKey(L"appsettings")) throw hresult_error(E_FAIL, L"Original appsettings missing");
    auto values = containers.Lookup(L"appsettings").Values();
    if (!values.HasKey(L"deviceUniqueID")) throw hresult_error(E_FAIL, L"Original device identity missing");
    auto device = std::wstring(unbox_value<hstring>(values.Lookup(L"deviceUniqueID")));
    if (device.empty()) throw hresult_error(E_FAIL, L"Original device identity empty");
    fields[L"deviceId"] = device; // read the old app's existing identity; never generate a replacement
    fields[L"os"] = L"uwp";
    auto version = Windows::ApplicationModel::Package::Current().Id().Version();
    fields[L"appver"] =
        std::to_wstring(version.Major) + L"." + std::to_wstring(version.Minor) + L"." + std::to_wstring(version.Build);
    auto family =
        std::stoull(std::wstring(Windows::System::Profile::AnalyticsInfo::VersionInfo().DeviceFamilyVersion()));
    fields[L"osver"] = std::to_wstring((family >> 48) & 0xffff) + L"." + std::to_wstring((family >> 32) & 0xffff) +
                       L"." + std::to_wstring((family >> 16) & 0xffff) + L"." + std::to_wstring(family & 0xffff);
    auto requestId = std::wstring(to_hstring(GuidHelper::CreateNewGuid()));
    if (requestId.size() == 38 && requestId.front() == L'{') requestId = requestId.substr(1, 36);
    fields[L"requestId"] = requestId; // original client also creates a fresh GUID per request, not a device ID
    std::wstring result;
    for (auto const& [name, value] : fields) {
        if (value.find_first_of(L";\r\n") != value.npos)
            throw hresult_invalid_argument(L"Invalid native identity field");
        if (!result.empty()) result += L"; ";
        result += name + L"=" + value;
    }
    return result;
}
constexpr auto eapiRefresh = L"https://music.163.com/eapi/login/token/refresh";
constexpr auto apiRefresh = L"https://music.163.com/api/login/token/refresh";
constexpr auto webRefresh = L"https://music.163.com/weapi/login/token/refresh";
constexpr std::uint64_t PersistedCooldownSeconds = 6ULL * 60 * 60;
constexpr wchar_t PersistedAckTimeKey[] = L"Ncm.LastRefreshAckUtcSec";
constexpr wchar_t PersistedAckOwnerKey[] = L"Ncm.LastRefreshAckOwner";

std::uint64_t UtcNowSeconds() noexcept {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t UnixEpochOffset = 116444736000000000ULL;
    if (uli.QuadPart < UnixEpochOffset) return 0;
    return (uli.QuadPart - UnixEpochOffset) / 10000000ULL;
}

std::uint64_t PersistedCooldownRemainingMs(std::wstring const& identity) noexcept {
    try {
        if (identity.empty()) return 0;
        auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
        if (!values.HasKey(PersistedAckOwnerKey) || !values.HasKey(PersistedAckTimeKey)) return 0;
        auto owner = std::wstring(unbox_value<hstring>(values.Lookup(PersistedAckOwnerKey)));
        if (owner != identity) return 0;
        auto lastUtc = unbox_value<std::uint64_t>(values.Lookup(PersistedAckTimeKey));
        auto nowUtc = UtcNowSeconds();
        if (nowUtc < lastUtc) return 0;
        auto elapsed = nowUtc - lastUtc;
        if (elapsed >= PersistedCooldownSeconds) return 0;
        return (PersistedCooldownSeconds - elapsed) * 1000ULL;
    } catch (...) {
        return 0;
    }
}

void WritePersistedRefreshAck(std::wstring const& identity) noexcept {
    try {
        if (identity.empty()) return;
        auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
        values.Insert(PersistedAckOwnerKey, box_value(hstring(identity)));
        values.Insert(PersistedAckTimeKey, box_value(UtcNowSeconds()));
        ++NcmRefreshAutoInfo[1];
    } catch (...) {}
}

void ClearPersistedRefreshAck() noexcept {
    try {
        auto values = Windows::Storage::ApplicationData::Current().LocalSettings().Values();
        if (values.HasKey(PersistedAckOwnerKey)) values.Remove(PersistedAckOwnerKey);
        if (values.HasKey(PersistedAckTimeKey)) values.Remove(PersistedAckTimeKey);
    } catch (...) {}
}

std::wstring TryReadDeviceId() noexcept {
    try {
        auto containers = Windows::Storage::ApplicationData::Current().LocalSettings().Containers();
        if (!containers.HasKey(L"appsettings")) return {};
        auto values = containers.Lookup(L"appsettings").Values();
        if (!values.HasKey(L"deviceUniqueID")) return {};
        return std::wstring(unbox_value<hstring>(values.Lookup(L"deviceUniqueID")));
    } catch (...) {
        return {};
    }
}

struct CascadeStep {
    unsigned cascadeSlot; // 0=eapi_iphone, 1=eapi_pc, 2=weapi_pc, 3=eapi_legacy, 4=api_legacy
    unsigned legacySlot;  // 0=eapi, 1=api, 2=weapi
    ncm::RefreshRoute route;
    ncm::RefreshEapiProfile profile;
    wchar_t const* grantUri;
    std::wstring grant;
};

JsonObject RefreshSession(ncm::RefreshJob const& job, std::wstring const& cookie, std::wstring const& userAgent,
                          bool requireGrant) {
    auto sessionCookies = ncm::ParseCookieHeader(cookie);
    auto user = sessionCookies.at(L"MUSIC_U");
    auto stillCurrent = [&] {
        return job.epoch == NcmAuthEpoch() && CurrentAuthority().token == user && NcmRefreshTokenAllowed(user);
    };
    if (!stillCurrent()) throw hresult_canceled();
    auto deviceId = TryReadDeviceId();
    auto eapiGrant = ncm::RefreshGrantForRequest(eapiRefresh, user, job.epoch);
    auto apiGrant = ncm::RefreshGrantForRequest(apiRefresh, user, job.epoch);
    auto webGrant = ncm::RefreshGrantForRequest(webRefresh, user, job.epoch);
    if (requireGrant && eapiGrant.empty() && apiGrant.empty() && webGrant.empty()) throw hresult_canceled();

    std::vector<CascadeStep> steps;
    auto pushUnique = [&](CascadeStep step) {
        for (auto const& existing : steps)
            if (existing.cascadeSlot == step.cascadeSlot) return;
        steps.push_back(std::move(step));
    };
    // Honor a path-bound MUSIC_R_U grant first when one exists, then fall through
    // the verified modern multi-route cascade (iPhone EAPI -> PC EAPI -> os=pc WEAPI).
    if (!eapiGrant.empty()) {
        pushUnique({0, 0, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::ModernIphone, eapiRefresh, eapiGrant});
        pushUnique({1, 0, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::ModernPc, eapiRefresh, eapiGrant});
        pushUnique({3, 0, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::LegacyUwp, eapiRefresh, eapiGrant});
    } else if (!apiGrant.empty()) {
        pushUnique({4, 1, ncm::RefreshRoute::Api, ncm::RefreshEapiProfile::LegacyUwp, apiRefresh, apiGrant});
    } else if (!webGrant.empty()) {
        pushUnique({2, 2, ncm::RefreshRoute::Web, ncm::RefreshEapiProfile::LegacyUwp, webRefresh, webGrant});
    }
    pushUnique({0, 0, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::ModernIphone, eapiRefresh, eapiGrant});
    pushUnique({1, 0, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::ModernPc, eapiRefresh, eapiGrant});
    pushUnique({2, 2, ncm::RefreshRoute::Web, ncm::RefreshEapiProfile::LegacyUwp, webRefresh, webGrant});

    auto recordSlot = [](std::atomic<std::uint64_t>* table, unsigned slot, JsonObject const& result, bool hasGrant) {
        auto base = slot * 6;
        ++table[base];
        table[base + 1] = static_cast<unsigned>(result.GetNamedNumber(L"httpStatus", 0));
        table[base + 2] = static_cast<std::uint32_t>(static_cast<int>(result.GetNamedNumber(L"code", 0)));
        table[base + 3] = static_cast<std::uint32_t>(static_cast<int>(result.GetNamedNumber(L"innerBizCode", -1)));
        table[base + 4] = result.GetNamedBoolean(L"renewed", false);
        table[base + 5] = hasGrant;
    };

    JsonObject lastResult{nullptr};
    std::exception_ptr lastError;
    for (std::size_t i = 0; i < steps.size(); ++i) {
        auto const& step = steps[i];
        if (!stillCurrent()) throw hresult_canceled();
        try {
            auto transport = step.route == ncm::RefreshRoute::Web
                                 ? ncm::MakeWebRefreshTransport(userAgent, step.grant)
                                 : ncm::MakeRefreshHttpsTransport(userAgent, step.grant, step.route, step.profile);
            std::wstring requestCookies;
            if (step.route == ncm::RefreshRoute::Web) {
                requestCookies = cookie;
            } else if (step.profile == ncm::RefreshEapiProfile::LegacyUwp) {
                requestCookies = NativeRefreshCookies(cookie);
            } else {
                requestCookies = ncm::BuildEapiRefreshCookies(cookie, step.profile, deviceId);
            }
            auto result = JsonObject::Parse(hstring(ncm::RefreshLogin(requestCookies, transport)));
            recordSlot(NcmRefreshRoutes, step.legacySlot, result, !step.grant.empty());
            recordSlot(NcmRefreshCascade, step.cascadeSlot, result, !step.grant.empty());
            if (!stillCurrent()) throw hresult_canceled();
            if (result.HasKey(L"refreshCookieUpdates")) {
                std::vector<std::wstring> records;
                for (auto const& v : result.GetNamedArray(L"refreshCookieUpdates"))
                    records.emplace_back(v.GetString());
                if (!records.empty()) ncm::ApplyRefreshGrantUpdates(step.grantUri, user, job.epoch, records);
            }
            const int outerCode = static_cast<int>(result.GetNamedNumber(L"code", 0));
            const int innerCode = static_cast<int>(result.GetNamedNumber(L"innerBizCode", -1));
            const bool renewed = result.GetNamedBoolean(L"renewed", false);
            if (!ncm::ShouldContinueRefreshCascade(outerCode, innerCode, renewed)) return result;
            lastResult = result;
            if (i + 1 < steps.size()) ++NcmRefreshAutoInfo[5];
        } catch (hresult_canceled const&) {
            throw;
        } catch (...) {
            if (!stillCurrent()) throw hresult_canceled();
            lastError = std::current_exception();
            if (i + 1 < steps.size()) ++NcmRefreshAutoInfo[5];
        }
    }
    if (lastResult) return lastResult;
    if (lastError) std::rethrow_exception(lastError);
    throw hresult_error(E_FAIL, L"No refresh route executed");
}

void ExecuteRefresh(ncm::RefreshJob const& job, std::wstring const& cookie, std::wstring const& userAgent,
                    bool requireGrant) noexcept {
    int code = 0;
    std::vector<std::wstring> updates;
    std::wstring successor;
    bool authorityMatches = false;
    bool issuedUserCookie = false;
    try {
        if (job.epoch != NcmAuthEpoch()) {
            std::lock_guard lock(gate);
            state.Finish(job, NcmAuthEpoch(), 0, {}, {});
            refreshCompleted.notify_all();
            ++counts.discarded;
            return;
        }
        auto result = RefreshSession(job, cookie, userAgent, requireGrant);
        code = static_cast<int>(result.GetNamedNumber(L"code", 0));
        NcmRefreshLastResult[0] = static_cast<std::uint64_t>(result.GetNamedNumber(L"httpStatus", 0));
        NcmRefreshLastResult[1] = static_cast<std::uint32_t>(code);
        NcmRefreshLastResult[2] = result.GetNamedArray(L"setCookie").Size();
        NcmRefreshLastResult[3] = 0;
        NcmRefreshTransportInfo[0] = static_cast<std::uint64_t>(result.GetNamedNumber(L"receivedSetCookieCount", 0));
        NcmRefreshTransportInfo[1] = result.GetNamedArray(L"setCookie").Size();
        NcmRefreshTransportInfo[2] = static_cast<std::uint64_t>(result.GetNamedNumber(L"unacceptedSetCookieCount", 0));
        NcmRefreshTransportInfo[3] = static_cast<std::uint64_t>(result.GetNamedNumber(L"identityFlags", 0));
        NcmRefreshTransportInfo[4] = static_cast<std::uint64_t>(result.GetNamedNumber(L"responseBodyFlags", 0));
        auto scopes = result.GetNamedArray(L"cookieScopeCounts", nullptr);
        for (unsigned i = 0; i < 16; ++i)
            NcmRefreshScopeCounts[i] =
                scopes && i < scopes.Size() ? static_cast<std::uint64_t>(scopes.GetNumberAt(i)) : 0;
        NcmRefreshMusicUScopes[0] = static_cast<std::uint64_t>(result.GetNamedNumber(L"musicUPathFlags", 0));
        NcmRefreshMusicUScopes[1] = static_cast<std::uint64_t>(result.GetNamedNumber(L"musicUDomainFlags", 0));
        auto grantStats = result.GetNamedArray(L"refreshOnlyCounts", nullptr);
        for (unsigned i = 0; i < 8; ++i)
            NcmRefreshOnlyInfo[i] =
                grantStats && i < grantStats.Size() ? static_cast<unsigned>(grantStats.GetNumberAt(i)) : 0;
        for (auto const& value : result.GetNamedArray(L"setCookie")) {
            auto line = std::wstring(value.GetString());
            if (ncm::ParseCookieHeader(line.substr(0, line.find(L';'))).contains(L"MUSIC_U"))
                NcmRefreshLastResult[3] = 1;
        }
        ++counts.completed;
        // Preserve the outer code in diagnostics, but use the server's
        // inner refusal when deciding whether anything can be saved.
        const auto innerCode = static_cast<int>(result.GetNamedNumber(L"innerBizCode", -1));
        if (code == 200 && innerCode >= 400) code = innerCode;
        if (code == 301 || code == 302 || code >= 400) ++counts.rejected;
        issuedUserCookie = result.GetNamedBoolean(L"renewed", false);
        if (issuedUserCookie) ++counts.renewed;
        if (code == 200 && result.GetNamedBoolean(L"requiresLogin", false)) {
            // The issuer expired the active login. Never deliver the old
            // value in a reconstructed successful-session snapshot.
            code = 301;
            ++counts.rejected;
        } else if (code == 200) {
            for (auto const& value : result.GetNamedArray(L"setCookie"))
                updates.emplace_back(value.GetString());
            auto merged = ncm::ParseCookieHeader(std::wstring(result.GetNamedString(L"cookieHeader")));
            if (auto user = merged.find(L"MUSIC_U"); user != merged.end() && !user->second.empty()) {
                successor = Hash(user->second);
                if (successor != job.identity) ++NcmRefreshTokenRotations[0];
            }
        }
        auto current = CurrentAuthority();
        authorityMatches = !current.token.empty() && Hash(current.token) == job.identity;
    } catch (...) {
        ++counts.failures;
    }
    std::lock_guard lock(gate);
    if (!state.Finish(job, NcmAuthEpoch(), code, std::move(updates), std::move(successor), authorityMatches))
        ++counts.discarded;
    else if (code == 200 && issuedUserCookie)
        state.RememberRotation(job.identity, job.epoch, GetTickCount64());
    refreshCompleted.notify_all();
}

void Launch(ncm::RefreshJob job, std::wstring explicitCookies, std::wstring userAgent) {
    ++counts.scheduled;
    try {
        ThreadPool::RunAsync([job, cookie = std::move(explicitCookies), agent = std::move(userAgent)](
                                 IAsyncAction const&) { ExecuteRefresh(job, cookie, agent, false); },
                             WorkItemPriority::Low);
    } catch (...) {
        std::lock_guard lock(gate);
        state.Finish(job, NcmAuthEpoch(), 0, {}, {});
        refreshCompleted.notify_all();
        ++counts.failures;
    }
}

void OnPeriodicRefreshTimer(ThreadPoolTimer const&) noexcept {
    try {
        ++NcmRefreshAutoInfo[2];
        auto epoch = NcmAuthEpoch();
        auto authority = CurrentAuthority();
        if (authority.token.empty()) return;
        auto identity = Hash(authority.token);
        auto now = GetTickCount64();
        bool needsSeed = false;
        {
            std::lock_guard lock(gate);
            if (state.IsLoginBlocked(identity)) return;
            needsSeed = state.CanSeedCooldown(identity, epoch);
        }
        if (needsSeed) {
            auto remainingMs = PersistedCooldownRemainingMs(identity);
            if (remainingMs > 0) {
                std::lock_guard lock(gate);
                if (state.SeedCooldown(identity, epoch, now, remainingMs)) ++NcmRefreshAutoInfo[0];
            }
        }
        ncm::RefreshJob job;
        bool launch = false;
        {
            std::lock_guard lock(gate);
            if (state.IsLoginBlocked(identity)) return;
            launch = state.Observe(identity, epoch, now, job);
        }
        if (launch) {
            ++NcmRefreshAutoInfo[3];
            Launch(std::move(job), std::move(authority.cookieHeader), L"");
        }
    } catch (...) {
        ++counts.failures;
    }
}

void EnsurePeriodicRefreshTimer() noexcept {
    static std::once_flag once;
    std::call_once(once, [] {
        try {
            // Intentionally keep the raw ABI reference alive for process lifetime
            // so DLL_PROCESS_DETACH never calls WinRT Release() under loader lock.
            static void* timerAbi = nullptr;
            auto timer = ThreadPoolTimer::CreatePeriodicTimer(TimerElapsedHandler(&OnPeriodicRefreshTimer),
                                                              std::chrono::hours(1));
            timerAbi = winrt::detach_abi(timer);
            (void)timerAbi;
        } catch (...) {}
    });
}

void ConfirmOutgoingRotation(HttpRequestMessage const& request, std::wstring const& path, std::wstring const& identity,
                             std::uint64_t epoch) noexcept {
    try {
        if (!path.starts_with(L"/eapi/")) return;
        {
            std::lock_guard lock(gate);
            if (!state.NeedsWireProof(identity, epoch)) return;
        }
        constexpr wchar_t marker[] = L"Ncm.RefreshCheckedRotation";
        auto properties = request.Properties();
        if (properties.HasKey(marker)) return;
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return;
        auto read = content.ReadAsStringAsync();
        if (read.Status() != AsyncStatus::Completed) return;
        auto header = ncm::ExtractEapiCookieHeader(std::wstring(read.GetResults()), L"/api/" + path.substr(6));
        auto pairs = ncm::ParseCookieHeader(header);
        auto user = pairs.find(L"MUSIC_U");
        if (user == pairs.end() || user->second.empty()) return;
        auto outgoing = Hash(user->second);
        std::lock_guard lock(gate);
        if (!state.NeedsWireProof(identity, epoch) || NcmAuthEpoch() != epoch || properties.HasKey(marker)) return;
        properties.Insert(marker, box_value(true));
        ++NcmRefreshWriteback[1];
        auto match = state.CheckWireProof(identity, epoch, outgoing);
        if (match == ncm::RefreshState::WireMatch::Confirmed) ++NcmRefreshWriteback[2];
        if (match == ncm::RefreshState::WireMatch::Previous) ++NcmRefreshWriteback[3];
    } catch (...) { /* Optional observation must never affect normal network handling. */
    }
}
void Observe(HttpResponseMessage const& response) {
    ++counts.observed;
    auto httpStatus = static_cast<unsigned>(response.StatusCode());
    if (httpStatus >= 200 && httpStatus < 300)
        ++counts.http2xx;
    else if (httpStatus >= 300 && httpStatus < 400)
        ++counts.http3xx;
    else if (httpStatus >= 400 && httpStatus < 500)
        ++counts.http4xx;
    else if (httpStatus >= 500)
        ++counts.http5xx;
    auto request = response.RequestMessage();
    if (!request || !request.RequestUri()) {
        ++counts.noCookie;
        return;
    }
    auto uri = request.RequestUri();
    std::wstring path(uri.Path());
    if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" ||
        !(path.starts_with(L"/api/") || path.starts_with(L"/eapi/"))) {
        ++counts.wrongHost;
        return;
    }
    auto epoch = NcmAuthEpoch();
    if (Sensitive(path)) {
        bool logout = path.find(L"/logout") != std::wstring::npos;
        {
            std::lock_guard lock(gate);
            state.Invalidate(epoch, logout);
        }
        if (path == L"/eapi/register/anonimous" || path == L"/api/register/anonimous")
            ncm::DisqualifyAnonymousGrantCapture(epoch);
        if (logout) {
            ncm::ClearGrantOnLogout();
            ClearPersistedRefreshAck();
        }
        ++counts.sensitive;
        return;
    }
    auto authority = CurrentAuthority();
    if (authority.token.empty()) {
        ++counts.noCookie;
        return;
    }
    EnsurePeriodicRefreshTimer();
    ++counts.fromSettings;
    auto requestHeaders = request.Headers();
    if (requestHeaders.HasKey(L"Cookie")) {
        auto outgoing = ncm::ParseCookieHeader(std::wstring(requestHeaders.Lookup(L"Cookie")));
        auto user = outgoing.find(L"MUSIC_U");
        if (user != outgoing.end() && user->second != authority.token) {
            ++counts.liveMismatch;
            return;
        }
    }
    // The x64 app synchronously persists CookieService.SetCookies to usersettings.
    // HttpCookieManager is deliberately cleared there, so it is not authoritative.
    // Only completed byte-buffer requests are sampled for post-rotation proof.
    auto identity = Hash(authority.token);
    auto responseHeaders = response.Headers();
    constexpr wchar_t injectionMarker[] = L"Ncm.RefreshInjectedHeaders";
    auto properties = request.Properties();
    bool alreadyInjected = false;
    std::wstring existing;
    if (responseHeaders.HasKey(L"Set-Cookie")) {
        existing = std::wstring(responseHeaders.Lookup(L"Set-Cookie"));
        auto stamp = std::to_wstring(epoch) + L":" + Hash(existing);
        alreadyInjected = properties.HasKey(injectionMarker) &&
                          unbox_value<hstring>(properties.Lookup(injectionMarker)) == hstring(stamp);
        for (auto const& line : ncm::SplitSetCookieHeader(existing)) {
            auto first = line.substr(0, line.find(L';'));
            auto cookie = ncm::ParseCookieHeader(first);
            if (cookie.contains(L"MUSIC_U") && !alreadyInjected) {
                std::lock_guard lock(gate);
                state.Invalidate(epoch);
                return; // preserve server rotation
            }
        }
    }
    std::vector<std::wstring> pending;
    ncm::RefreshJob job;
    bool launch = false;
    bool acknowledgedNow = false;
    bool needsSeed = false;
    std::wstring previousGrantOwner;
    const auto now = GetTickCount64();
    {
        std::lock_guard lock(gate);
        if (state.IsLoginBlocked(identity)) {
            ++counts.loginBlocked;
            return;
        }
        auto previous = state.Pending(identity, epoch);
        bool rotation = state.RotationPending(identity, epoch);
        if (state.Acknowledge(identity, epoch, ncm::ContainsSetCookieUpdates(authority.raw, previous))) {
            acknowledgedNow = true;
            ++NcmRefreshAcknowledged;
            if (rotation) {
                ++NcmRefreshTokenRotations[1];
                previousGrantOwner = state.SourceIdentity();
            }
        }
        if (!acknowledgedNow && !properties.HasKey(L"Ncm.ExpiredReadAttempt"))
            needsSeed = state.CanSeedCooldown(identity, epoch);
    }
    if (acknowledgedNow) WritePersistedRefreshAck(identity);
    if (needsSeed) {
        auto remainingMs = PersistedCooldownRemainingMs(identity);
        if (remainingMs > 0) {
            std::lock_guard lock(gate);
            if (state.SeedCooldown(identity, epoch, now, remainingMs)) ++NcmRefreshAutoInfo[0];
        }
    }
    {
        std::lock_guard lock(gate);
        if (state.IsLoginBlocked(identity)) {
            ++counts.loginBlocked;
            return;
        }
        // The sender already handled (or declined) this failed read. Do not
        // start another background refresh when the legacy adapter reads it.
        if (!properties.HasKey(L"Ncm.ExpiredReadAttempt")) launch = state.Observe(identity, epoch, now, job);
        pending = state.Pending(identity, epoch);
    }
    if (!previousGrantOwner.empty() && epoch == NcmAuthEpoch())
        ncm::AcknowledgeGrantRotation(previousGrantOwner, authority.token, epoch);
    ConfirmOutgoingRotation(request, path, identity, epoch);
    if (!pending.empty() && !alreadyInjected && !properties.HasKey(L"Ncm.ExpiryHandoff") && NcmAuthEpoch() == epoch) {
        auto latest = CurrentAuthority();
        auto joined = latest.token == authority.token ? ncm::LegacyRefreshSnapshot(latest.raw, pending, existing) : L"";
        if (!joined.empty() && NcmAuthEpoch() == epoch &&
            responseHeaders.TryAppendWithoutValidation(L"Set-Cookie", hstring(joined))) {
            {
                std::lock_guard lock(gate);
                state.MarkDelivered(identity, epoch);
            }
            auto stamp = std::to_wstring(epoch) + L":" + Hash(std::wstring(responseHeaders.Lookup(L"Set-Cookie")));
            properties.Insert(injectionMarker, box_value(hstring(stamp)));
            ++NcmRefreshWriteback[0];
            ++counts.injected; // delivery only; keep pending until persisted cookie acknowledgement
        }
    }
    if (launch) {
        std::wstring userAgent;
        if (requestHeaders.HasKey(L"User-Agent")) userAgent = std::wstring(requestHeaders.Lookup(L"User-Agent"));
        Launch(std::move(job), std::move(authority.cookieHeader), std::move(userAgent));
    }
}
} // namespace

extern "C" __declspec(dllexport) void __stdcall NcmRefreshBeginLogin() noexcept {
    try {
        auto previous = CurrentAuthority();
        auto identity = previous.token.empty() ? L"" : Hash(previous.token);
        std::lock_guard lock(gate);
        state.BeginLogin(identity, NcmAuthEpoch());
    } catch (...) {
        std::lock_guard lock(gate);
        state.BeginLogin(L"", NcmAuthEpoch(), true); // cannot identify old session: do not risk restoring it
        ++counts.failures;
    }
}

namespace ncm {
JsonObject SendBoundCommentVerification(std::wstring const& identity, std::uint64_t epoch, std::wstring const& path,
                                        JsonObject const& fields, std::wstring const& userAgent) {
    auto authority = CurrentAuthority();
    if (epoch != NcmAuthEpoch() || authority.token.empty() || Hash(authority.token) != identity ||
        !NcmRefreshTokenAllowed(authority.token))
        throw hresult_canceled();
    auto reply = PostCommentVerification(path, fields, authority.cookieHeader, userAgent);
    if (epoch != NcmAuthEpoch() || CurrentAuthority().token != authority.token ||
        !NcmRefreshTokenAllowed(authority.token))
        throw hresult_canceled();
    return reply;
}

std::wstring CaptureExpirySession(std::uint64_t epoch) {
    if (epoch != NcmAuthEpoch()) return {};
    auto authority = CurrentAuthority();
    if (authority.token.empty() || !NcmRefreshTokenAllowed(authority.token)) return {};
    return Hash(authority.token);
}

bool SameExpirySession(std::wstring const& digest, std::uint64_t epoch, std::wstring const& requestToken) {
    if (requestToken.empty() || epoch != NcmAuthEpoch() || Hash(requestToken) != digest) return false;
    auto current = CurrentAuthority();
    if (current.token.empty()) return false;
    auto currentDigest = Hash(current.token);
    std::lock_guard lock(gate);
    if (epoch != NcmAuthEpoch() || state.IsLoginBlocked(currentDigest) || state.IsLoginBlocked(digest)) return false;
    return currentDigest == digest || state.IsRecentSuccessor(digest, currentDigest, epoch, GetTickCount64());
}

namespace {
std::optional<ExpiredReadRenewal> PendingRenewal(Authority const& authority, std::wstring const& identity,
                                                 std::uint64_t epoch) {
    std::vector<std::wstring> updates;
    if (authority.token.empty()) return {};
    auto currentDigest = Hash(authority.token);
    {
        std::lock_guard lock(gate);
        if (epoch != NcmAuthEpoch()) return {};
        if (identity != currentDigest) {
            if (!state.IsRecentSuccessor(identity, currentDigest, epoch, GetTickCount64())) return {};
            return ExpiredReadRenewal{L"", authority.cookieHeader, {}, identity, currentDigest};
        }
        updates = state.Pending(identity, epoch);
    }
    if (updates.empty()) return {};
    // Require a genuine, accepted user cookie in the issuer's update itself.
    // Merging the old user value into an unrelated response cannot authorize replay.
    auto issued = ParseCookieHeader(MergeSetCookies(L"", updates));
    auto user = issued.find(L"MUSIC_U");
    if (user == issued.end() || user->second.empty()) return {};
    return ExpiredReadRenewal{authority.raw, MergeSetCookies(authority.cookieHeader, updates), std::move(updates)};
}
} // namespace

std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const& oldToken, std::uint64_t epoch,
                                                      std::wstring const& userAgent) {
    auto identity = Hash(oldToken);
    if (!SameExpirySession(identity, epoch, oldToken)) return {};
    auto authority = CurrentAuthority();
    if (auto pending = PendingRenewal(authority, identity, epoch)) return pending;
    // A periodical refresh may already own the slot when the original read
    // expires. Wait only on a worker, and share its newly issued credentials.
    {
        std::unique_lock lock(gate);
        if (state.InFlight()) {
            ++NcmExpiryCounters[13];
            if (!refreshCompleted.wait_for(lock, std::chrono::seconds(55), [] { return !state.InFlight(); })) return {};
        }
    }
    if (!SameExpirySession(identity, epoch, oldToken)) return {};
    authority = CurrentAuthority();
    if (auto pending = PendingRenewal(authority, identity, epoch)) return pending;
    const bool hasGrant = !RefreshGrantForRequest(eapiRefresh, oldToken, epoch).empty() ||
                          !RefreshGrantForRequest(apiRefresh, oldToken, epoch).empty() ||
                          !RefreshGrantForRequest(webRefresh, oldToken, epoch).empty();
    if (!hasGrant) {
        ++NcmExpiryCounters[11];
        ++NcmRefreshAutoInfo[4];
    }
    RefreshJob job;
    bool leader;
    {
        std::unique_lock lock(gate);
        leader = state.Observe(identity, epoch, GetTickCount64(), job, true);
        if (!leader && state.InFlight()) {
            ++NcmExpiryCounters[13];
            if (!refreshCompleted.wait_for(lock, std::chrono::seconds(55), [] { return !state.InFlight(); })) return {};
        }
    }
    if (leader) {
        ++NcmExpiryCounters[12];
        ++counts.scheduled;
        ExecuteRefresh(job, authority.cookieHeader, userAgent, false);
    }
    if (!SameExpirySession(identity, epoch, oldToken)) return {};
    return PendingRenewal(CurrentAuthority(), identity, epoch);
}

bool MarkExpiryDelivery(std::wstring const& identity, std::uint64_t epoch, HttpResponseMessage const& replayed) {
    if (epoch != NcmAuthEpoch() || !replayed || !replayed.RequestMessage()) return false;
    auto authority = CurrentAuthority();
    if (authority.token.empty()) return false;
    auto current = Hash(authority.token);
    auto properties = replayed.RequestMessage().Properties();
    auto headers = replayed.Headers();
    std::wstring carrier;
    if (headers.HasKey(L"Set-Cookie")) carrier = headers.Lookup(L"Set-Cookie");
    // Serialize only the short synchronous response handoff. The worker
    // performing refresh and the network replay never run under this lock.
    std::lock_guard lock(gate);
    if (epoch != NcmAuthEpoch() || state.IsLoginBlocked(identity) || state.IsLoginBlocked(current)) return false;
    properties.Insert(L"Ncm.ExpiryHandoff", box_value(true));
    if (identity != current) return state.IsRecentSuccessor(identity, current, epoch, GetTickCount64());
    if (state.DeliveryStarted(identity, epoch)) return true;
    auto updates = state.Pending(identity, epoch);
    if (updates.empty()) {
        // Identical-token renewal may have been acknowledged while the
        // genuine retry was in flight. The client's authority is unchanged.
        return state.IsRecentSuccessor(identity, current, epoch, GetTickCount64());
    }
    auto snapshot = LegacyRefreshSnapshot(authority.raw, updates, carrier);
    if (!snapshot.empty() && !headers.TryAppendWithoutValidation(L"Set-Cookie", hstring(snapshot))) return false;
    if (!headers.HasKey(L"Set-Cookie")) return false;
    auto marker = std::to_wstring(epoch) + L":" + Hash(std::wstring(headers.Lookup(L"Set-Cookie")));
    properties.Insert(L"Ncm.RefreshInjectedHeaders", box_value(hstring(marker)));
    state.MarkDelivered(identity, epoch);
    ++NcmExpiryCounters[14];
    ++NcmRefreshWriteback[0];
    ++counts.injected;
    return true;
}
} // namespace ncm

bool NcmRefreshTokenAllowed(std::wstring const& token) noexcept {
    try {
        auto identity = token.empty() ? L"" : Hash(token);
        std::lock_guard lock(gate);
        return !state.IsLoginBlocked(identity);
    } catch (...) {
        return false;
    }
}

HRESULT NcmDispatchResponseHeaders(void* self, void* output, NcmComCall2 original, unsigned slot,
                                   bool* handled) noexcept {
    if (!handled) return E_POINTER;
    *handled = false;
    if (slot != 8 || !self || !original) return S_OK;
    try {
        com_ptr<::IUnknown> input;
        input.copy_from(static_cast<::IUnknown*>(self));
        auto response = input.try_as<HttpResponseMessage>();
        if (!response || get_abi(response) != self) return S_OK;
        *handled = true;
        const auto capture = ncm::CaptureNativeLoginGrant(response, NcmAuthEpoch());
        if (FAILED(capture)) {
            if (output) *static_cast<void**>(output) = nullptr;
            return capture;
        }
        try {
            Observe(response);
        } catch (...) {
            ++counts.failures;
        }
    } catch (...) {
        return S_OK;
    }
    return original(self, output);
}

extern "C" __declspec(dllexport) HRESULT __stdcall NcmGetRefreshDiagnostics(HSTRING* json) noexcept {
    if (!json) return E_POINTER;
    *json = nullptr;
    try {
        JsonObject result;
#define WIDE2(value) L##value
#define WIDE(value) WIDE2(value)
#define COUNT(name) result.Insert(WIDE(#name), JsonValue::CreateNumberValue(static_cast<double>(counts.name.load())))
        COUNT(observed);
        COUNT(noCookie);
        COUNT(fromSettings);
        COUNT(loginBlocked);
        COUNT(wrongHost);
        COUNT(sensitive);
        COUNT(liveMismatch);
        COUNT(scheduled);
        COUNT(completed);
        COUNT(renewed);
        COUNT(rejected);
        COUNT(discarded);
        COUNT(injected);
        COUNT(failures);
        COUNT(http2xx);
        COUNT(http3xx);
        COUNT(http4xx);
        COUNT(http5xx);
        result.Insert(L"acknowledged",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmRefreshAcknowledged.load())));
        result.Insert(L"authorityFlags",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmRefreshAuthorityState[0].load())));
        result.Insert(L"serverTokenRotations",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmRefreshTokenRotations[0].load())));
        result.Insert(L"acknowledgedTokenRotations",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmRefreshTokenRotations[1].load())));
#undef COUNT
#undef WIDE
#undef WIDE2
        auto serialized = result.Stringify();
        return WindowsCreateString(serialized.c_str(), serialized.size(), json);
    } catch (...) {
        return to_hresult();
    }
}
