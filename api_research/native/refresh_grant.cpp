#include "refresh_grant.h"
#include "refresh_core.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cwctype>
#include <mutex>
#include <optional>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshGrantCounters[16]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmNativeLoginGrantCounters[7]{};
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
namespace {
struct Endpoint {
    wchar_t const* url;
    wchar_t const* path;
    wchar_t const* key;
};
constexpr std::array<Endpoint, 3> endpoints{
    {{L"https://music.163.com/eapi/login/token/refresh", L"/eapi/login/token/refresh", L"Ncm.RefreshGrant.Eapi"},
     {L"https://music.163.com/api/login/token/refresh", L"/api/login/token/refresh", L"Ncm.RefreshGrant.Api"},
     {L"https://music.163.com/weapi/login/token/refresh", L"/weapi/login/token/refresh", L"Ncm.RefreshGrant.Web"}}};
std::mutex grantMutex;
std::optional<std::uint64_t> cleanLoginEpoch;
// Hashes only. A candidate becomes usable after the original app commits MUSIC_U.
std::array<std::wstring, 3> candidateBindings;
// All access is guarded by grantMutex. The ordinal changes when a new login
// starts or the old session ends, including logout without an auth epoch change.
std::uint64_t nativeLoginOrdinal{};
void CancelNativeLoginReceipt();
std::wstring Trim(std::wstring_view value) {
    auto first = value.find_first_not_of(L" \t"), last = value.find_last_not_of(L" \t");
    return first == value.npos ? L"" : std::wstring(value.substr(first, last - first + 1));
}
std::wstring Lower(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return text;
}
std::wstring Domain(std::wstring text) {
    text = Lower(Trim(text));
    if (!text.empty() && text.front() == L'.') text.erase(0, 1);
    return text;
}
bool AllowedDomain(std::wstring const& domain) {
    return domain == L"music.163.com" || domain == L"163.com";
}
bool SafeValue(std::wstring_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](wchar_t c) {
        return c >= 0x21 && c <= 0x7e && c != L';' && c != L',' && c != L'"' && c != L'\\';
    });
}
std::optional<size_t> FindEndpoint(std::wstring const& url) {
    for (size_t i = 0; i < endpoints.size(); ++i)
        if (url == endpoints[i].url) return i;
    return {};
}
std::wstring Digest(std::wstring const& value) {
    auto algorithm = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Sha256());
    auto bytes = CryptographicBuffer::ConvertStringToBinary(hstring(value), BinaryStringEncoding::Utf8);
    return std::wstring(CryptographicBuffer::EncodeToHexString(algorithm.HashData(bytes)));
}
auto Settings() {
    return Windows::Storage::ApplicationData::Current().LocalSettings();
}
std::wstring StoredUser() {
    auto containers = Settings().Containers();
    if (!containers.HasKey(L"usersettings")) return {};
    auto values = containers.Lookup(L"usersettings").Values();
    if (!values.HasKey(L"cookies")) return {};
    auto raw = std::wstring(unbox_value<hstring>(values.Lookup(L"cookies")));
    auto pairs = ncm::ParseCookieHeader(ncm::NormalizeStoredCookieHeader(raw));
    auto user = pairs.find(L"MUSIC_U");
    return user == pairs.end() ? L"" : user->second;
}
std::wstring ReadBinding(size_t route) {
    auto values = Settings().Values();
    return values.HasKey(endpoints[route].key) ? std::wstring(unbox_value<hstring>(values.Lookup(endpoints[route].key)))
                                               : L"";
}
void WriteBinding(size_t route, std::wstring const& binding) {
    auto values = Settings().Values();
    if (binding.empty()) {
        if (values.HasKey(endpoints[route].key)) values.Remove(endpoints[route].key);
    } else
        values.Insert(endpoints[route].key, box_value(hstring(binding)));
}
bool Live(HttpCookie const& cookie) {
    auto expiry = cookie.Expires();
    return SafeValue(cookie.Value()) && (!expiry || expiry.Value() > clock::now());
}
bool Scoped(HttpCookie const& cookie, size_t route) {
    return cookie.Name() == L"MUSIC_R_U" && cookie.Path() == endpoints[route].path &&
           AllowedDomain(Domain(std::wstring(cookie.Domain())));
}
std::wstring Binding(std::wstring const& ownerHash, HttpCookie const& grant) {
    auto identity =
        Domain(std::wstring(grant.Domain())) + L"\n" + std::wstring(grant.Path()) + L"\n" + std::wstring(grant.Value());
    return ownerHash + L":" + Digest(identity);
}
HttpCookie OneGrant(HttpCookieManager const& manager, size_t route) {
    HttpCookie result{nullptr};
    for (auto const& cookie : manager.GetCookies(Uri(endpoints[route].url))) {
        if (!Scoped(cookie, route) || !Live(cookie)) continue;
        if (result) return nullptr; // A legacy flat header cannot disambiguate duplicates.
        result = cookie;
    }
    return result;
}
std::wstring RootUser(HttpCookieManager const& manager) {
    std::wstring result;
    for (auto const& cookie : manager.GetCookies(Uri(L"https://music.163.com/"))) {
        if (cookie.Name() != L"MUSIC_U" || cookie.Path() != L"/" || !Live(cookie)) continue;
        if (!result.empty() && result != std::wstring(cookie.Value())) return {};
        result = std::wstring(cookie.Value());
    }
    return result;
}
void ForgetAndClearAll() {
    CancelNativeLoginReceipt();
    cleanLoginEpoch.reset();
    candidateBindings.fill(L"");
    auto manager = HttpBaseProtocolFilter().CookieManager();
    for (size_t i = 0; i < endpoints.size(); ++i) {
        WriteBinding(i, L"");
        for (auto const& cookie : manager.GetCookies(Uri(endpoints[i].url)))
            if (Scoped(cookie, i)) {
                manager.DeleteCookie(cookie);
                ++NcmRefreshGrantCounters[13];
            }
        for (auto const& cookie : manager.GetCookies(Uri(endpoints[i].url)))
            if (Scoped(cookie, i) && Live(cookie))
                throw hresult_error(E_FAIL, L"Scoped login cookie could not be cleared");
    }
}
struct Update {
    std::wstring value, domain, path;
    bool secure{}, httpOnly{}, remove{}, hostOnly{true};
    std::optional<DateTime> expires;
};
std::optional<Update> ParseUpdate(std::wstring const& line, std::wstring_view name = L"MUSIC_R_U") {
    if (line.find_first_of(L"\r\n") != line.npos) return {};
    size_t firstEnd = line.find(L';');
    auto first = ncm::ParseCookieHeader(line.substr(0, firstEnd));
    if (first.size() != 1 || first.begin()->first != name) return {};
    Update out;
    out.value = first.begin()->second;
    std::optional<long long> maxAge;
    for (size_t start = firstEnd; start != line.npos;) {
        ++start;
        auto end = line.find(L';', start);
        auto attr = Trim(std::wstring_view(line).substr(start, end == line.npos ? line.npos : end - start));
        auto eq = attr.find(L'=');
        auto key = Lower(Trim(attr.substr(0, eq)));
        auto value = eq == attr.npos ? L"" : Trim(attr.substr(eq + 1));
        if (key == L"domain") {
            out.domain = Domain(value);
            out.hostOnly = false;
        } else if (key == L"path")
            out.path = value;
        else if (key == L"secure")
            out.secure = true;
        else if (key == L"httponly")
            out.httpOnly = true;
        else if (key == L"max-age") {
            size_t used{};
            auto duration = std::stoll(value, &used);
            if (used != value.size()) return {};
            maxAge = duration;
        } else if (key == L"expires") {
            Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue date{nullptr};
            if (!Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue::TryParse(hstring(value), date) ||
                !date.Date())
                return {};
            out.expires = date.Date().Value();
        } else if (!key.empty() && name == L"MUSIC_R_U")
            return {}; // Do not widen an attribute during jar restoration.
        start = end;
    }
    if (out.hostOnly && name == L"MUSIC_R_U") return {}; // HttpCookie cannot recreate a host-only flag.
    if (!out.hostOnly && !AllowedDomain(out.domain)) return {};
    if (maxAge) {
        if (*maxAge <= 0)
            out.remove = true;
        else {
            auto now = clock::now();
            auto maxSeconds = std::chrono::duration_cast<std::chrono::seconds>(DateTime::max() - now).count();
            if (*maxAge > maxSeconds) return {};
            out.expires = now + std::chrono::seconds(*maxAge);
        }
    }
    if (out.expires && *out.expires <= clock::now()) out.remove = true;
    if (!out.value.empty() && !SafeValue(out.value)) return {};
    if (out.value.empty()) out.remove = true;
    if (name == L"MUSIC_U") {
        if (out.path != L"/") return {};
    } else if (std::none_of(endpoints.begin(), endpoints.end(), [&](auto const& e) { return out.path == e.path; }))
        return {};
    return out;
}

struct NativeLoginReceipt {
    std::wstring ownerHash;
    std::array<std::optional<Update>, 3> scoped;
    std::uint64_t epoch{}, ordinal{};
    std::chrono::steady_clock::time_point deadline{};
};
std::optional<NativeLoginReceipt> nativeReceipt;
constexpr wchar_t stampProperty[] = L"Ncm.NativeLoginRequest.Ordinal.v1";
constexpr wchar_t capturedProperty[] = L"Ncm.NativeLoginResponse.Captured.v1";
constexpr wchar_t epochProperty[] = L"Ncm.NativeLoginRequest.Epoch.v1";

bool IsNativeLoginRequest(HttpRequestMessage const& request) {
    if (!request || !request.Method() || request.Method().Method() != L"POST") return false;
    auto uri = request.RequestUri();
    if (!uri || uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Port() != 443 ||
        !uri.UserName().empty() || !uri.Password().empty())
        return false;
    return uri.Path() == L"/eapi/login" || uri.Path() == L"/weapi/login" || uri.Path() == L"/eapi/login/cellphone" ||
           uri.Path() == L"/weapi/w/login/cellphone";
}
void CancelNativeLoginReceipt() {
    ++nativeLoginOrdinal;
    nativeReceipt.reset();
}
std::optional<NativeLoginReceipt> ReceiptFromLoginHeaders(std::wstring const& headers, std::wstring const& priorUser,
                                                          std::uint64_t epoch, std::uint64_t ordinal) {
    NativeLoginReceipt receipt;
    bool anyGrant = false;
    for (auto const& line : ncm::SplitSetCookieHeader(headers)) {
        const auto pairs = ncm::ParseCookieHeader(line.substr(0, line.find(L';')));
        if (pairs.size() != 1) continue;
        auto const& name = pairs.begin()->first;
        if (name != L"MUSIC_R_U" && name != L"MUSIC_U") continue;
        auto item = ParseUpdate(line, name);
        if (!item) return {};
        if (item->remove || item->value.empty()) {
            // NetEase often emits a cross-domain MUSIC_U=; Max-Age=0 (.163.com)
            // alongside the live MUSIC_U (.music.163.com) in the same login response.
            if (name == L"MUSIC_U") continue;
            return {};
        }
        if (name == L"MUSIC_U") {
            auto owner = Digest(item->value);
            if (item->value == priorUser || (!receipt.ownerHash.empty() && receipt.ownerHash != owner)) return {};
            receipt.ownerHash = std::move(owner);
        } else {
            auto route =
                std::find_if(endpoints.begin(), endpoints.end(), [&](auto const& e) { return item->path == e.path; });
            auto& saved = receipt.scoped[route - endpoints.begin()];
            // Leave conflicting records to the browser's own jar.
            if (saved) return {};
            saved = std::move(item);
            anyGrant = true;
        }
    }
    if (!anyGrant || receipt.ownerHash.empty()) return {};
    receipt.epoch = epoch;
    receipt.ordinal = ordinal;
    receipt.deadline = std::chrono::steady_clock::now() + std::chrono::minutes(2);
    return receipt;
}
// The managed CookieService saves/re-sends cookies as a flat dictionary,
// despite any Path attribute on the incoming record. Keep every byte of
// every ordinary record, including deletion/expiry attributes. Only the
// delimiters between separate records are normalized.
void RemoveRefreshGrantsFromLegacyHeaders(HttpResponseMessage const& response, std::wstring const& raw) {
    std::wstring kept;
    bool removed = false;
    for (auto const& record : ncm::SplitSetCookieHeader(raw)) {
        auto end = record.find_first_of(L"=;");
        if (end != record.npos && record[end] == L'=' &&
            Trim(std::wstring_view(record).substr(0, end)) == L"MUSIC_R_U") {
            removed = true;
            continue;
        }
        if (!kept.empty()) kept += L", ";
        kept += record;
    }
    if (!removed) return;
    auto headers = response.Headers();
    if (kept.empty())
        headers.Remove(L"Set-Cookie");
    else
        headers.Insert(L"Set-Cookie", hstring(kept));
}
bool MayCommit(NativeLoginReceipt const& receipt, std::wstring const& user, std::uint64_t epoch, std::uint64_t ordinal,
               std::chrono::steady_clock::time_point now) {
    return receipt.epoch == epoch && receipt.ordinal == ordinal && now < receipt.deadline && !user.empty() &&
           receipt.ownerHash == Digest(user);
}
void BindCommittedNativeLogin(HttpCookieManager const& manager, std::wstring const& user, std::uint64_t epoch) {
    if (!nativeReceipt) return;
    auto now = std::chrono::steady_clock::now();
    if (nativeReceipt->epoch != epoch || nativeReceipt->ordinal != nativeLoginOrdinal ||
        now >= nativeReceipt->deadline) {
        nativeReceipt.reset();
        return;
    }
    if (!MayCommit(*nativeReceipt, user, epoch, nativeLoginOrdinal, now)) return;
    for (size_t i = 0; i < endpoints.size(); ++i) {
        auto const& spec = nativeReceipt->scoped[i];
        if (!spec) continue;
        if (spec->expires && *spec->expires <= clock::now()) continue;
        if (NcmAuthEpoch() != epoch || StoredUser() != user) return;
        // Preserve an existing native jar record. Never replace a conflicting
        // grant: it may have been rotated by a later response.
        bool found = false, conflict = false;
        for (auto const& row : manager.GetCookies(Uri(endpoints[i].url))) {
            if (!Scoped(row, i) || !Live(row)) continue;
            if (found || Domain(std::wstring(row.Domain())) != spec->domain || row.Value() != spec->value)
                conflict = true;
            found = true;
        }
        if (conflict) continue;
        if (!found) {
            HttpCookie created(L"MUSIC_R_U", hstring(L"." + spec->domain), hstring(spec->path));
            created.Value(hstring(spec->value));
            created.Secure(spec->secure);
            created.HttpOnly(spec->httpOnly);
            if (spec->expires) created.Expires(*spec->expires);
            // SetCookie returns false when adding a brand-new cookie; OneGrant below verifies storage.
            (void)manager.SetCookie(created);
        }
        auto saved = OneGrant(manager, i);
        if (saved && saved.Value() == spec->value && Domain(std::wstring(saved.Domain())) == spec->domain &&
            NcmAuthEpoch() == epoch && StoredUser() == user) {
            WriteBinding(i, Binding(nativeReceipt->ownerHash, saved));
            ++NcmNativeLoginGrantCounters[3];
        }
    }
    nativeReceipt.reset();
}
} // namespace

namespace ncm {
void MarkNativeLoginRequest(HttpRequestMessage const& request, std::uint64_t epoch) noexcept {
    try {
        if (!IsNativeLoginRequest(request)) return;
        std::lock_guard lock(grantMutex);
        if (NcmAuthEpoch() != epoch) return;
        auto properties = request.Properties();
        if (properties.HasKey(stampProperty)) return;
        CancelNativeLoginReceipt();
        cleanLoginEpoch.reset();
        candidateBindings.fill(L"");
        properties.Insert(stampProperty, box_value(nativeLoginOrdinal));
        properties.Insert(epochProperty, box_value(epoch));
        ++NcmNativeLoginGrantCounters[0];
    } catch (...) {
        ++NcmNativeLoginGrantCounters[6];
    }
}
HRESULT CaptureNativeLoginGrant(HttpResponseMessage const& response, std::uint64_t epoch) noexcept {
    try {
        if (!response) return S_OK;
        auto request = response.RequestMessage();
        if (!IsNativeLoginRequest(request)) return S_OK;
        std::lock_guard lock(grantMutex);
        auto headers = response.Headers();
        std::wstring raw;
        if (headers.HasKey(L"Set-Cookie")) {
            raw = headers.Lookup(L"Set-Cookie");
            RemoveRefreshGrantsFromLegacyHeaders(response, raw);
        }
        if (response.StatusCode() != HttpStatusCode::Ok) return S_OK;
        auto properties = request.Properties();
        if (properties.HasKey(capturedProperty)) return S_OK;
        properties.Insert(capturedProperty, box_value(true));
        ++NcmNativeLoginGrantCounters[1];
        if (NcmAuthEpoch() != epoch || !properties.HasKey(stampProperty) || !properties.HasKey(epochProperty) ||
            unbox_value<std::uint64_t>(properties.Lookup(stampProperty)) != nativeLoginOrdinal ||
            unbox_value<std::uint64_t>(properties.Lookup(epochProperty)) != epoch) {
            ++NcmNativeLoginGrantCounters[4];
            return S_OK;
        }
        if (raw.empty()) return S_OK;
        // At this point the returned header is already safe. A malformed
        // grant/unsupported attribute may prevent binding but must not break
        // an otherwise successful ordinary login.
        try {
            auto receipt = ReceiptFromLoginHeaders(raw, StoredUser(), epoch, nativeLoginOrdinal);
            if (receipt) {
                nativeReceipt = std::move(receipt);
                ++NcmNativeLoginGrantCounters[2];
            } else
                ++NcmNativeLoginGrantCounters[5];
        } catch (...) {
            ++NcmNativeLoginGrantCounters[6];
        }
        return S_OK;
    } catch (...) {
        ++NcmNativeLoginGrantCounters[6];
        return to_hresult();
    }
}
void BeginGrantLogin(std::uint64_t epoch) noexcept {
    ++NcmRefreshGrantCounters[0];
    try {
        std::lock_guard lock(grantMutex);
        if (epoch != NcmAuthEpoch()) return;
        ForgetAndClearAll();
        cleanLoginEpoch = epoch;
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
void DisqualifyAnonymousGrantCapture(std::uint64_t epoch) noexcept {
    std::lock_guard lock(grantMutex);
    if (cleanLoginEpoch == epoch) {
        cleanLoginEpoch.reset();
        candidateBindings.fill(L"");
        ++NcmRefreshGrantCounters[14];
    }
}
void CaptureGrantAtVerifiedLogin(std::uint64_t epoch) noexcept {
    ++NcmRefreshGrantCounters[1];
    try {
        std::lock_guard lock(grantMutex);
        if (epoch != NcmAuthEpoch() || cleanLoginEpoch != epoch) return;
        auto manager = HttpBaseProtocolFilter().CookieManager();
        auto user = RootUser(manager);
        if (user.empty()) return;
        ++NcmRefreshGrantCounters[2];
        auto owner = Digest(user);
        for (size_t i = 0; i < endpoints.size(); ++i) {
            if (auto grant = OneGrant(manager, i)) {
                candidateBindings[i] = Binding(owner, grant);
                ++NcmRefreshGrantCounters[3];
            }
        }
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
void CaptureQrLoginGrant(std::vector<std::wstring> const& scopedUpdates, std::uint64_t epoch) noexcept {
    try {
        {
            std::lock_guard lock(grantMutex);
            if (epoch != NcmAuthEpoch() || cleanLoginEpoch != epoch) return;
            auto manager = HttpBaseProtocolFilter().CookieManager();
            for (auto const& line : scopedUpdates) {
                auto update = ParseUpdate(line);
                if (!update || update->remove || update->value.empty()) continue;
                HttpCookie cookie(L"MUSIC_R_U", hstring(L"." + update->domain), hstring(update->path));
                cookie.Value(hstring(update->value));
                cookie.Secure(update->secure);
                cookie.HttpOnly(update->httpOnly);
                if (update->expires) cookie.Expires(*update->expires);
                (void)manager.SetCookie(cookie);
            }
        }
        CaptureGrantAtVerifiedLogin(epoch);
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
std::wstring RefreshGrantForRequest(std::wstring const& url, std::wstring const& musicU, std::uint64_t epoch) noexcept {
    try {
        std::lock_guard lock(grantMutex);
        auto route = FindEndpoint(url);
        if (!route || musicU.empty() || epoch != NcmAuthEpoch() || StoredUser() != musicU) return {};
        auto manager = HttpBaseProtocolFilter().CookieManager();
        BindCommittedNativeLogin(manager, musicU, epoch);
        auto grant = OneGrant(manager, *route);
        if (!grant) return {};
        ++NcmRefreshGrantCounters[5 + *route];
        auto expected = Binding(Digest(musicU), grant);
        auto binding = ReadBinding(*route);
        if (cleanLoginEpoch == epoch && candidateBindings[*route] == expected) {
            WriteBinding(*route, expected);
            candidateBindings[*route].clear();
            binding = expected;
            ++NcmRefreshGrantCounters[4];
        }
        if (binding != expected) {
            ++NcmRefreshGrantCounters[11];
            return {};
        }
        if (epoch != NcmAuthEpoch() || StoredUser() != musicU) return {};
        ++NcmRefreshGrantCounters[8 + *route];
        return L"MUSIC_R_U=" + std::wstring(grant.Value());
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
        return {};
    }
}
void ApplyRefreshGrantUpdates(std::wstring const& url, std::wstring const& musicU, std::uint64_t epoch,
                              std::vector<std::wstring> const& updates) noexcept {
    try {
        std::lock_guard lock(grantMutex);
        if (!FindEndpoint(url) || musicU.empty() || updates.empty() || epoch != NcmAuthEpoch() ||
            StoredUser() != musicU)
            return;
        auto manager = HttpBaseProtocolFilter().CookieManager();
        auto owner = Digest(musicU);
        for (auto const& line : updates) {
            auto update = ParseUpdate(line);
            if (!update) continue;
            size_t route = 0;
            while (update->path != endpoints[route].path)
                ++route;
            if (epoch != NcmAuthEpoch() || StoredUser() != musicU) return;
            candidateBindings[route].clear();
            WriteBinding(route, L"");
            if (update->remove) {
                for (auto const& row : manager.GetCookies(Uri(endpoints[route].url)))
                    if (Scoped(row, route) && Domain(std::wstring(row.Domain())) == update->domain) {
                        manager.DeleteCookie(row);
                        ++NcmRefreshGrantCounters[13];
                    }
                continue;
            }
            HttpCookie cookie(L"MUSIC_R_U", hstring(L"." + update->domain), hstring(update->path));
            cookie.Value(hstring(update->value));
            cookie.Secure(update->secure);
            cookie.HttpOnly(update->httpOnly);
            if (update->expires) cookie.Expires(*update->expires);
            // SetCookie returns false when adding a brand-new cookie; OneGrant below verifies storage.
            (void)manager.SetCookie(cookie);
            auto saved = OneGrant(manager, route);
            if (saved && saved.Value() == update->value && Domain(std::wstring(saved.Domain())) == update->domain) {
                WriteBinding(route, Binding(owner, saved));
                ++NcmRefreshGrantCounters[12];
            }
        }
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
void AcknowledgeGrantRotation(std::wstring const& oldHash, std::wstring const& successor,
                              std::uint64_t epoch) noexcept {
    try {
        std::lock_guard lock(grantMutex);
        if (successor.empty() || epoch != NcmAuthEpoch() || StoredUser() != successor) return;
        auto manager = HttpBaseProtocolFilter().CookieManager();
        auto next = Digest(successor);
        for (size_t i = 0; i < endpoints.size(); ++i) {
            auto grant = OneGrant(manager, i);
            if (grant && ReadBinding(i) == Binding(oldHash, grant)) WriteBinding(i, Binding(next, grant));
        }
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
void ClearGrantOnLogout() noexcept {
    try {
        std::lock_guard lock(grantMutex);
        ForgetAndClearAll();
    } catch (...) {
        ++NcmRefreshGrantCounters[15];
    }
}
} // namespace ncm
