#include "daily_history.h"
#include "expired_request.h"
#include "json_int64.h"
#include "playlist_core.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include "refresh_hook.h"
#include "web_refresh.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cwctype>
#include <map>
#include <mutex>
#include <set>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.System.Threading.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmDailyHistoryCounters[13]{};

namespace {
using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Storage::Streams;
using namespace Windows::System::Threading;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;

constexpr wchar_t DailyRecommendPath[] = L"/eapi/v1/discovery/recommend/songs";
constexpr wchar_t DailyRecommendSignPath[] = L"/api/v1/discovery/recommend/songs";
constexpr wchar_t DailyDislikePath[] = L"/eapi/v1/discovery/recommend/dislike";
constexpr wchar_t DailyDislikeSignPath[] = L"/api/v1/discovery/recommend/dislike";
constexpr wchar_t EapiSeparator[] = L"-36cd479b6b5-";
constexpr std::int64_t DailyDislikeSongType = 4;
constexpr std::size_t MaxDislikeFormBytes = 256 * 1024;
constexpr std::uint64_t CloudRecentCacheSeconds = 10ULL * 60;
constexpr std::size_t MaxArchiveBytes = 4 * 1024 * 1024;
constexpr std::size_t MaxLocalArchiveFiles = 60;

std::uint64_t UtcNowSeconds() noexcept {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t UnixEpochOffset = 116444736000000000ULL;
    return uli.QuadPart >= UnixEpochOffset ? (uli.QuadPart - UnixEpochOffset) / 10000000ULL : 0;
}

std::wstring Sha256Hex(std::wstring const& text) {
    auto sha = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Sha256());
    auto buf = CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
    return std::wstring(CryptographicBuffer::EncodeToHexString(sha.HashData(buf)));
}

std::string Utf16ToUtf8(std::wstring_view text) {
    if (text.empty()) return {};
    int needed =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToUtf16(std::string_view text) {
    if (text.empty()) return {};
    int needed =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), needed);
    return out;
}

double SafeNumber(JsonObject const& obj, wchar_t const* key, double fallback = 0.0) {
    if (!obj || !obj.HasKey(key)) return fallback;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() == JsonValueType::Number) {
        auto n = val.GetNumber();
        return std::isfinite(n) ? n : fallback;
    }
    if (val.ValueType() == JsonValueType::String) {
        try {
            std::wstring s(val.GetString());
            std::size_t used{};
            auto n = std::stod(s, &used);
            if (used == s.size() && std::isfinite(n)) return n;
        } catch (...) {}
    }
    return fallback;
}

std::wstring SafeString(JsonObject const& obj, wchar_t const* key, std::wstring fallback = {}) {
    if (!obj || !obj.HasKey(key)) return fallback;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() == JsonValueType::String) return std::wstring(val.GetString());
    return fallback;
}

std::int64_t SafeInt64(JsonObject const& obj, wchar_t const* key, std::int64_t fallback = 0) {
    auto n = SafeNumber(obj, key, static_cast<double>(fallback));
    if (!std::isfinite(n) || n < -9007199254740991.0 || n > 9007199254740991.0) return fallback;
    return static_cast<std::int64_t>(std::llround(n));
}

JsonArray SafeStringArray(JsonObject const& obj, wchar_t const* key) {
    JsonArray out;
    if (!obj || !obj.HasKey(key)) return out;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() != JsonValueType::Array) return out;
    for (auto const& item : val.GetArray()) {
        if (item.ValueType() == JsonValueType::String) out.Append(JsonValue::CreateStringValue(item.GetString()));
    }
    return out;
}

JsonObject MakeV1Quality(JsonObject const& q, double durationMs) {
    JsonObject out;
    out.Insert(L"name", JsonValue::CreateNullValue());
    out.Insert(L"id", JsonValue::CreateNumberValue(0));
    out.Insert(L"size", JsonValue::CreateNumberValue(SafeNumber(q, L"size", 0)));
    out.Insert(L"extension", JsonValue::CreateStringValue(L"mp3"));
    out.Insert(L"sr", JsonValue::CreateNumberValue(SafeNumber(q, L"sr", 44100)));
    out.Insert(L"dfsId", JsonValue::CreateNumberValue(0));
    out.Insert(L"bitrate", JsonValue::CreateNumberValue(SafeNumber(q, L"br", 128000)));
    out.Insert(L"playTime", JsonValue::CreateNumberValue(durationMs));
    out.Insert(L"volumeDelta", JsonValue::CreateNumberValue(SafeNumber(q, L"vd", 0)));
    return out;
}

JsonObject ConvertArtist(JsonObject const& ar) {
    JsonObject out;
    auto picUrl = SafeString(ar, L"picUrl");
    auto img1v1Url = SafeString(ar, L"img1v1Url");
    auto picIdStr = SafeString(ar, L"picId_str");
    if (!ncm::IsValidJsonIntegerLiteral(picIdStr)) picIdStr = ncm::ExtractExactInt64String(ar, L"picId");
    if (picIdStr.empty()) picIdStr = ncm::ExtractPicIdFromUrl(picUrl);
    auto img1v1IdStr = SafeString(ar, L"img1v1Id_str");
    if (!ncm::IsValidJsonIntegerLiteral(img1v1IdStr)) img1v1IdStr = ncm::ExtractExactInt64String(ar, L"img1v1Id");
    if (img1v1IdStr.empty()) img1v1IdStr = ncm::ExtractPicIdFromUrl(img1v1Url);
    out.Insert(L"name", JsonValue::CreateStringValue(hstring(SafeString(ar, L"name"))));
    out.Insert(L"id", JsonValue::CreateNumberValue(SafeNumber(ar, L"id", 0)));
    out.Insert(L"picId", ncm::MakeExactInt64JsonValue(picIdStr));
    out.Insert(L"img1v1Id", ncm::MakeExactInt64JsonValue(img1v1IdStr));
    out.Insert(L"briefDesc", JsonValue::CreateStringValue(hstring(SafeString(ar, L"briefDesc"))));
    out.Insert(L"picUrl", JsonValue::CreateStringValue(hstring(picUrl)));
    out.Insert(L"img1v1Url", JsonValue::CreateStringValue(hstring(img1v1Url)));
    out.Insert(L"albumSize", JsonValue::CreateNumberValue(SafeNumber(ar, L"albumSize", 0)));
    auto alias = SafeStringArray(ar, L"alias");
    if (alias.Size() == 0) alias = SafeStringArray(ar, L"alia");
    out.Insert(L"alias", alias);
    auto trans = SafeString(ar, L"trans");
    auto tns = SafeStringArray(ar, L"tns");
    if (trans.empty() && tns.Size() > 0) trans = std::wstring(tns.GetStringAt(0));
    out.Insert(L"trans", JsonValue::CreateStringValue(hstring(trans)));
    out.Insert(L"tns", tns);
    out.Insert(L"musicSize", JsonValue::CreateNumberValue(SafeNumber(ar, L"musicSize", 0)));
    return out;
}

JsonObject ConvertAlbum(JsonObject const& al, JsonArray const& artists) {
    JsonObject out;
    auto albumId = SafeInt64(al, L"id", 0);
    auto picUrl = SafeString(al, L"picUrl");
    auto blurPicUrl = SafeString(al, L"blurPicUrl", picUrl);
    auto picStr = SafeString(al, L"pic_str");
    if (!ncm::IsValidJsonIntegerLiteral(picStr)) picStr = SafeString(al, L"picId_str");
    if (!ncm::IsValidJsonIntegerLiteral(picStr)) picStr.clear();
    std::wstring picDigits = picStr;
    if (picDigits.empty()) picDigits = ncm::ExtractExactInt64String(al, L"pic");
    if (picDigits.empty() || picDigits == L"0") {
        auto alt = ncm::ExtractExactInt64String(al, L"picId");
        if (!alt.empty() && alt != L"0") picDigits = std::move(alt);
    }
    if (picDigits.empty() || picDigits == L"0") {
        auto fromUrl = ncm::ExtractPicIdFromUrl(picUrl);
        if (fromUrl.empty()) fromUrl = ncm::ExtractPicIdFromUrl(blurPicUrl);
        if (!fromUrl.empty()) picDigits = std::move(fromUrl);
    }
    if (picStr.empty() && !picDigits.empty() && picDigits != L"0") picStr = picDigits;
    out.Insert(L"name", JsonValue::CreateStringValue(hstring(SafeString(al, L"name"))));
    out.Insert(L"id", JsonValue::CreateNumberValue(static_cast<double>(albumId)));
    out.Insert(L"type", JsonValue::CreateStringValue(hstring(SafeString(al, L"type"))));
    out.Insert(L"size", JsonValue::CreateNumberValue(SafeNumber(al, L"size", 0)));
    out.Insert(L"picId", ncm::MakeExactInt64JsonValue(picDigits));
    out.Insert(L"blurPicUrl", JsonValue::CreateStringValue(hstring(blurPicUrl)));
    out.Insert(L"companyId", JsonValue::CreateNumberValue(SafeNumber(al, L"companyId", 0)));
    out.Insert(L"pic", ncm::MakeExactInt64JsonValue(picDigits));
    out.Insert(L"picUrl", JsonValue::CreateStringValue(hstring(picUrl)));
    out.Insert(L"publishTime", JsonValue::CreateNumberValue(SafeNumber(al, L"publishTime", 0)));
    out.Insert(L"description", JsonValue::CreateStringValue(hstring(SafeString(al, L"description"))));
    out.Insert(L"tags", JsonValue::CreateStringValue(hstring(SafeString(al, L"tags"))));
    out.Insert(L"company", JsonValue::CreateStringValue(hstring(SafeString(al, L"company"))));
    out.Insert(L"briefDesc", JsonValue::CreateStringValue(hstring(SafeString(al, L"briefDesc"))));
    out.Insert(L"songs", JsonArray{});
    auto alias = SafeStringArray(al, L"alias");
    if (alias.Size() == 0) alias = SafeStringArray(al, L"alia");
    out.Insert(L"alias", alias);
    out.Insert(L"tns", SafeStringArray(al, L"tns"));
    out.Insert(L"status", JsonValue::CreateNumberValue(SafeNumber(al, L"status", 0)));
    out.Insert(L"copyrightId", JsonValue::CreateNumberValue(SafeNumber(al, L"copyrightId", 0)));
    out.Insert(L"commentThreadId", JsonValue::CreateStringValue(hstring(L"R_AL_3_" + std::to_wstring(albumId))));
    out.Insert(L"artists", artists);
    if (!picStr.empty()) {
        out.Insert(L"picId_str", JsonValue::CreateStringValue(hstring(picStr)));
        out.Insert(L"pic_str", JsonValue::CreateStringValue(hstring(picStr)));
    }
    return out;
}

struct SessionContext {
    std::wstring cookieHeader;
    std::wstring userToken;
    std::wstring accountScopeHash; // 16-char SHA-256 hex of stable userId, or empty
};

std::wstring ExtractPropertyId(IInspectable const& raw) noexcept {
    try {
        if (!raw) return {};
        auto pv = raw.try_as<IPropertyValue>();
        if (!pv) return {};
        switch (pv.Type()) {
        case PropertyType::Int64: {
            auto v = pv.GetInt64();
            return v > 0 ? std::to_wstring(v) : L"";
        }
        case PropertyType::UInt64: {
            auto v = pv.GetUInt64();
            return v > 0 ? std::to_wstring(v) : L"";
        }
        case PropertyType::Int32: {
            auto v = pv.GetInt32();
            return v > 0 ? std::to_wstring(v) : L"";
        }
        case PropertyType::UInt32: {
            auto v = pv.GetUInt32();
            return v > 0 ? std::to_wstring(v) : L"";
        }
        case PropertyType::String: {
            std::wstring s(pv.GetString());
            if (!s.empty() && s.size() <= 24 &&
                std::all_of(s.begin(), s.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; }))
                return s;
            return {};
        }
        default: return {};
        }
    } catch (...) {
        return {};
    }
}

SessionContext ReadSessionContext() noexcept {
    SessionContext ctx;
    try {
        auto containers = Windows::Storage::ApplicationData::Current().LocalSettings().Containers();
        if (!containers.HasKey(L"usersettings")) return ctx;
        auto userContainer = containers.Lookup(L"usersettings");
        auto values = userContainer.Values();
        if (!values.HasKey(L"cookies")) return ctx;
        auto raw = std::wstring(unbox_value<hstring>(values.Lookup(L"cookies")));
        ctx.cookieHeader = ncm::NormalizeStoredCookieHeader(raw);
        auto pairs = ncm::ParseCookieHeader(ctx.cookieHeader);
        if (auto it = pairs.find(L"MUSIC_U"); it != pairs.end()) ctx.userToken = it->second;
        std::wstring scope;
        std::uint64_t source = 0;
        // Original NeteaseMusic.dll stores userid as Int64 inside usersettings\profile container.
        auto subContainers = userContainer.Containers();
        if (subContainers.HasKey(L"profile")) {
            auto profileValues = subContainers.Lookup(L"profile").Values();
            for (auto key : {L"userid", L"userId", L"id"}) {
                if (profileValues.HasKey(key)) {
                    scope = ExtractPropertyId(profileValues.Lookup(key));
                    if (!scope.empty()) {
                        source = 1;
                        break;
                    }
                }
            }
        }
        if (scope.empty() && subContainers.HasKey(L"account")) {
            auto accValues = subContainers.Lookup(L"account").Values();
            for (auto key : {L"id", L"userid", L"userId"}) {
                if (accValues.HasKey(key)) {
                    scope = ExtractPropertyId(accValues.Lookup(key));
                    if (!scope.empty()) {
                        source = 2;
                        break;
                    }
                }
            }
        }
        if (scope.empty() && values.HasKey(L"account")) {
            if (auto pv = values.Lookup(L"account").try_as<IPropertyValue>(); pv && pv.Type() == PropertyType::String) {
                scope = ncm::ExtractAccountScopeIdFromUserSettingsJson(std::wstring(pv.GetString()));
                if (!scope.empty()) source = 3;
            }
        }
        if (scope.empty() && values.HasKey(L"profile")) {
            if (auto pv = values.Lookup(L"profile").try_as<IPropertyValue>(); pv && pv.Type() == PropertyType::String) {
                scope = ncm::ExtractAccountScopeIdFromUserSettingsJson(std::wstring(pv.GetString()));
                if (!scope.empty()) source = 4;
            }
        }
        NcmDailyHistoryCounters[11].store(source, std::memory_order_relaxed);
        if (!scope.empty()) {
            auto digest = Sha256Hex(L"uid:" + scope);
            ctx.accountScopeHash = digest.substr(0, std::min<std::size_t>(16, digest.size()));
        }
    } catch (...) {}
    return ctx;
}

std::wstring LocalHistoryDirForScope(std::wstring const& scopeHash) noexcept {
    try {
        if (scopeHash.empty()) return {};
        auto root = std::wstring(Windows::Storage::ApplicationData::Current().LocalFolder().Path());
        if (root.empty()) return {};
        auto parent = root + L"\\ncm_daily_history";
        CreateDirectoryW(parent.c_str(), nullptr);
        auto dir = parent + L"\\" + scopeHash;
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    } catch (...) {
        return {};
    }
}

std::mutex g_mutex;
struct DailyHistoryState {
    std::uint64_t epoch{};
    std::wstring scopeHash;
    std::wstring selectedDate;
    bool selectedIsCloud{};
    std::wstring preparedV1Json;
    std::wstring lastTodayDate;
    std::wstring lastTodayRecommendJson;
    std::set<std::int64_t> dislikedSongIds;
    bool cloudLoaded{};
    bool cloudLoading{};
    std::uint64_t cloudFetchedUtcSec{};
    std::vector<std::wstring> cloudDates;
    std::wstring description;
    std::wstring noHistoryMessage;
    bool lastObservedEncrypted{true};
} g_state;

void ResetStateLocked(std::uint64_t epoch, std::wstring const& scopeHash) {
    g_state = {};
    g_state.epoch = epoch;
    g_state.scopeHash = scopeHash;
}

bool ValidateV1RecommendJson(std::wstring_view jsonText) {
    try {
        JsonObject root{nullptr};
        if (!ncm::TryParseJsonPreservingInt64(jsonText, root)) return false;
        if (SafeInt64(root, L"code", 0) != 200) return false;
        if (!root.HasKey(L"recommend")) return false;
        auto rec = root.GetNamedValue(L"recommend");
        return rec.ValueType() == JsonValueType::Array && rec.GetArray().Size() > 0;
    } catch (...) {
        return false;
    }
}

bool RequestWantsEncrypted(HttpRequestMessage const& request, bool defaultValue) noexcept {
    try {
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return defaultValue;
        auto op = content.ReadAsStringAsync();
        if (op.Status() != AsyncStatus::Completed) return defaultValue;
        auto er = ncm::EapiFormWantsEncryptedResponse(std::wstring(op.GetResults()), DailyRecommendSignPath);
        return er.value_or(defaultValue);
    } catch (...) {
        return defaultValue;
    }
}

std::wstring BackfillMissingPrivileges(std::wstring const& detailJson, std::wstring const& cookieHeader) {
    auto missing = ncm::MissingPrivilegeSongIds(detailJson);
    if (missing.empty()) return {};
    try {
        JsonArray rows;
        for (auto const& idStr : missing) {
            JsonObject row;
            row.Insert(L"id", JsonValue::CreateNumberValue(std::stod(idStr)));
            rows.Append(row);
        }
        JsonObject req;
        req.Insert(L"c", JsonValue::CreateStringValue(rows.Stringify()));
        auto transport = ncm::MakeHttpsTransport(cookieHeader);
        auto resp = transport(L"/api/v3/song/detail", req);
        return ncm::StringifyJsonPreservingInt64(resp);
    } catch (...) {
        return {};
    }
}

IBuffer Utf8Buffer(std::wstring_view text) {
    return CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
}

CryptographicKey EapiCryptKey() {
    return SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7())
        .CreateSymmetricKey(Utf8Buffer(L"e82ckenh8dichen8"));
}

std::wstring EapiDigestHex(std::wstring_view signPath, std::wstring_view serialized) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    std::wstring signedText;
    signedText.reserve(signPath.size() + serialized.size() + 32);
    signedText.append(L"nobody");
    signedText.append(signPath);
    signedText.append(L"use");
    signedText.append(serialized);
    signedText.append(L"md5forencrypt");
    return std::wstring(CryptographicBuffer::EncodeToHexString(md5.HashData(Utf8Buffer(signedText))));
}

std::wstring BuildEapiForm(std::wstring_view signPath, std::wstring_view serialized) {
    std::wstring plain;
    plain.reserve(signPath.size() + serialized.size() + 80);
    plain.append(signPath);
    plain.append(EapiSeparator);
    plain.append(serialized);
    plain.append(EapiSeparator);
    plain.append(EapiDigestHex(signPath, serialized));
    auto hex = CryptographicBuffer::EncodeToHexString(
        CryptographicEngine::Encrypt(EapiCryptKey(), Utf8Buffer(plain), nullptr));
    return L"params=" + std::wstring(hex);
}

template <class Op> auto WaitBounded(Op const& op, std::chrono::seconds timeout) {
    if (op.wait_for(timeout) == AsyncStatus::Started) {
        op.Cancel();
        throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    }
    return op.get();
}

std::wstring MergeDislikeCookieHeaders(std::wstring const& headerCookies, std::wstring const& sessionCookies) {
    ncm::CookiePairs merged;
    if (!headerCookies.empty()) {
        try {
            merged = ncm::ParseCookieHeader(headerCookies);
        } catch (...) {}
    }
    if (!sessionCookies.empty()) {
        try {
            for (auto const& [name, value] : ncm::ParseCookieHeader(sessionCookies)) {
                if (name == L"MUSIC_A" || name == L"MUSIC_R_U") continue;
                merged.insert_or_assign(name, value);
            }
        } catch (...) {}
    }
    std::wstring result;
    for (auto const& [name, value] : merged) {
        if (name == L"MUSIC_A" || name == L"MUSIC_R_U") continue;
        if (value.find_first_of(L";\r\n") != value.npos) continue;
        if (!result.empty()) result += L"; ";
        result += name + L"=" + value;
    }
    return result;
}

std::optional<std::wstring> FetchFreshTodayRecommendJson(HttpRequestMessage const& originalRequest,
                                                         ncm::DailyDislikeRequestInfo const& info,
                                                         std::wstring const& sessionCookieHeader) noexcept {
    try {
        JsonObject payload;
        payload.Insert(L"e_r", JsonValue::CreateBooleanValue(false));
        JsonObject headerObj;
        if (!info.headerJson.empty()) {
            JsonObject parsed{nullptr};
            if (JsonObject::TryParse(hstring(info.headerJson), parsed)) headerObj = parsed;
        }
        if (!sessionCookieHeader.empty()) {
            try {
                auto sessionPairs = ncm::ParseCookieHeader(sessionCookieHeader);
                if (auto it = sessionPairs.find(L"MUSIC_U"); it != sessionPairs.end() && !it->second.empty())
                    headerObj.SetNamedValue(L"MUSIC_U", JsonValue::CreateStringValue(hstring(it->second)));
                if (auto it = sessionPairs.find(L"__csrf"); it != sessionPairs.end() && !it->second.empty())
                    headerObj.SetNamedValue(L"__csrf", JsonValue::CreateStringValue(hstring(it->second)));
            } catch (...) {}
        }
        if (headerObj.HasKey(L"requestId")) {
            auto guid = std::wstring(to_hstring(GuidHelper::CreateNewGuid()));
            if (guid.size() == 38 && guid.front() == L'{') guid = guid.substr(1, 36);
            headerObj.SetNamedValue(L"requestId", JsonValue::CreateStringValue(hstring(guid)));
        }
        if (info.stringHeader)
            payload.Insert(L"header", JsonValue::CreateStringValue(headerObj.Stringify()));
        else
            payload.Insert(L"header", headerObj);
        auto form = BuildEapiForm(DailyRecommendSignPath, std::wstring(payload.Stringify()));

        HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/discovery/recommend/songs"));
        HttpBufferContent content(Utf8Buffer(form));
        content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
        req.Content(content);
        for (auto key : {L"Accept", L"Accept-Language", L"User-Agent"}) {
            if (originalRequest.Headers().HasKey(key))
                req.Headers().TryAppendWithoutValidation(key, originalRequest.Headers().Lookup(key));
        }
        auto cookie = MergeDislikeCookieHeaders(info.cookieHeader, sessionCookieHeader);
        if (!cookie.empty()) req.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie));

        HttpBaseProtocolFilter filter;
        filter.AllowAutoRedirect(false);
        filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
        filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
        filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
        HttpClient client(filter);
        auto resp = WaitBounded(client.SendRequestAsync(req, HttpCompletionOption::ResponseContentRead),
                                std::chrono::seconds(10));
        if (!resp || static_cast<unsigned>(resp.StatusCode()) != 200 || !resp.Content()) return std::nullopt;
        auto buf = WaitBounded(resp.Content().ReadAsBufferAsync(), std::chrono::seconds(10));
        if (!buf || buf.Length() == 0 || buf.Length() > MaxArchiveBytes) return std::nullopt;
        bool wasEncrypted = false;
        auto rawJson = ncm::DecodeEapiResponseRaw(buf, wasEncrypted);
        if (!ValidateV1RecommendJson(rawJson)) return std::nullopt;
        return rawJson;
    } catch (...) {
        return std::nullopt;
    }
}

void ReplaceResponseJsonBody(HttpResponseMessage const& response, std::wstring_view json, bool encrypted) {
    auto encoded = ncm::EncodeEapiResponseRaw(json, encrypted);
    HttpBufferContent content(encoded);
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/json"));
    response.Content(content);
}

} // namespace

namespace ncm {

std::wstring DailyRecommendDateFromUtcSeconds(std::uint64_t utcSeconds) {
    // NetEase refreshes daily recommendations at 06:00 UTC+8 (= UTC + 8h - 6h = UTC + 2h).
    constexpr std::uint64_t UnixEpochOffset = 116444736000000000ULL;
    const auto adjusted = utcSeconds + 2ULL * 3600ULL;
    ULARGE_INTEGER uli{};
    uli.QuadPart = UnixEpochOffset + adjusted * 10000000ULL;
    FILETIME ft{uli.LowPart, uli.HighPart};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return {};
    wchar_t buf[16]{};
    swprintf_s(buf, L"%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

bool IsValidHistoryDate(std::wstring_view date) noexcept {
    if (date.size() != 10 || date[4] != L'-' || date[7] != L'-') return false;
    for (std::size_t i = 0; i < 10; ++i) {
        if (i == 4 || i == 7) continue;
        if (date[i] < L'0' || date[i] > L'9') return false;
    }
    const int year = (date[0] - L'0') * 1000 + (date[1] - L'0') * 100 + (date[2] - L'0') * 10 + (date[3] - L'0');
    const int month = (date[5] - L'0') * 10 + (date[6] - L'0');
    const int day = (date[8] - L'0') * 10 + (date[9] - L'0');
    return year >= 2013 && year <= 2100 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

CloudRecentResult ParseHistoryRecentJson(std::wstring_view json) {
    CloudRecentResult result;
    JsonObject root{nullptr};
    if (!JsonObject::TryParse(hstring(json), root)) return result;
    result.code = static_cast<int>(SafeInt64(root, L"code", 0));
    if (result.code != 200) return result;
    result.ok = true;
    if (!root.HasKey(L"data") || root.GetNamedValue(L"data").ValueType() != JsonValueType::Object) return result;
    auto data = root.GetNamedObject(L"data");
    result.description = SafeString(data, L"description");
    result.noHistoryMessage = SafeString(data, L"noHistoryMessage");
    if (data.HasKey(L"dates") && data.GetNamedValue(L"dates").ValueType() == JsonValueType::Array) {
        std::set<std::wstring> seen;
        for (auto const& v : data.GetNamedArray(L"dates")) {
            if (v.ValueType() != JsonValueType::String) continue;
            std::wstring d(v.GetString());
            if (IsValidHistoryDate(d) && seen.insert(d).second) result.dates.push_back(std::move(d));
        }
    }
    return result;
}

std::vector<std::wstring> MissingPrivilegeSongIds(std::wstring_view detailJson) {
    std::vector<std::wstring> missing;
    JsonObject root{nullptr};
    if (!JsonObject::TryParse(hstring(detailJson), root) || SafeInt64(root, L"code", 0) != 200) return missing;
    if (!root.HasKey(L"data") || root.GetNamedValue(L"data").ValueType() != JsonValueType::Object) return missing;
    auto data = root.GetNamedObject(L"data");
    if (!data.HasKey(L"songs") || data.GetNamedValue(L"songs").ValueType() != JsonValueType::Array) return missing;
    for (auto const& entry : data.GetNamedArray(L"songs")) {
        if (entry.ValueType() != JsonValueType::Object) continue;
        auto song = entry.GetObject();
        auto id = SafeInt64(song, L"id", 0);
        if (id <= 0) continue;
        bool hasPriv =
            song.HasKey(L"privilege") && song.GetNamedValue(L"privilege").ValueType() == JsonValueType::Object;
        if (!hasPriv) missing.push_back(std::to_wstring(id));
    }
    return missing;
}

std::wstring ConvertHistoryDetailToV1RecommendJson(std::wstring_view detailJson,
                                                   std::wstring_view extraPrivilegesJson) {
    auto root = ParseJsonPreservingInt64(detailJson);
    RepairRoundedPicIdsInJsonObject(root);
    if (SafeInt64(root, L"code", 0) != 200) throw hresult_invalid_argument(L"History detail returned non-200 code");
    if (!root.HasKey(L"data") || root.GetNamedValue(L"data").ValueType() != JsonValueType::Object)
        throw hresult_invalid_argument(L"History detail missing data object");
    auto data = root.GetNamedObject(L"data");
    if (!data.HasKey(L"songs") || data.GetNamedValue(L"songs").ValueType() != JsonValueType::Array)
        throw hresult_invalid_argument(L"History detail missing songs array");

    std::map<std::int64_t, JsonObject> extraPrivs;
    if (!extraPrivilegesJson.empty()) {
        JsonObject privRoot{nullptr};
        if (TryParseJsonPreservingInt64(extraPrivilegesJson, privRoot) && privRoot.HasKey(L"privileges") &&
            privRoot.GetNamedValue(L"privileges").ValueType() == JsonValueType::Array) {
            for (auto const& pv : privRoot.GetNamedArray(L"privileges")) {
                if (pv.ValueType() != JsonValueType::Object) continue;
                auto po = pv.GetObject();
                auto id = SafeInt64(po, L"id", 0);
                if (id > 0) extraPrivs.insert_or_assign(id, po);
            }
        }
    }

    JsonArray recommend;
    std::uint32_t idx = 0;
    for (auto const& entry : data.GetNamedArray(L"songs")) {
        if (entry.ValueType() != JsonValueType::Object) continue;
        auto song = entry.GetObject();
        auto id = SafeInt64(song, L"id", 0);
        if (id <= 0) continue;

        JsonObject item;
        auto duration = SafeNumber(song, L"dt", SafeNumber(song, L"duration", 0));
        auto pop = SafeNumber(song, L"pop", SafeNumber(song, L"popularity", 0));
        item.Insert(L"name", JsonValue::CreateStringValue(hstring(SafeString(song, L"name"))));
        item.Insert(L"id", JsonValue::CreateNumberValue(static_cast<double>(id)));
        item.Insert(L"position", JsonValue::CreateNumberValue(idx++));
        auto alias = SafeStringArray(song, L"alia");
        if (alias.Size() == 0) alias = SafeStringArray(song, L"alias");
        item.Insert(L"alias", alias);
        item.Insert(L"alia", alias);
        auto tns = SafeStringArray(song, L"tns");
        if (tns.Size() == 0) tns = SafeStringArray(song, L"transNames");
        item.Insert(L"transNames", tns);
        item.Insert(L"tns", tns);
        item.Insert(L"status", JsonValue::CreateNumberValue(SafeNumber(song, L"st", SafeNumber(song, L"status", 0))));
        item.Insert(L"st", JsonValue::CreateNumberValue(SafeNumber(song, L"st", SafeNumber(song, L"status", 0))));
        item.Insert(L"fee", JsonValue::CreateNumberValue(SafeNumber(song, L"fee", 0)));
        item.Insert(L"copyrightId", JsonValue::CreateNumberValue(SafeNumber(song, L"copyrightId", 0)));
        item.Insert(L"copyright", JsonValue::CreateNumberValue(SafeNumber(song, L"copyright", 0)));
        auto disc = SafeString(song, L"cd", SafeString(song, L"disc", L"01"));
        item.Insert(L"disc", JsonValue::CreateStringValue(hstring(disc)));
        item.Insert(L"cd", JsonValue::CreateStringValue(hstring(disc)));
        item.Insert(L"no", JsonValue::CreateNumberValue(SafeNumber(song, L"no", 0)));

        JsonArray artists;
        JsonArray srcArtists;
        if (song.HasKey(L"ar") && song.GetNamedValue(L"ar").ValueType() == JsonValueType::Array)
            srcArtists = song.GetNamedArray(L"ar");
        else if (song.HasKey(L"artists") && song.GetNamedValue(L"artists").ValueType() == JsonValueType::Array)
            srcArtists = song.GetNamedArray(L"artists");
        for (auto const& av : srcArtists) {
            if (av.ValueType() == JsonValueType::Object) artists.Append(ConvertArtist(av.GetObject()));
        }
        item.Insert(L"artists", artists);
        item.Insert(L"ar", artists);

        JsonObject srcAlbum;
        if (song.HasKey(L"al") && song.GetNamedValue(L"al").ValueType() == JsonValueType::Object)
            srcAlbum = song.GetNamedObject(L"al");
        else if (song.HasKey(L"album") && song.GetNamedValue(L"album").ValueType() == JsonValueType::Object)
            srcAlbum = song.GetNamedObject(L"album");
        auto album = ConvertAlbum(srcAlbum, artists);
        item.Insert(L"album", album);
        item.Insert(L"al", album);

        item.Insert(L"starred", JsonValue::CreateBooleanValue(false));
        item.Insert(L"popularity", JsonValue::CreateNumberValue(pop));
        item.Insert(L"pop", JsonValue::CreateNumberValue(pop));
        item.Insert(L"score", JsonValue::CreateNumberValue(pop));
        item.Insert(L"starredNum", JsonValue::CreateNumberValue(0));
        item.Insert(L"duration", JsonValue::CreateNumberValue(duration));
        item.Insert(L"dt", JsonValue::CreateNumberValue(duration));
        item.Insert(L"playedNum", JsonValue::CreateNumberValue(0));
        item.Insert(L"dayPlays", JsonValue::CreateNumberValue(0));
        item.Insert(L"hearTime", JsonValue::CreateNumberValue(0));
        item.Insert(L"copyFrom", JsonValue::CreateStringValue(L""));
        item.Insert(L"commentThreadId", JsonValue::CreateStringValue(hstring(L"R_SO_4_" + std::to_wstring(id))));
        item.Insert(L"rtUrl", JsonValue::CreateNullValue());
        item.Insert(L"ftype", JsonValue::CreateNumberValue(SafeNumber(song, L"ftype", 0)));
        item.Insert(L"rtUrls", JsonArray{});
        item.Insert(L"rtype", JsonValue::CreateNumberValue(SafeNumber(song, L"rtype", 0)));
        item.Insert(L"rurl", JsonValue::CreateNullValue());
        auto mvid = SafeNumber(song, L"mv", SafeNumber(song, L"mvid", 0));
        item.Insert(L"mvid", JsonValue::CreateNumberValue(mvid));
        item.Insert(L"mv", JsonValue::CreateNumberValue(mvid));

        JsonObject hMusic{nullptr}, mMusic{nullptr}, lMusic{nullptr};
        if (song.HasKey(L"h") && song.GetNamedValue(L"h").ValueType() == JsonValueType::Object) {
            hMusic = MakeV1Quality(song.GetNamedObject(L"h"), duration);
            item.Insert(L"hMusic", hMusic);
            item.Insert(L"h", song.GetNamedObject(L"h"));
        }
        if (song.HasKey(L"m") && song.GetNamedValue(L"m").ValueType() == JsonValueType::Object) {
            mMusic = MakeV1Quality(song.GetNamedObject(L"m"), duration);
            item.Insert(L"mMusic", mMusic);
            item.Insert(L"m", song.GetNamedObject(L"m"));
        }
        if (song.HasKey(L"l") && song.GetNamedValue(L"l").ValueType() == JsonValueType::Object) {
            lMusic = MakeV1Quality(song.GetNamedObject(L"l"), duration);
            item.Insert(L"lMusic", lMusic);
            item.Insert(L"l", song.GetNamedObject(L"l"));
        }
        if (lMusic)
            item.Insert(L"bMusic", lMusic);
        else if (mMusic)
            item.Insert(L"bMusic", mMusic);
        else if (hMusic)
            item.Insert(L"bMusic", hMusic);

        auto reason = SafeString(song, L"reason");
        if (reason.empty()) reason = SafeString(song, L"recommendReason");
        if (reason.empty()) reason = SafeString(song, L"displayReason");
        item.Insert(L"reason", JsonValue::CreateStringValue(hstring(reason)));
        item.Insert(L"alg", JsonValue::CreateStringValue(hstring(SafeString(song, L"alg"))));

        if (song.HasKey(L"privilege") && song.GetNamedValue(L"privilege").ValueType() == JsonValueType::Object) {
            item.Insert(L"privilege", song.GetNamedObject(L"privilege"));
        } else if (auto pit = extraPrivs.find(id); pit != extraPrivs.end()) {
            item.Insert(L"privilege", pit->second);
        }

        recommend.Append(item);
    }

    if (recommend.Size() == 0) throw hresult_invalid_argument(L"History detail contained no valid songs");

    JsonObject out;
    out.Insert(L"code", JsonValue::CreateNumberValue(200));
    out.Insert(L"recommend", recommend);
    return StringifyJsonPreservingInt64(out);
}

std::vector<HistoryDateEntry> MergeHistoryDates(std::vector<std::wstring> const& cloudDates,
                                                std::vector<std::wstring> const& localDates,
                                                std::wstring const& todayDate) {
    std::map<std::wstring, HistoryDateEntry, std::greater<std::wstring>> merged;
    for (auto const& d : cloudDates) {
        if (!IsValidHistoryDate(d) || d == todayDate) continue;
        auto& entry = merged[d];
        entry.date = d;
        entry.cloud = true;
    }
    for (auto const& d : localDates) {
        if (!IsValidHistoryDate(d) || d == todayDate) continue;
        auto& entry = merged[d];
        entry.date = d;
        entry.local = true;
    }
    std::vector<HistoryDateEntry> out;
    out.reserve(std::min<std::size_t>(merged.size(), MaxLocalArchiveFiles));
    for (auto const& [_, entry] : merged) {
        out.push_back(entry);
        if (out.size() >= MaxLocalArchiveFiles) break;
    }
    return out;
}

std::wstring ExtractAccountScopeIdFromUserSettingsJson(std::wstring_view accountJson) {
    JsonObject obj{nullptr};
    if (!JsonObject::TryParse(hstring(accountJson), obj)) return {};
    auto extract = [](JsonObject const& o) -> std::int64_t {
        if (auto id = SafeInt64(o, L"id", 0); id > 0) return id;
        if (auto uid = SafeInt64(o, L"userId", 0); uid > 0) return uid;
        if (auto uid2 = SafeInt64(o, L"userid", 0); uid2 > 0) return uid2;
        return 0;
    };
    auto id = extract(obj);
    if (id <= 0 && obj.HasKey(L"account") && obj.GetNamedValue(L"account").ValueType() == JsonValueType::Object)
        id = extract(obj.GetNamedObject(L"account"));
    if (id <= 0 && obj.HasKey(L"profile") && obj.GetNamedValue(L"profile").ValueType() == JsonValueType::Object)
        id = extract(obj.GetNamedObject(L"profile"));
    return id > 0 ? std::to_wstring(id) : L"";
}

std::optional<DailyDislikeRequestInfo> ParseDailyDislikeEapiForm(std::wstring_view form) noexcept {
    try {
        if (form.empty() || form.size() > MaxDislikeFormBytes) return std::nullopt;
        std::size_t pos = form.find(L"params=");
        while (pos != std::wstring_view::npos && pos > 0 && form[pos - 1] != L'&') {
            pos = form.find(L"params=", pos + 7);
        }
        if (pos == std::wstring_view::npos) return std::nullopt;
        pos += 7;
        auto end = form.find(L'&', pos);
        auto rawParam = form.substr(pos, end == std::wstring_view::npos ? end : end - pos);
        auto encoded = Uri::UnescapeComponent(hstring(rawParam));
        auto decrypted =
            CryptographicEngine::Decrypt(EapiCryptKey(), CryptographicBuffer::DecodeFromHexString(encoded), nullptr);
        std::wstring plain(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, decrypted));
        const std::wstring sep(EapiSeparator);
        auto first = plain.find(sep);
        auto last = plain.rfind(sep);
        if (first == std::wstring::npos || first == last || plain.substr(0, first) != DailyDislikeSignPath)
            return std::nullopt;
        auto payload = plain.substr(first + sep.size(), last - first - sep.size());
        auto gotDigest = plain.substr(last + sep.size());
        auto expectedDigest = EapiDigestHex(DailyDislikeSignPath, payload);
        if (gotDigest.size() != expectedDigest.size() ||
            !std::equal(gotDigest.begin(), gotDigest.end(), expectedDigest.begin(),
                        [](wchar_t a, wchar_t b) { return towlower(a) == towlower(b); }))
            return std::nullopt;

        JsonObject data{nullptr};
        if (!JsonObject::TryParse(hstring(payload), data)) return std::nullopt;
        DailyDislikeRequestInfo info;
        info.resType = SafeInt64(data, L"resType", -1);
        info.resId = SafeInt64(data, L"resId", 0);
        if (data.HasKey(L"e_r")) {
            auto erVal = data.GetNamedValue(L"e_r");
            if (erVal.ValueType() == JsonValueType::Boolean)
                info.wantsEncrypted = erVal.GetBoolean();
            else if (erVal.ValueType() == JsonValueType::String) {
                auto s = std::wstring(erVal.GetString());
                if (s == L"true")
                    info.wantsEncrypted = true;
                else if (s == L"false")
                    info.wantsEncrypted = false;
            }
        }
        if (data.HasKey(L"header")) {
            auto field = data.GetNamedValue(L"header");
            JsonObject headerObj{nullptr};
            if (field.ValueType() == JsonValueType::String) {
                info.stringHeader = true;
                info.headerJson = std::wstring(field.GetString());
                JsonObject::TryParse(field.GetString(), headerObj);
            } else if (field.ValueType() == JsonValueType::Object) {
                info.stringHeader = false;
                headerObj = field.GetObject();
                info.headerJson = std::wstring(headerObj.Stringify());
            }
            if (headerObj) {
                std::wstring cookie;
                for (auto const& kv : headerObj) {
                    if (kv.Value().ValueType() == JsonValueType::Null) continue;
                    auto raw = kv.Value().ValueType() == JsonValueType::String ? std::wstring(kv.Value().GetString())
                                                                               : std::wstring(kv.Value().Stringify());
                    if (raw.empty() || raw.find_first_of(L";\r\n") != raw.npos) continue;
                    if (!cookie.empty()) cookie += L"; ";
                    cookie += std::wstring(kv.Key()) + L"=" + raw;
                }
                if (!cookie.empty()) {
                    (void)ParseCookieHeader(cookie);
                    info.cookieHeader = std::move(cookie);
                }
            }
        }
        return info;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::wstring> BuildDailyDislikeResponseJson(std::wstring_view recommendJson,
                                                          std::set<std::int64_t> const& excludedIds,
                                                          std::wstring* updatedRecommendJsonOut) noexcept {
    try {
        JsonObject root{nullptr};
        if (!TryParseJsonPreservingInt64(recommendJson, root)) return std::nullopt;
        if (SafeInt64(root, L"code", 0) != 200) return std::nullopt;
        if (!root.HasKey(L"recommend") || root.GetNamedValue(L"recommend").ValueType() != JsonValueType::Array)
            return std::nullopt;
        RepairRoundedPicIdsInJsonObject(root);

        JsonArray filtered;
        for (auto const& entry : root.GetNamedArray(L"recommend")) {
            if (entry.ValueType() == JsonValueType::Object) {
                auto id = SafeInt64(entry.GetObject(), L"id", 0);
                if (id > 0 && excludedIds.contains(id)) continue;
            }
            filtered.Append(entry);
        }
        if (filtered.Size() == 0) return std::nullopt;

        JsonObject out;
        out.Insert(L"code", JsonValue::CreateNumberValue(200));
        if (updatedRecommendJsonOut) {
            out.Insert(L"recommend", filtered);
            *updatedRecommendJsonOut = StringifyJsonPreservingInt64(out);
            out.Remove(L"recommend");
        }
        out.Insert(L"data", filtered);
        return StringifyJsonPreservingInt64(out);
    } catch (...) {
        return std::nullopt;
    }
}

bool SaveLocalDailyArchiveFile(std::wstring const& directory, std::wstring const& date, std::wstring const& jsonUtf16,
                               std::size_t maxFiles) {
    if (directory.empty() || !IsValidHistoryDate(date) || jsonUtf16.empty() || !ValidateV1RecommendJson(jsonUtf16))
        return false;
    auto utf8 = Utf16ToUtf8(jsonUtf16);
    if (utf8.empty() || utf8.size() > MaxArchiveBytes) return false;
    CreateDirectoryW(directory.c_str(), nullptr);
    auto finalPath = directory + L"\\" + date + L".json";
    auto tempPath = finalPath + L".tmp";
    HANDLE h = CreateFile2(tempPath.c_str(), GENERIC_WRITE, 0, CREATE_ALWAYS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != utf8.size()) {
        DeleteFileW(tempPath.c_str());
        return false;
    }
    if (!MoveFileExW(tempPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tempPath.c_str());
        return false;
    }
    if (maxFiles > 0) {
        auto all = ListLocalDailyArchiveDates(directory);
        if (all.size() > maxFiles) {
            for (std::size_t i = maxFiles; i < all.size(); ++i) {
                auto oldPath = directory + L"\\" + all[i] + L".json";
                DeleteFileW(oldPath.c_str());
            }
        }
    }
    return true;
}

std::vector<std::wstring> ListLocalDailyArchiveDates(std::wstring const& directory) {
    std::vector<std::wstring> dates;
    if (directory.empty()) return dates;
    WIN32_FIND_DATAW fd{};
    auto pattern = directory + L"\\*.json";
    HANDLE h = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return dates;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring name(fd.cFileName);
        if (name.size() == 15 && name.ends_with(L".json")) {
            auto date = name.substr(0, 10);
            if (IsValidHistoryDate(date)) dates.push_back(std::move(date));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(dates.begin(), dates.end(), std::greater<std::wstring>());
    return dates;
}

std::optional<std::wstring> ReadLocalDailyArchiveFile(std::wstring const& directory, std::wstring const& date) {
    if (directory.empty() || !IsValidHistoryDate(date)) return std::nullopt;
    auto path = directory + L"\\" + date + L".json";
    HANDLE h = CreateFile2(path.c_str(), GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || static_cast<std::size_t>(size.QuadPart) > MaxArchiveBytes) {
        CloseHandle(h);
        return std::nullopt;
    }
    std::string utf8(static_cast<std::size_t>(size.QuadPart), '\0');
    DWORD readBytes = 0;
    const BOOL ok = ReadFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &readBytes, nullptr);
    CloseHandle(h);
    if (!ok || readBytes != utf8.size()) return std::nullopt;
    auto text = Utf8ToUtf16(utf8);
    JsonObject root{nullptr};
    if (!TryParseJsonPreservingInt64(text, root)) return std::nullopt;
    if (SafeInt64(root, L"code", 0) != 200) return std::nullopt;
    if (!root.HasKey(L"recommend")) return std::nullopt;
    auto rec = root.GetNamedValue(L"recommend");
    if (rec.ValueType() != JsonValueType::Array || rec.GetArray().Size() == 0) return std::nullopt;
    if (RepairRoundedPicIdsInJsonObject(root)) {
        return StringifyJsonPreservingInt64(root);
    }
    return text;
}

bool IsDailyRecommendRequest(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return false;
        auto uri = request.RequestUri();
        return uri.SchemeName() == L"https" && uri.Host() == L"music.163.com" && uri.Port() == 443 &&
               uri.Path() == DailyRecommendPath;
    } catch (...) {
        return false;
    }
}

bool IsDailyRecommendDislikeRequest(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return false;
        auto uri = request.RequestUri();
        if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Port() != 443 ||
            !uri.UserName().empty() || !uri.Password().empty() || !uri.Query().empty() || !uri.Fragment().empty() ||
            uri.Path() != DailyDislikePath)
            return false;
        auto content = request.Content();
        return content && get_class_name(content) == L"Windows.Web.Http.HttpBufferContent";
    } catch (...) {
        return false;
    }
}

HttpResponseMessage TryServeDailyHistoryRequest(HttpRequestMessage const& request, std::uint64_t epoch) noexcept {
    try {
        if (!IsDailyRecommendRequest(request) || epoch != NcmAuthEpoch()) return nullptr;
        auto session = ReadSessionContext();
        if (session.userToken.empty() || !NcmRefreshTokenAllowed(session.userToken)) return nullptr;
        std::wstring payloadJson;
        bool defaultEncrypted = true;
        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash) return nullptr;
            if (g_state.selectedDate.empty() || g_state.preparedV1Json.empty()) return nullptr;
            payloadJson = g_state.preparedV1Json;
            defaultEncrypted = g_state.lastObservedEncrypted;
        }
        const bool wantsEncrypted = RequestWantsEncrypted(request, defaultEncrypted);
        auto encoded = EncodeEapiResponseRaw(payloadJson, wantsEncrypted);
        HttpResponseMessage response(HttpStatusCode::Ok);
        response.RequestMessage(request);
        HttpBufferContent content(encoded);
        content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/json"));
        response.Content(content);
        ++NcmDailyHistoryCounters[6];
        ScheduleDailyHistoryUi(epoch);
        return response;
    } catch (...) {
        ++NcmDailyHistoryCounters[9];
        return nullptr;
    }
}

void ObserveDailyRecommendTodayResponse(HttpResponseMessage const& response, std::uint64_t epoch) noexcept {
    try {
        if (!response || static_cast<unsigned>(response.StatusCode()) != 200 || epoch != NcmAuthEpoch()) return;
        auto session = ReadSessionContext();
        if (session.userToken.empty() || !NcmRefreshTokenAllowed(session.userToken)) return;
        auto bytes = ReadBoundedBody(response, static_cast<std::uint32_t>(MaxArchiveBytes));
        if (!bytes || !bytes->Length()) return;
        bool wasEncrypted = false;
        auto rawJson = DecodeEapiResponseRaw(*bytes, wasEncrypted);
        auto body = ParseJsonPreservingInt64(rawJson);
        if (SafeInt64(body, L"code", 0) != 200) return;
        if (!body.HasKey(L"recommend") || body.GetNamedValue(L"recommend").ValueType() != JsonValueType::Array ||
            body.GetNamedArray(L"recommend").Size() == 0)
            return;
        ++NcmDailyHistoryCounters[0];
        auto jsonText = RepairRoundedPicIdsInJsonObject(body) ? StringifyJsonPreservingInt64(body) : std::move(rawJson);
        const auto today = DailyRecommendDateFromUtcSeconds(UtcNowSeconds());
        bool shouldFetchCloud = false;
        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash)
                ResetStateLocked(epoch, session.accountScopeHash);
            g_state.lastObservedEncrypted = wasEncrypted;
            if (g_state.lastTodayDate != today) {
                g_state.lastTodayDate = today;
                g_state.dislikedSongIds.clear();
            }
            g_state.lastTodayRecommendJson = jsonText;
            const auto nowUtc = UtcNowSeconds();
            if (!g_state.cloudLoading && (!g_state.cloudLoaded || nowUtc < g_state.cloudFetchedUtcSec ||
                                          (nowUtc - g_state.cloudFetchedUtcSec) >= CloudRecentCacheSeconds)) {
                shouldFetchCloud = true;
            }
        }
        if (!session.accountScopeHash.empty() && IsValidHistoryDate(today)) {
            auto scope = session.accountScopeHash;
            ThreadPool::RunAsync(
                [scope = std::move(scope), today, jsonText = std::move(jsonText)](IAsyncAction const&) {
                    try {
                        auto dir = LocalHistoryDirForScope(scope);
                        if (SaveLocalDailyArchiveFile(dir, today, jsonText, MaxLocalArchiveFiles))
                            ++NcmDailyHistoryCounters[1];
                    } catch (...) {
                        ++NcmDailyHistoryCounters[9];
                    }
                },
                WorkItemPriority::Low);
        }
        if (shouldFetchCloud) RefreshDailyHistoryListAsync(epoch);
        ScheduleDailyHistoryUi(epoch);
    } catch (...) {
        ++NcmDailyHistoryCounters[9];
    }
}

void NormalizeDailyRecommendDislikeResponse(HttpRequestMessage const& request, HttpResponseMessage const& response,
                                            std::uint64_t epoch) noexcept {
    try {
        if (!request || !response || static_cast<unsigned>(response.StatusCode()) != 200 || epoch != NcmAuthEpoch())
            return;
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return;
        auto form = std::wstring(WaitBounded(content.ReadAsStringAsync(), std::chrono::seconds(5)));
        auto info = ParseDailyDislikeEapiForm(form);
        if (!info || info->resType != DailyDislikeSongType || info->resId <= 0) return;

        auto bytes = ReadBoundedBody(response, static_cast<std::uint32_t>(MaxArchiveBytes));
        if (!bytes || !bytes->Length()) return;
        bool wasEncrypted = false;
        auto rawResp = DecodeEapiResponseRaw(*bytes, wasEncrypted);
        JsonObject respObj{nullptr};
        if (!TryParseJsonPreservingInt64(rawResp, respObj) || SafeInt64(respObj, L"code", 0) != 200) return;

        const bool wantsEncrypted = info->wantsEncrypted.value_or(wasEncrypted);
        auto session = ReadSessionContext();
        if (session.userToken.empty() || !NcmRefreshTokenAllowed(session.userToken)) return;
        const auto today = DailyRecommendDateFromUtcSeconds(UtcNowSeconds());

        std::wstring selectedDate;
        std::wstring preparedV1Json;
        std::wstring cachedTodayJson;
        std::set<std::int64_t> dislikedIds;
        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash)
                ResetStateLocked(epoch, session.accountScopeHash);
            selectedDate = g_state.selectedDate;
            preparedV1Json = g_state.preparedV1Json;
            if (selectedDate.empty()) {
                if (g_state.lastTodayDate != today) {
                    g_state.lastTodayDate = today;
                    g_state.lastTodayRecommendJson.clear();
                    g_state.dislikedSongIds.clear();
                }
                g_state.dislikedSongIds.insert(info->resId);
                dislikedIds = g_state.dislikedSongIds;
                cachedTodayJson = g_state.lastTodayRecommendJson;
            }
        }

        // Historical daily recommend view: remove the disliked song from the historical list
        // instead of letting the server's dislike payload clobber the selected date.
        if (!selectedDate.empty() && !preparedV1Json.empty()) {
            std::wstring updatedHistoryV1;
            if (auto rewritten = BuildDailyDislikeResponseJson(preparedV1Json, {info->resId}, &updatedHistoryV1)) {
                {
                    std::lock_guard lock(g_mutex);
                    if (g_state.epoch == epoch && g_state.scopeHash == session.accountScopeHash &&
                        g_state.selectedDate == selectedDate) {
                        g_state.preparedV1Json = std::move(updatedHistoryV1);
                    }
                }
                ReplaceResponseJsonBody(response, *rewritten, wantsEncrypted);
                ++NcmDailyHistoryCounters[6];
            }
            return;
        }

        // Today's daily recommend view: the legacy /eapi/v1/discovery/recommend/dislike
        // endpoint returns an unrelated regenerated song list, which causes the UWP client's
        // ClearTracks() + PopulateTracks(resp.data) to wipe today's entire list until re-entry.
        // Re-fetch today's authoritative /eapi/v1/discovery/recommend/songs list (falling back
        // to the cached/archived today list on transient failure), exclude disliked IDs, and
        // wrap the result as RecommendDislikeResponse<Song> ({"code":200,"data":[...]}).
        std::optional<std::wstring> rewritten;
        std::wstring updatedTodayV1;
        if (auto freshToday = FetchFreshTodayRecommendJson(request, *info, session.cookieHeader)) {
            rewritten = BuildDailyDislikeResponseJson(*freshToday, dislikedIds, &updatedTodayV1);
        }
        if (!rewritten && !cachedTodayJson.empty()) {
            rewritten = BuildDailyDislikeResponseJson(cachedTodayJson, dislikedIds, &updatedTodayV1);
        }
        if (!rewritten && !session.accountScopeHash.empty() && IsValidHistoryDate(today)) {
            if (auto archived = ReadLocalDailyArchiveFile(LocalHistoryDirForScope(session.accountScopeHash), today)) {
                rewritten = BuildDailyDislikeResponseJson(*archived, dislikedIds, &updatedTodayV1);
            }
        }
        if (!rewritten || epoch != NcmAuthEpoch()) return;

        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch == epoch && g_state.scopeHash == session.accountScopeHash &&
                g_state.lastTodayDate == today && !updatedTodayV1.empty()) {
                g_state.lastTodayRecommendJson = updatedTodayV1;
            }
        }
        if (!session.accountScopeHash.empty() && IsValidHistoryDate(today) && !updatedTodayV1.empty()) {
            auto scope = session.accountScopeHash;
            ThreadPool::RunAsync(
                [scope = std::move(scope), today, jsonText = std::move(updatedTodayV1)](IAsyncAction const&) {
                    try {
                        auto dir = LocalHistoryDirForScope(scope);
                        if (SaveLocalDailyArchiveFile(dir, today, jsonText, MaxLocalArchiveFiles))
                            ++NcmDailyHistoryCounters[1];
                    } catch (...) {
                        ++NcmDailyHistoryCounters[9];
                    }
                },
                WorkItemPriority::Low);
        }
        ReplaceResponseJsonBody(response, *rewritten, wantsEncrypted);
        ++NcmDailyHistoryCounters[6];
    } catch (...) {
        ++NcmDailyHistoryCounters[9];
    }
}

DailyHistorySnapshot GetDailyHistorySnapshot(std::uint64_t epoch) {
    DailyHistorySnapshot snap;
    auto session = ReadSessionContext();
    snap.todayDate = DailyRecommendDateFromUtcSeconds(UtcNowSeconds());
    std::vector<std::wstring> cloudDates;
    {
        std::lock_guard lock(g_mutex);
        if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash)
            ResetStateLocked(epoch, session.accountScopeHash);
        snap.selectedDate = g_state.selectedDate;
        snap.selectedIsCloud = g_state.selectedIsCloud;
        snap.cloudLoaded = g_state.cloudLoaded;
        snap.cloudLoading = g_state.cloudLoading;
        snap.description = g_state.description;
        snap.noHistoryMessage = g_state.noHistoryMessage;
        cloudDates = g_state.cloudDates;
    }
    auto localDir = LocalHistoryDirForScope(session.accountScopeHash);
    auto localDates = ListLocalDailyArchiveDates(localDir);
    snap.dates = MergeHistoryDates(cloudDates, localDates, snap.todayDate);
    return snap;
}

void RefreshDailyHistoryListAsync(std::uint64_t epoch, std::function<void()> onUpdated) {
    try {
        auto session = ReadSessionContext();
        if (session.userToken.empty() || epoch != NcmAuthEpoch() || !NcmRefreshTokenAllowed(session.userToken)) return;
        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash)
                ResetStateLocked(epoch, session.accountScopeHash);
            if (g_state.cloudLoading) return;
            g_state.cloudLoading = true;
        }
        ThreadPool::RunAsync(
            [epoch, session = std::move(session), cb = std::move(onUpdated)](IAsyncAction const&) {
                CloudRecentResult parsed;
                try {
                    if (epoch == NcmAuthEpoch() && NcmRefreshTokenAllowed(session.userToken)) {
                        ++NcmDailyHistoryCounters[2];
                        auto raw = PostDailyHistoryWeapi(L"/api/discovery/recommend/songs/history/recent", JsonObject{},
                                                         session.cookieHeader);
                        parsed = ParseHistoryRecentJson(raw);
                    }
                } catch (...) {
                    ++NcmDailyHistoryCounters[9];
                }
                {
                    std::lock_guard lock(g_mutex);
                    if (g_state.epoch == epoch && g_state.scopeHash == session.accountScopeHash) {
                        g_state.cloudLoading = false;
                        if (parsed.ok) {
                            g_state.cloudLoaded = true;
                            g_state.cloudFetchedUtcSec = UtcNowSeconds();
                            g_state.cloudDates = std::move(parsed.dates);
                            g_state.description = std::move(parsed.description);
                            g_state.noHistoryMessage = std::move(parsed.noHistoryMessage);
                            NcmDailyHistoryCounters[3].store(g_state.cloudDates.size(), std::memory_order_relaxed);
                        }
                    }
                }
                if (cb) try {
                        cb();
                    } catch (...) {}
            },
            WorkItemPriority::Low);
    } catch (...) {
        ++NcmDailyHistoryCounters[9];
    }
}

DailyHistoryLoadResult LoadDailyHistoryDateBlocking(std::wstring const& date, bool preferCloud, std::uint64_t epoch) {
    DailyHistoryLoadResult res;
    try {
        if (!IsValidHistoryDate(date)) {
            res.errorMessage = L"无效的历史日推日期格式。";
            return res;
        }
        auto session = ReadSessionContext();
        if (session.userToken.empty() || epoch != NcmAuthEpoch() || !NcmRefreshTokenAllowed(session.userToken)) {
            res.errorMessage = L"当前登录状态已变化，请重新进入每日推荐。";
            return res;
        }
        auto localDir = LocalHistoryDirForScope(session.accountScopeHash);
        if (preferCloud) {
            try {
                ++NcmDailyHistoryCounters[4];
                JsonObject req;
                req.Insert(L"date", JsonValue::CreateStringValue(hstring(date)));
                auto raw =
                    PostDailyHistoryWeapi(L"/api/discovery/recommend/songs/history/detail", req, session.cookieHeader);
                auto extraPrivs = BackfillMissingPrivileges(raw, session.cookieHeader);
                auto v1Json = ConvertHistoryDetailToV1RecommendJson(raw, extraPrivs);
                if (!localDir.empty()) {
                    if (SaveLocalDailyArchiveFile(localDir, date, v1Json, MaxLocalArchiveFiles))
                        ++NcmDailyHistoryCounters[1];
                }
                res.ok = true;
                res.isCloud = true;
                res.v1Json = std::move(v1Json);
                return res;
            } catch (...) {
                ++NcmDailyHistoryCounters[9];
                // Fall back to local archive if available for this date.
            }
        }
        if (auto localJson = ReadLocalDailyArchiveFile(localDir, date)) {
            ++NcmDailyHistoryCounters[5];
            res.ok = true;
            res.isCloud = false;
            res.v1Json = std::move(*localJson);
            return res;
        }
        std::wstring hint;
        {
            std::lock_guard lock(g_mutex);
            if (g_state.epoch == epoch) hint = g_state.noHistoryMessage;
        }
        res.errorMessage = hint.empty() ? L"暂时无法获取该日期的历史日推记录，请确认网络或会员状态后重试。" : hint;
        return res;
    } catch (...) {
        ++NcmDailyHistoryCounters[9];
        res.errorMessage = L"加载历史日推时出现异常，请稍后重试。";
        return res;
    }
}

void ActivateDailyHistorySelection(std::wstring date, bool isCloud, std::wstring v1Json, std::uint64_t epoch) {
    auto session = ReadSessionContext();
    std::lock_guard lock(g_mutex);
    if (g_state.epoch != epoch || g_state.scopeHash != session.accountScopeHash)
        ResetStateLocked(epoch, session.accountScopeHash);
    g_state.selectedDate = std::move(date);
    g_state.selectedIsCloud = isCloud;
    g_state.preparedV1Json = std::move(v1Json);
    ++NcmDailyHistoryCounters[8];
}

void ClearDailyHistorySelection() noexcept {
    try {
        std::lock_guard lock(g_mutex);
        g_state.selectedDate.clear();
        g_state.selectedIsCloud = false;
        g_state.preparedV1Json.clear();
    } catch (...) {}
}

} // namespace ncm
