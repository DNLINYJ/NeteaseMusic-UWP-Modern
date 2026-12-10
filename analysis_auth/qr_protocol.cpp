#include "qr_protocol.h"
#include "../api_research/native/json_int64.h"
#include "../api_research/native/refresh_core.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <memory>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
namespace {
constexpr auto PollInterval = std::chrono::seconds(3);
void CheckCancel(ncm::QrCancelled const& cancelled) {
    if (cancelled && cancelled()) throw hresult_canceled();
}
void Fail() {
    throw hresult_error(E_FAIL, L"QR login response is incomplete or rejected");
}
struct QrStageError {
    int stage{};
    int httpStatus{};
    std::uint32_t rawCookies{};
    bool encrypted{};
    HRESULT hr{E_FAIL};
};
int BusinessCode(JsonObject const& body) {
    auto v = body.GetNamedValue(L"code", nullptr);
    if (!v) Fail();
    if (v.ValueType() == JsonValueType::Number) {
        auto code = v.GetNumber();
        if (!std::isfinite(code) || std::floor(code) != code || code < -99999 || code > 99999) Fail();
        return static_cast<int>(code);
    }
    if (v.ValueType() == JsonValueType::String) {
        auto text = std::wstring(v.GetString());
        std::size_t used{};
        try {
            auto code = std::stoi(text, &used);
            if (used == text.size() && code >= -99999 && code <= 99999) return code;
        } catch (...) {}
    }
    Fail();
    return 0;
}
void CheckHttp(ncm::QrResponse const& response) {
    if (response.httpStatus < 200 || response.httpStatus >= 300 || !response.body) Fail();
}
bool HasUserCookie(std::wstring const& cookie) {
    if (cookie.empty()) return false;
    auto pairs = ncm::ParseCookieHeader(cookie);
    auto found = pairs.find(L"MUSIC_U");
    return found != pairs.end() && !found->second.empty();
}
std::size_t FindUnquotedSemicolon(std::wstring_view line) noexcept {
    bool quoted = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line[i] == L'"')
            quoted = !quoted;
        else if (line[i] == L';' && !quoted)
            return i;
    }
    return std::wstring_view::npos;
}
std::vector<std::wstring> SafeSplitSetCookieHeader(std::wstring const& raw) {
    try {
        return ncm::SplitSetCookieHeader(raw);
    } catch (...) {
        // Fallback splitter if a non-essential cookie has unbalanced quotes:
        // split at comma followed by <token>= (never matching Expires day-of-week).
        std::vector<std::wstring> out;
        auto isToken = [](wchar_t c) {
            return c > 32 && c < 127 && std::wstring_view(L"()<>@,;:\\\"/[]?={} \t").find(c) == std::wstring_view::npos;
        };
        std::size_t start = 0;
        for (std::size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] != L',') continue;
            auto next = i + 1;
            while (next < raw.size() && (raw[next] == L' ' || raw[next] == L'\t'))
                ++next;
            auto end = next;
            while (end < raw.size() && isToken(raw[end]))
                ++end;
            if (end > next && end < raw.size() && raw[end] == L'=') {
                auto seg = std::wstring_view(raw).substr(start, i - start);
                auto a = seg.find_first_not_of(L" \t");
                auto b = seg.find_last_not_of(L" \t");
                if (a != seg.npos) out.emplace_back(seg.substr(a, b - a + 1));
                start = next;
            }
        }
        if (start < raw.size()) {
            auto seg = std::wstring_view(raw).substr(start);
            auto a = seg.find_first_not_of(L" \t");
            auto b = seg.find_last_not_of(L" \t");
            if (a != seg.npos) out.emplace_back(seg.substr(a, b - a + 1));
        }
        return out;
    }
}
bool ApplyCookies(ncm::QrChallenge& c, std::vector<std::wstring> const& updates) {
    std::vector<std::wstring> validLines;
    validLines.reserve(updates.size());
    for (auto const& line : updates) {
        try {
            auto semi = FindUnquotedSemicolon(line);
            auto head = line.substr(0, semi);
            auto eq = head.find(L'=');
            if (eq == std::wstring::npos) continue;
            auto nameView = std::wstring_view(head).substr(0, eq);
            auto valView = std::wstring_view(head).substr(eq + 1);
            auto a = nameView.find_first_not_of(L" \t");
            auto b = nameView.find_last_not_of(L" \t");
            if (a == nameView.npos) continue;
            std::wstring name(nameView.substr(a, b - a + 1));
            auto va = valView.find_first_not_of(L" \t");
            auto vb = valView.find_last_not_of(L" \t");
            std::wstring val = va == valView.npos ? L"" : std::wstring(valView.substr(va, vb - va + 1));
            if (name == L"MUSIC_R_U") {
                if (!val.empty()) c.refreshGrantCookies.push_back(line);
                continue;
            }
            // Validate this individual Set-Cookie line without letting one unrelated
            // malformed telemetry cookie abort the entire 803 login.
            auto accepted = ncm::MergeSetCookies(L"", {line});
            validLines.push_back(line);
            if (!accepted.empty()) {
                auto pairs = ncm::ParseCookieHeader(accepted);
                if (!pairs.empty()) c.latestSetCookies.insert_or_assign(pairs.begin()->first, line);
            }
        } catch (...) {
            // Skip single malformed non-essential cookie record; MUSIC_U check below still enforces validity.
        }
    }
    if (!validLines.empty()) {
        c.cookieHeader = ncm::MergeSetCookies(c.cookieHeader, validLines);
    }
    auto current = ncm::ParseCookieHeader(c.cookieHeader);
    for (auto it = c.latestSetCookies.begin(); it != c.latestSetCookies.end();) {
        if (!current.contains(it->first))
            it = c.latestSetCookies.erase(it);
        else
            ++it;
    }
    return !validLines.empty() && HasUserCookie(ncm::MergeSetCookies(L"", validLines));
}
JsonObject DecodeQrBody(Windows::Storage::Streams::IBuffer const& buffer, bool& wasEncrypted) {
    wasEncrypted = false;
    if (!buffer || !buffer.Length()) throw hresult_invalid_argument(L"Empty QR response body");
    try {
        auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, buffer));
        return ncm::ParseJsonPreservingInt64(text);
    } catch (...) {}
    if ((buffer.Length() % 16u) != 0u) throw hresult_invalid_argument(L"Unparseable QR response body");
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
    auto plain = CryptographicEngine::Decrypt(key, buffer, nullptr);
    auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, plain));
    wasEncrypted = true;
    return ncm::ParseJsonPreservingInt64(text);
}
std::int64_t PositiveId(JsonObject const& object, wchar_t const* field) {
    auto digits = ncm::ExtractExactInt64String(object, field);
    if (digits.empty()) Fail();
    std::size_t used{};
    auto id = std::stoll(digits, &used);
    if (used != digits.size() || id <= 0) Fail();
    return id;
}
bool AllowedPath(std::wstring const& path) {
    if (path == L"/api/login/qrcode/unikey" || path == L"/api/login/qrcode/client/login" ||
        path == L"/api/nuser/account/get")
        return true;
    constexpr std::wstring_view prefix = L"/api/v1/user/bindings/";
    if (!path.starts_with(prefix) || path.size() == prefix.size()) return false;
    return std::all_of(path.begin() + prefix.size(), path.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}
hstring EncodeEapi(std::wstring const& path, JsonObject const& input, std::wstring const& cookie) {
    auto data = JsonObject::Parse(input.Stringify());
    JsonObject header;
    header.Insert(L"os", JsonValue::CreateStringValue(L"pc"));
    header.Insert(L"osver", JsonValue::CreateStringValue(L"Microsoft-Windows-10-Professional-build-19045-64bit"));
    header.Insert(L"appver", JsonValue::CreateStringValue(L"3.1.17.204416"));
    header.Insert(L"channel", JsonValue::CreateStringValue(L"netease"));
    for (auto const& [name, value] : ncm::ParseCookieHeader(cookie))
        header.Insert(hstring(name), JsonValue::CreateStringValue(hstring(value)));
    data.Insert(L"header", header);
    data.Insert(L"e_r", JsonValue::CreateBooleanValue(false));
    std::wstring serialized(data.Stringify());
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(md5.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(L"nobody" + path + L"use" + serialized + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
    auto plain = CryptographicBuffer::ConvertStringToBinary(
        hstring(path + L"-36cd479b6b5-" + serialized + L"-36cd479b6b5-" + std::wstring(digest)),
        BinaryStringEncoding::Utf8);
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
    return CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, plain, nullptr));
}
template <class T>
auto Wait(T const& operation, ncm::QrCancelled const& cancelled, std::chrono::steady_clock::time_point deadline) {
    struct Shared {
        handle event{CreateEventExW(nullptr, nullptr, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS)};
        std::atomic<AsyncStatus> status{AsyncStatus::Started};
    };
    auto shared = std::make_shared<Shared>();
    if (!shared->event) throw_last_error();
    // Attach Completed EXACTLY ONCE. Calling cppwinrt's wait_for() inside a
    // loop sets IAsyncInfo::Completed repeatedly, which fails with RO_E_CLOSED
    // (0x80000018) whenever an HTTP request takes longer than 100ms (e.g. QR 803).
    operation.Completed([shared](auto const&, AsyncStatus s) noexcept {
        shared->status.store(s, std::memory_order_release);
        SetEvent(shared->event.get());
    });
    while (WaitForSingleObjectEx(shared->event.get(), 100, FALSE) == WAIT_TIMEOUT) {
        if (cancelled && cancelled()) {
            operation.Cancel();
            throw hresult_canceled();
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            operation.Cancel();
            throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
        }
    }
    CheckCancel(cancelled);
    if (shared->status.load(std::memory_order_acquire) == AsyncStatus::Canceled) throw hresult_canceled();
    return operation.GetResults();
}
void Wipe(std::wstring& s) noexcept {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}
void ClearSecrets(ncm::QrChallenge& c) noexcept {
    Wipe(c.cookieHeader);
    for (auto& item : c.latestSetCookies)
        Wipe(item.second);
    c.latestSetCookies.clear();
    for (auto& item : c.refreshGrantCookies)
        Wipe(item);
    c.refreshGrantCookies.clear();
    Wipe(c.key);
    Wipe(c.url);
}
ncm::QrCheckResult Terminal(ncm::QrChallenge& c, int code, wchar_t const* message, bool polled = false,
                            int failStage = 0, int bizCode = 0, int httpStatus = 0, std::uint32_t rawCookies = 0,
                            bool encrypted = false, HRESULT hr = S_OK) {
    c.terminal = true;
    c.lastCode = code;
    ClearSecrets(c);
    return {code, {}, {}, message, 0, polled, {}, failStage, bizCode, httpStatus, rawCookies, encrypted, hr};
}
ncm::QrResponse Send(ncm::QrChallenge& c, std::wstring const& path, JsonObject const& data,
                     ncm::QrCancelled const& cancelled, bool* gotFreshMusicU = nullptr) {
    CheckCancel(cancelled);
    auto response = c.transport(path, data, c.cookieHeader, cancelled);
    CheckCancel(cancelled);
    CheckHttp(response);
    bool freshUser = ApplyCookies(c, response.setCookies);
    if (gotFreshMusicU) *gotFreshMusicU = freshUser;
    return response;
}
} // namespace
namespace ncm {
QrTransport MakeQrHttpsTransport() {
    HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    HttpClient client(filter);
    return [client](std::wstring const& path, JsonObject const& data, std::wstring const& cookie,
                    QrCancelled const& cancelled) -> QrResponse {
        CheckCancel(cancelled);
        if (!AllowedPath(path)) throw hresult_invalid_argument(L"Unexpected QR endpoint");
        auto fields = single_threaded_map<hstring, hstring>();
        fields.Insert(L"params", EncodeEapi(path, data, cookie));
        HttpRequestMessage request(HttpMethod::Post(), Uri(hstring(L"https://music.163.com/eapi/" + path.substr(5))));
        request.Content(HttpFormUrlEncodedContent(fields));
        request.Headers().TryAppendWithoutValidation(L"Accept-Encoding", L"gzip, deflate");
        request.Headers().TryAppendWithoutValidation(
            L"User-Agent", L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                           L"Chrome/131.0.0.0 Safari/537.36 NeteaseMusicUWPRebuild/3.1.0");
        if (!cookie.empty() && !request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie)))
            throw hresult_invalid_argument(L"QR cookie header rejected");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
        HttpResponseMessage response{nullptr};
        try {
            response =
                Wait(client.SendRequestAsync(request, HttpCompletionOption::ResponseContentRead), cancelled, deadline);
        } catch (hresult_canceled const&) {
            throw;
        } catch (hresult_error const& e) {
            if (e.code() == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) throw;
            throw QrStageError{21, 0, 0, false, e.code()};
        }
        int status = static_cast<int>(response.StatusCode());
        if (status < 200 || status >= 300) throw QrStageError{22, status, 0, false, E_FAIL};
        Windows::Storage::Streams::IBuffer bodyBuf{nullptr};
        try {
            bodyBuf = Wait(response.Content().ReadAsBufferAsync(), cancelled, deadline);
        } catch (hresult_canceled const&) {
            throw;
        } catch (hresult_error const& e) {
            if (e.code() == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) throw;
            throw QrStageError{23, status, 0, false, e.code()};
        }
        bool encrypted = false;
        JsonObject body{nullptr};
        try {
            body = DecodeQrBody(bodyBuf, encrypted);
        } catch (hresult_error const& e) {
            throw QrStageError{24, status, 0, encrypted, e.code()};
        } catch (...) {
            throw QrStageError{24, status, 0, encrypted, E_FAIL};
        }
        std::vector<std::wstring> setCookies;
        try {
            if (response.Headers().HasKey(L"Set-Cookie"))
                setCookies = SafeSplitSetCookieHeader(std::wstring(response.Headers().Lookup(L"Set-Cookie")));
        } catch (hresult_error const& e) {
            throw QrStageError{25, status, 0, encrypted, e.code()};
        }
        // EAPI QR login (803) issues MUSIC_U without __csrf. Perform a best-effort
        // stateless WEAPI account probe so any server-issued __csrf cookie is also
        // captured into the persisted login session, without ever failing QR login.
        if (path == L"/api/nuser/account/get" && !cookie.empty()) {
            try {
                auto pairs = ncm::ParseCookieHeader(cookie);
                if (pairs.contains(L"MUSIC_U") && !pairs.contains(L"__csrf")) {
                    auto webFields = single_threaded_map<hstring, hstring>();
                    webFields.Insert(L"params", L"MaMVG1Ioh0sTcTzX+ZwZbTpAilkxplpuCerJc7hzMHe0cXoMlUqerTaAjnk5UnZ6");
                    webFields.Insert(
                        L"encSecKey",
                        L"9cb88c0147cb3cff00fb0e8128bf02d76c9feee88437903cbbc8c5ad1f0f97d82fb70cb25216003591cd1038d7b67"
                        L"0c06bb4c49645d8e490e8960b7d4ccf55faeab4ae690e89070ee411e0a74098afb493c93f49dbc6d825e1a64ab345"
                        L"d19231e4d2d7e5c6702021fded4b25ee20e4c53ce47116ba3b200f94cc496efa862d31");
                    HttpRequestMessage webReq(HttpMethod::Post(),
                                              Uri(L"https://music.163.com/weapi/w/nuser/account/get"));
                    webReq.Content(HttpFormUrlEncodedContent(webFields));
                    webReq.Headers().Referer(Uri(L"https://music.163.com/"));
                    webReq.Headers().TryAppendWithoutValidation(L"Origin", L"https://music.163.com");
                    webReq.Headers().TryAppendWithoutValidation(
                        L"User-Agent", L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like "
                                       L"Gecko) Chrome/131.0.0.0 Safari/537.36 NeteaseMusicUWPRebuild/3.1.0");
                    webReq.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie));
                    auto webDeadline = (std::min)(deadline, std::chrono::steady_clock::now() + std::chrono::seconds(5));
                    auto webResp = Wait(client.SendRequestAsync(webReq, HttpCompletionOption::ResponseHeadersRead),
                                        cancelled, webDeadline);
                    if (webResp && webResp.Headers().HasKey(L"Set-Cookie")) {
                        for (auto& line :
                             SafeSplitSetCookieHeader(std::wstring(webResp.Headers().Lookup(L"Set-Cookie"))))
                            setCookies.push_back(std::move(line));
                    }
                }
            } catch (...) {}
        }
        return {status, body, std::move(setCookies), encrypted};
    };
}
QrChallenge BeginQrLogin() {
    return BeginQrLogin(MakeQrHttpsTransport());
}
QrChallenge BeginQrLogin(QrTransport transport, QrCancelled const& cancelled, QrClock now,
                         std::chrono::seconds lifetime) {
    if (!transport || lifetime <= std::chrono::seconds(0) || lifetime > std::chrono::seconds(300))
        throw hresult_invalid_argument(L"Invalid QR configuration");
    if (!now) now = [] { return std::chrono::steady_clock::now(); };
    QrChallenge c;
    c.transport = std::move(transport);
    c.now = std::move(now);
    auto start = c.now();
    c.expiresAt = start + lifetime;
    JsonObject data;
    data.Insert(L"type", JsonValue::CreateNumberValue(3));
    try {
        auto response = Send(c, L"/api/login/qrcode/unikey", data, cancelled);
        if (BusinessCode(response.body) != 200) Fail();
        auto key = std::wstring(response.body.GetNamedString(L"unikey", L""));
        if (key.empty() || key.size() > 1024 || !std::all_of(key.begin(), key.end(), [](wchar_t ch) {
                return (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z') || (ch >= L'0' && ch <= L'9') ||
                       ch == L'-' || ch == L'_';
            }))
            Fail();
        c.key = std::move(key);
        c.url = L"https://music.163.com/login?codekey=" + std::wstring(Uri::EscapeComponent(hstring(c.key)));
        c.nextPoll = c.now() + PollInterval;
        return c;
    } catch (...) {
        ClearSecrets(c);
        throw;
    }
}
void CancelQrLogin(QrChallenge& c) noexcept {
    c.terminal = true;
    c.lastCode = -1;
    ClearSecrets(c);
}
QrCheckResult CheckQrLogin(QrChallenge& c, QrCancelled const& cancelled) {
    bool polled = false;
    int stage = 1;
    int lastBiz = 0;
    int lastHttp = 0;
    std::uint32_t lastCookies = 0;
    bool lastEncrypted = false;
    try {
        CheckCancel(cancelled);
        if (c.terminal) return {c.lastCode == 803 ? -2 : c.lastCode, {}, {}, L"此二维码会话已经结束", 0, false};
        if (!c.now || !c.transport || c.key.empty()) Fail();
        auto now = c.now();
        if (now >= c.expiresAt) return Terminal(c, 800, L"二维码已过期，请重新生成");
        if (now < c.nextPoll) {
            auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(c.nextPoll - now).count();
            return {c.lastCode, {}, {}, L"等待扫码", static_cast<unsigned>(wait + 1), false};
        }
        c.nextPoll = now + PollInterval;
        JsonObject data;
        data.Insert(L"key", JsonValue::CreateStringValue(hstring(c.key)));
        data.Insert(L"type", JsonValue::CreateNumberValue(3));
        polled = true;
        stage = 20;
        bool gotFreshMusicU = false;
        auto response = Send(c, L"/api/login/qrcode/client/login", data, cancelled, &gotFreshMusicU);
        lastHttp = response.httpStatus;
        lastCookies = static_cast<std::uint32_t>(response.setCookies.size());
        lastEncrypted = response.bodyEncrypted;
        if (c.now() >= c.expiresAt) return Terminal(c, 800, L"二维码已过期，请重新生成", true);
        stage = 26;
        auto code = BusinessCode(response.body);
        lastBiz = code;
        if (code == 800) return Terminal(c, 800, L"二维码已失效，请重新生成", true);
        if (code == 801 || code == 802) {
            c.lastCode = code;
            return {code, {},  {}, code == 801 ? L"请使用网易云音乐手机应用扫码" : L"已扫码，请在手机上确认",
                    3000, true};
        }
        stage = 31;
        if (code != 803) Fail();
        stage = 32;
        if (!gotFreshMusicU) Fail();
        // An HTTP success or a QR code 803 alone is not sufficient to import a login.
        // Require a newly returned authenticated cookie, matching account/profile IDs,
        // and the real binding list needed by the original UWP handler.
        JsonObject empty;
        stage = 40;
        auto accountResponse = Send(c, L"/api/nuser/account/get", empty, cancelled);
        lastHttp = accountResponse.httpStatus;
        lastEncrypted = accountResponse.bodyEncrypted;
        stage = 41;
        lastBiz = BusinessCode(accountResponse.body);
        if (lastBiz != 200) Fail();
        stage = 42;
        auto account = accountResponse.body.GetNamedObject(L"account");
        auto profile = accountResponse.body.GetNamedObject(L"profile");
        auto uid = PositiveId(account, L"id");
        if (PositiveId(profile, L"userId") != uid || !HasUserCookie(c.cookieHeader)) Fail();
        stage = 50;
        auto bindingResponse = Send(c, L"/api/v1/user/bindings/" + std::to_wstring(uid), empty, cancelled);
        lastHttp = bindingResponse.httpStatus;
        lastEncrypted = bindingResponse.bodyEncrypted;
        stage = 51;
        lastBiz = BusinessCode(bindingResponse.body);
        if (lastBiz != 200) Fail();
        stage = 52;
        auto bindings = bindingResponse.body.GetNamedArray(L"bindings");
        for (auto const& value : bindings) {
            auto binding = value.GetObject();
            if (binding.HasKey(L"userId") && PositiveId(binding, L"userId") != uid) Fail();
        }
        CheckCancel(cancelled);
        if (c.now() >= c.expiresAt) return Terminal(c, 800, L"二维码会话已超时，请重新生成", true);
        if (!HasUserCookie(c.cookieHeader)) Fail();
        JsonObject legacy;
        legacy.Insert(L"callbackType", JsonValue::CreateStringValue(L"Login"));
        legacy.Insert(L"code", JsonValue::CreateNumberValue(200));
        legacy.Insert(L"account", account);
        legacy.Insert(L"profile", profile);
        legacy.Insert(L"bindings", bindings);
        QrCheckResult result{803, ncm::StringifyJsonPreservingInt64(legacy), {}, L"登录已确认", 0, true};
        for (auto const& [name, line] : c.latestSetCookies)
            result.setCookies.push_back(line);
        result.refreshGrantCookies = std::move(c.refreshGrantCookies);
        result.httpStatus = lastHttp;
        result.rawCookieCount = lastCookies;
        result.bodyEncrypted = lastEncrypted;
        c.terminal = true;
        c.lastCode = 803;
        ClearSecrets(c);
        return result;
    } catch (hresult_canceled const&) {
        return Terminal(c, -1, L"已取消二维码登录", polled);
    } catch (QrStageError const& e) {
        return Terminal(c, -2, L"登录响应解析失败，请重试", polled, e.stage, lastBiz, e.httpStatus, e.rawCookies,
                        e.encrypted, e.hr);
    } catch (hresult_error const& e) {
        auto timeout = e.code() == HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        return Terminal(c, timeout ? -3 : -2,
                        timeout ? L"登录请求超时，请重新生成二维码" : L"登录资料验证失败，请重新生成二维码", polled,
                        stage, lastBiz, lastHttp, lastCookies, lastEncrypted, e.code());
    } catch (...) {
        return Terminal(c, -2, L"二维码登录失败，请重新生成", polled, stage, lastBiz, lastHttp, lastCookies,
                        lastEncrypted, E_FAIL);
    }
}
} // namespace ncm
