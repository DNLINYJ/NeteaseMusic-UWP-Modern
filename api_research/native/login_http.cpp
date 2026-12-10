#include "login_http.h"
#include "expired_request.h"
#include "json_int64.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include "web_refresh.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cwctype>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmLoginCounters[16]{};

namespace {
using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Storage::Streams;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;

constexpr wchar_t WantsEncryptedProperty[] = L"Ncm.Login.WantsEncrypted.v1";
constexpr wchar_t DesktopUserAgent[] =
    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    L"Chrome/131.0.0.0 Safari/537.36 NeteaseMusicUWPRebuild/3.1.0";

std::mutex smsMutex;
std::wstring pendingSmsPhone;
std::wstring pendingSmsCaptcha;

void WipeString(std::wstring& s) noexcept {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}

std::wstring Lower(std::wstring text) {
    for (auto& ch : text)
        ch = static_cast<wchar_t>(std::towlower(ch));
    return text;
}

std::wstring_view TrimView(std::wstring_view s) {
    auto first = s.find_first_not_of(L" \t");
    if (first == s.npos) return {};
    auto last = s.find_last_not_of(L" \t");
    return s.substr(first, last - first + 1);
}

std::wstring NormalizePhone(std::wstring_view raw) {
    std::wstring digits;
    for (wchar_t c : raw) {
        if (c >= L'0' && c <= L'9') digits.push_back(c);
    }
    if (digits.size() == 13 && digits.starts_with(L"86")) digits.erase(0, 2);
    return digits;
}

std::wstring ExtractNmtidCookie(HttpRequestMessage const& request) noexcept {
    try {
        auto headers = request.Headers();
        if (!headers.HasKey(L"Cookie")) return {};
        auto pairs = ncm::ParseCookieHeader(std::wstring(headers.Lookup(L"Cookie")));
        auto it = pairs.find(L"NMTID");
        if (it != pairs.end() && !it->second.empty()) return it->second;
    } catch (...) {}
    return {};
}

std::wstring BuildCleanLoginCookieHeader(std::wstring const& nmtid) {
    std::wstring out = L"os=pc; appver=3.1.17.204416";
    if (!nmtid.empty()) out += L"; NMTID=" + nmtid;
    return out;
}

JsonObject BuildCleanPcEapiHeader(std::wstring const& nmtid) {
    JsonObject header;
    header.Insert(L"os", JsonValue::CreateStringValue(L"pc"));
    header.Insert(L"osver", JsonValue::CreateStringValue(L"Microsoft-Windows-10-Professional-build-19045-64bit"));
    header.Insert(L"appver", JsonValue::CreateStringValue(L"3.1.17.204416"));
    header.Insert(L"channel", JsonValue::CreateStringValue(L"netease"));
    if (!nmtid.empty()) header.Insert(L"NMTID", JsonValue::CreateStringValue(hstring(nmtid)));
    auto nowMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    auto suffix = std::to_wstring(CryptographicBuffer::GenerateRandomNumber() % 10000u);
    if (suffix.size() < 4) suffix.insert(0, 4 - suffix.size(), L'0');
    header.Insert(L"requestId", JsonValue::CreateStringValue(hstring(std::to_wstring(nowMs) + L"_" + suffix)));
    return header;
}

std::wstring EncodeEapiParams(std::wstring const& route, std::wstring const& serializedJson) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(md5.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(L"nobody" + route + L"use" + serializedJson + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
    auto plain = CryptographicBuffer::ConvertStringToBinary(
        hstring(route + L"-36cd479b6b5-" + serializedJson + L"-36cd479b6b5-" + std::wstring(digest)),
        BinaryStringEncoding::Utf8);
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
    auto hex = std::wstring(CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, plain, nullptr)));
    for (auto& ch : hex)
        ch = static_cast<wchar_t>(std::towupper(ch));
    return hex;
}

HttpBufferContent MakeEapiFormContent(std::wstring const& route, JsonObject const& payload) {
    auto serialized = ncm::StringifyJsonPreservingInt64(payload);
    auto form = L"params=" + EncodeEapiParams(route, serialized);
    HttpBufferContent content(CryptographicBuffer::ConvertStringToBinary(hstring(form), BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    return content;
}

bool CopyCleanLoginHeaders(HttpRequestMessage const& source, HttpRequestMessage const& target,
                           std::wstring const& nmtid, bool addWebHeaders) {
    auto srcHeaders = source.Headers();
    auto dstHeaders = target.Headers();
    for (auto const& item : srcHeaders) {
        auto lower = Lower(std::wstring(item.Key()));
        if (lower == L"cookie" || lower == L"user-agent" || lower == L"host" || lower == L"referer" ||
            lower == L"origin")
            continue;
        if (!dstHeaders.TryAppendWithoutValidation(item.Key(), item.Value())) return false;
    }
    if (!dstHeaders.TryAppendWithoutValidation(L"Cookie", hstring(BuildCleanLoginCookieHeader(nmtid)))) return false;
    if (!dstHeaders.TryAppendWithoutValidation(L"User-Agent", DesktopUserAgent)) return false;
    if (addWebHeaders) {
        dstHeaders.Referer(Uri(L"https://music.163.com/"));
        if (!dstHeaders.TryAppendWithoutValidation(L"Origin", L"https://music.163.com")) return false;
    }
    for (auto const& prop : source.Properties())
        target.Properties().Insert(prop.Key(), prop.Value());
    return true;
}

std::optional<int> ReadBizCode(JsonObject const& body) {
    auto v = body.GetNamedValue(L"code", nullptr);
    if (!v) return std::nullopt;
    if (v.ValueType() == JsonValueType::Number) {
        auto n = v.GetNumber();
        if (!std::isfinite(n) || n != std::floor(n) || n < INT32_MIN || n > INT32_MAX) return std::nullopt;
        return static_cast<int>(n);
    }
    if (v.ValueType() == JsonValueType::String) {
        auto text = std::wstring(v.GetString());
        std::size_t used{};
        try {
            auto n = std::stoi(text, &used);
            if (used == text.size()) return n;
        } catch (...) {}
    }
    return std::nullopt;
}

std::wstring ReadJsonMessage(JsonObject const& body) {
    for (auto key : {L"message", L"msg"}) {
        auto v = body.GetNamedValue(key, nullptr);
        if (v && v.ValueType() == JsonValueType::String) {
            auto s = std::wstring(v.GetString());
            if (!s.empty()) return s;
        }
    }
    return {};
}

std::optional<std::wstring> ReadPendingSmsCaptchaFor(std::wstring const& phone) noexcept {
    std::lock_guard lock(smsMutex);
    if (pendingSmsPhone.empty() || pendingSmsCaptcha.empty()) return std::nullopt;
    if (NormalizePhone(phone) != pendingSmsPhone) return std::nullopt;
    return pendingSmsCaptcha;
}

void ReplaceRawResponseContent(HttpResponseMessage const& response, std::wstring_view rawJson, bool encrypted) {
    auto replacement = HttpBufferContent(ncm::EncodeEapiResponseRaw(rawJson, encrypted));
    auto dstHeaders = replacement.Headers();
    dstHeaders.Clear();
    if (response.Content()) {
        for (auto const& item : response.Content().Headers()) {
            auto name = Lower(std::wstring(item.Key()));
            if (name == L"content-length" || name == L"content-encoding" || name == L"content-md5" ||
                name == L"content-range" || name == L"digest" || name == L"content-digest" || name == L"repr-digest")
                continue;
            if (!dstHeaders.TryAppendWithoutValidation(item.Key(), item.Value())) throw hresult_error(E_FAIL);
        }
    }
    response.Content(replacement);
}
} // namespace

namespace ncm {
LoginOperation IdentifyLoginRequest(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || !request.Method() || request.Method().Method() != L"POST")
            return LoginOperation::None;
        auto uri = request.RequestUri();
        if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Port() != 443 ||
            !uri.UserName().empty() || !uri.Password().empty())
            return LoginOperation::None;
        auto path = uri.Path();
        if (path == L"/eapi/login" || path == L"/weapi/login") return LoginOperation::Email;
        if (path == L"/eapi/login/cellphone") return LoginOperation::Phone;
    } catch (...) {}
    return LoginOperation::None;
}

std::wstring CleanRedundantLoginSetCookieDeletions(std::wstring const& rawHeader) {
    auto records = SplitSetCookieHeader(rawHeader);
    if (records.size() <= 1) return rawHeader;
    std::set<std::wstring> liveNames;
    for (auto const& record : records) {
        auto merged = MergeSetCookies(L"", {record});
        if (merged.empty()) continue;
        auto pairs = ParseCookieHeader(merged);
        for (auto const& [name, val] : pairs) {
            if (!val.empty()) liveNames.insert(name);
        }
    }
    if (liveNames.empty()) return rawHeader;
    std::wstring out;
    bool removedAny = false;
    for (auto const& record : records) {
        auto semi = record.find(L';');
        auto head = record.substr(0, semi);
        auto eq = head.find(L'=');
        std::wstring name = eq == head.npos ? L"" : std::wstring(TrimView(std::wstring_view(head).substr(0, eq)));
        if (name != L"MUSIC_R_U" && liveNames.contains(name) && MergeSetCookies(L"", {record}).empty()) {
            removedAny = true;
            continue;
        }
        if (!out.empty()) out += L", ";
        out += record;
    }
    return removedAny ? out : rawHeader;
}

HttpRequestMessage PrepareLoginRequest(HttpRequestMessage const& request) noexcept {
    auto operation = IdentifyLoginRequest(request);
    if (operation == LoginOperation::None) return nullptr;
    try {
        auto uri = request.RequestUri();
        auto pathStr = std::wstring(uri.Path());
        if (!pathStr.starts_with(L"/eapi/") || !uri.Query().empty() || !uri.Fragment().empty()) return nullptr;
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return nullptr;
        std::uint64_t length{};
        if (!content.TryComputeLength(length) || !length || length > 128 * 1024) return nullptr;
        auto read = content.ReadAsStringAsync();
        if (read.Status() != AsyncStatus::Completed) return nullptr;
        auto form = std::wstring(read.GetResults());
        if (form.size() != length) return nullptr;

        auto internalPath = L"/api/" + pathStr.substr(6);
        auto wantsEncrypted = EapiFormWantsEncryptedResponse(form, internalPath).value_or(false);
        auto payload = ParseJsonPreservingInt64(DecodeEapiFormPayload(form, internalPath));
        auto nmtid = ExtractNmtidCookie(request);

        if (operation == LoginOperation::Email) {
            auto username = std::wstring(payload.GetNamedString(L"username", L""));
            auto password = std::wstring(payload.GetNamedString(L"password", L""));
            if (username.empty() || password.empty()) return nullptr;

            JsonObject webPayload;
            webPayload.Insert(L"username", JsonValue::CreateStringValue(hstring(username)));
            webPayload.Insert(L"password", JsonValue::CreateStringValue(hstring(password)));
            webPayload.Insert(L"rememberLogin", JsonValue::CreateStringValue(L"true"));
            webPayload.Insert(L"type", JsonValue::CreateStringValue(L"0"));
            webPayload.Insert(L"https", JsonValue::CreateStringValue(L"true"));
            webPayload.Insert(L"csrf_token", JsonValue::CreateStringValue(L""));

            HttpRequestMessage prepared(HttpMethod::Post(), Uri(L"https://music.163.com/weapi/login"));
            if (!CopyCleanLoginHeaders(request, prepared, nmtid, /*addWebHeaders=*/true)) return nullptr;
            prepared.Content(MakeCommentWebContentFromJson(StringifyJsonPreservingInt64(webPayload)));
            prepared.Properties().Insert(WantsEncryptedProperty, box_value(wantsEncrypted));
            ++NcmLoginCounters[0];
            return prepared;
        }

        if (operation == LoginOperation::Phone) {
            auto phone = std::wstring(payload.GetNamedString(L"phone", L""));
            auto password = std::wstring(payload.GetNamedString(L"password", L""));
            if (phone.empty()) return nullptr;
            auto countrycode = std::wstring(payload.GetNamedString(L"countrycode", L""));
            if (countrycode.empty()) countrycode = L"86";

            JsonObject cleanPayload;
            cleanPayload.Insert(L"phone", JsonValue::CreateStringValue(hstring(phone)));
            cleanPayload.Insert(L"countrycode", JsonValue::CreateStringValue(hstring(countrycode)));
            cleanPayload.Insert(L"rememberLogin", JsonValue::CreateStringValue(L"true"));

            auto smsCaptcha = ReadPendingSmsCaptchaFor(phone);
            if (smsCaptcha && !smsCaptcha->empty()) {
                cleanPayload.Insert(L"captcha", JsonValue::CreateStringValue(hstring(*smsCaptcha)));
                ++NcmLoginCounters[2];
            } else {
                if (password.empty()) return nullptr;
                cleanPayload.Insert(L"password", JsonValue::CreateStringValue(hstring(password)));
            }
            cleanPayload.Insert(L"header", BuildCleanPcEapiHeader(nmtid));
            cleanPayload.Insert(L"e_r", JsonValue::CreateBooleanValue(false));

            HttpRequestMessage prepared(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login/cellphone"));
            if (!CopyCleanLoginHeaders(request, prepared, nmtid, /*addWebHeaders=*/false)) return nullptr;
            prepared.Content(MakeEapiFormContent(L"/api/login/cellphone", cleanPayload));
            prepared.Properties().Insert(WantsEncryptedProperty, box_value(wantsEncrypted));
            ++NcmLoginCounters[1];
            return prepared;
        }
    } catch (...) {
        ++NcmLoginCounters[10];
    }
    return nullptr;
}

void ObserveLoginResponse(LoginOperation operation, HttpResponseMessage const& response,
                          HttpRequestMessage const& sourceRequest) noexcept {
    if (operation == LoginOperation::None || !response) return;
    ++NcmLoginCounters[3];
    try {
        NcmLoginCounters[4].store(static_cast<std::uint64_t>(response.StatusCode()), std::memory_order_relaxed);
        auto headers = response.Headers();
        if (headers.HasKey(L"Set-Cookie")) {
            auto raw = std::wstring(headers.Lookup(L"Set-Cookie"));
            auto cleaned = CleanRedundantLoginSetCookieDeletions(raw);
            if (cleaned != raw) {
                headers.Insert(L"Set-Cookie", hstring(cleaned));
                ++NcmLoginCounters[9];
            }
        }
        auto bytes = ReadBoundedBody(response, 512 * 1024);
        if (!bytes || !bytes->Length()) return;
        bool wasEncrypted{};
        auto rawJson = DecodeEapiResponseRaw(*bytes, wasEncrypted);
        auto parsed = ParseJsonPreservingInt64(rawJson);
        auto code = ReadBizCode(parsed);
        if (code) {
            NcmLoginCounters[5].store(static_cast<std::uint64_t>(static_cast<std::uint32_t>(*code)),
                                      std::memory_order_relaxed);
            if (*code == 200) {
                ++NcmLoginCounters[6];
                if (operation == LoginOperation::Phone) ClearPendingSmsLogin();
            }
        }
        bool wantsEncrypted = false;
        auto req = response.RequestMessage();
        if (!req) req = sourceRequest;
        if (req && req.Properties().HasKey(WantsEncryptedProperty)) {
            wantsEncrypted = unbox_value<bool>(req.Properties().Lookup(WantsEncryptedProperty));
        }
        if (wasEncrypted != wantsEncrypted) {
            ReplaceRawResponseContent(response, rawJson, wantsEncrypted);
        }
    } catch (...) {
        ++NcmLoginCounters[10];
    }
}

void SetPendingSmsLogin(std::wstring const& phone, std::wstring const& captcha) noexcept {
    try {
        std::lock_guard lock(smsMutex);
        WipeString(pendingSmsPhone);
        WipeString(pendingSmsCaptcha);
        auto normPhone = NormalizePhone(phone);
        std::wstring cleanCode;
        for (wchar_t c : captcha) {
            if (c >= L'0' && c <= L'9') cleanCode.push_back(c);
        }
        if (!normPhone.empty() && !cleanCode.empty()) {
            pendingSmsPhone = std::move(normPhone);
            pendingSmsCaptcha = std::move(cleanCode);
        }
    } catch (...) {}
}

void ClearPendingSmsLogin() noexcept {
    std::lock_guard lock(smsMutex);
    WipeString(pendingSmsPhone);
    WipeString(pendingSmsCaptcha);
}

bool HasPendingSmsLogin(std::wstring const& phone) noexcept {
    return ReadPendingSmsCaptchaFor(phone).has_value();
}

SmsSendResult SendSmsCaptchaSync(std::wstring const& phone, std::wstring const& ctcode) noexcept {
    ++NcmLoginCounters[7];
    SmsSendResult result{};
    try {
        auto cleanPhone = NormalizePhone(phone);
        if (cleanPhone.size() < 5 || cleanPhone.size() > 15) {
            result.message = L"请输入正确的手机号";
            return result;
        }
        std::wstring cleanCt;
        for (wchar_t c : ctcode) {
            if (c >= L'0' && c <= L'9') cleanCt.push_back(c);
        }
        if (cleanCt.empty()) cleanCt = L"86";

        HttpBaseProtocolFilter filter;
        filter.AllowAutoRedirect(false);
        filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
        filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
        filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
        HttpClient client(filter);

        JsonObject payload;
        payload.Insert(L"cellphone", JsonValue::CreateStringValue(hstring(cleanPhone)));
        payload.Insert(L"ctcode", JsonValue::CreateStringValue(hstring(cleanCt)));
        payload.Insert(L"header", BuildCleanPcEapiHeader(L""));
        payload.Insert(L"e_r", JsonValue::CreateBooleanValue(false));

        HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/sms/captcha/sent"));
        req.Content(MakeEapiFormContent(L"/api/sms/captcha/sent", payload));
        req.Headers().TryAppendWithoutValidation(L"User-Agent", DesktopUserAgent);
        req.Headers().TryAppendWithoutValidation(L"Cookie", L"os=pc; appver=3.1.17.204416");

        auto op = client.SendRequestAsync(req, HttpCompletionOption::ResponseContentRead);
        if (op.wait_for(std::chrono::seconds(15)) != AsyncStatus::Completed) {
            op.Cancel();
            result.message = L"发送验证码超时，请稍后重试";
            return result;
        }
        auto resp = op.GetResults();
        result.httpStatus = static_cast<int>(resp.StatusCode());
        auto readOp = resp.Content().ReadAsBufferAsync();
        if (readOp.wait_for(std::chrono::seconds(10)) != AsyncStatus::Completed) {
            readOp.Cancel();
            result.message = L"读取服务器响应超时";
            return result;
        }
        bool encrypted{};
        auto body = DecodeEapiResponse(readOp.GetResults(), encrypted);
        result.bizCode = ReadBizCode(body).value_or(-1);
        result.message = ReadJsonMessage(body);
        if (result.httpStatus >= 200 && result.httpStatus < 300 && result.bizCode == 200) {
            ++NcmLoginCounters[8];
            if (result.message.empty()) result.message = L"验证码已发送，请查收短信";
        } else if (result.message.empty()) {
            result.message = L"发送验证码失败（代码 " + std::to_wstring(result.bizCode) + L"）";
        }
    } catch (...) {
        ++NcmLoginCounters[10];
        if (result.message.empty()) result.message = L"发送验证码失败，请检查网络后重试";
    }
    return result;
}
} // namespace ncm
