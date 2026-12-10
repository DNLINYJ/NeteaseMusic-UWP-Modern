#include "web_refresh.h"
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

#pragma comment(lib, "bcrypt.lib")

namespace {
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using Windows::Data::Json::JsonObject;
using Windows::Data::Json::JsonValue;
using Windows::Storage::Streams::IBuffer;

constexpr wchar_t refreshUri[] = L"https://music.163.com/weapi/login/token/refresh";
constexpr wchar_t defaultWebUserAgent[] =
    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
constexpr wchar_t presetKey[] = L"0CoJUm6Qyw8W8jud";
constexpr wchar_t iv[] = L"0102030405060708";
constexpr wchar_t alphabet[] = L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// The website's public RSA key for this legacy wire format (exponent 65537).
// Reference: NeteaseCloudMusicApiEnhanced/api-enhanced, util/crypto.js (weapi).
constexpr wchar_t modulus[] = L"e0b509f6259df8642dbc35662901477df22677ec152b5ff68ace615bb7b72515"
                              L"2b3ab17a876aea8a5aa76d2e417629ec4ee341f56135fccf695280104e0312ec"
                              L"bda92557c93870114af6c9d05c4f7f0c3685b7a46bee255932575cce10b424d8"
                              L"13cfe4875d3e82047b97ddef52741d546b8e289dc6935b3ece0462db0a22b8e7";

IBuffer utf8(std::wstring_view text) {
    return CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
}

hstring encryptAes(std::wstring_view plaintext, std::wstring_view secret) {
    auto algorithm = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesCbcPkcs7());
    auto key = algorithm.CreateSymmetricKey(utf8(secret));
    auto cipher = CryptographicEngine::Encrypt(key, utf8(plaintext), utf8(iv));
    return CryptographicBuffer::EncodeToBase64String(cipher);
}

std::wstring randomSecret() {
    std::wstring secret;
    while (secret.size() < 16) {
        com_array<std::uint8_t> random;
        CryptographicBuffer::CopyToByteArray(CryptographicBuffer::GenerateRandom(24), random);
        for (auto byte : random) {
            if (byte >= 248) continue;
            secret.push_back(alphabet[byte % 62]);
            if (secret.size() == 16) break;
        }
    }
    return secret;
}

void checkCng(NTSTATUS status) {
    if (status < 0) throw hresult_error(HRESULT_FROM_NT(status));
}

struct RsaProvider {
    BCRYPT_ALG_HANDLE algorithm{};
    BCRYPT_KEY_HANDLE key{};
    RsaProvider() = default;
    RsaProvider(RsaProvider const&) = delete;
    RsaProvider& operator=(RsaProvider const&) = delete;
    ~RsaProvider() {
        if (key) BCryptDestroyKey(key);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
};

hstring wrapSecret(std::wstring_view secret) {
    RsaProvider rsa;
    checkCng(BCryptOpenAlgorithmProvider(&rsa.algorithm, BCRYPT_RSA_ALGORITHM, nullptr, 0));
    com_array<std::uint8_t> n;
    CryptographicBuffer::CopyToByteArray(CryptographicBuffer::DecodeFromHexString(modulus), n);
    constexpr std::array<std::uint8_t, 3> exponent{1, 0, 1};
    BCRYPT_RSAKEY_BLOB header{BCRYPT_RSAPUBLIC_MAGIC, 1024, 3, 128, 0, 0};
    if (n.size() != header.cbModulus || secret.size() != 16) throw hresult_invalid_argument();
    std::array<std::uint8_t, sizeof(header) + exponent.size() + 128> blob{};
    std::memcpy(blob.data(), &header, sizeof(header));
    std::copy(exponent.begin(), exponent.end(), blob.begin() + sizeof(header));
    std::copy(n.begin(), n.end(), blob.begin() + sizeof(header) + exponent.size());
    checkCng(BCryptImportKeyPair(rsa.algorithm, nullptr, BCRYPT_RSAPUBLIC_BLOB, &rsa.key, blob.data(),
                                 static_cast<ULONG>(blob.size()), 0));
    std::array<std::uint8_t, 128> input{}, encrypted{};
    std::transform(secret.rbegin(), secret.rend(), input.end() - secret.size(),
                   [](wchar_t ch) { return static_cast<std::uint8_t>(ch); });
    ULONG written{};
    checkCng(BCryptEncrypt(rsa.key, input.data(), static_cast<ULONG>(input.size()), nullptr, nullptr, 0,
                           encrypted.data(), static_cast<ULONG>(encrypted.size()), &written, BCRYPT_PAD_NONE));
    if (written != encrypted.size()) throw hresult_error(E_FAIL);
    return CryptographicBuffer::EncodeToHexString(CryptographicBuffer::CreateFromByteArray(encrypted));
}

auto encryptJson(std::wstring_view json, std::wstring_view secret) {
    auto fields = single_threaded_map<hstring, hstring>();
    fields.Insert(L"params", encryptAes(encryptAes(json, presetKey), secret));
    fields.Insert(L"encSecKey", wrapSecret(secret));
    return fields;
}

auto encryptFields(JsonObject const& body, std::wstring_view secret) {
    return encryptJson(body.Stringify(), secret);
}

auto formFields(std::wstring_view csrf, std::wstring_view secret) {
    JsonObject body;
    // The desktop website posts an empty business object. Its request wrapper
    // inserts the CSRF token into this object before the two encryption passes.
    body.Insert(L"csrf_token", JsonValue::CreateStringValue(hstring(csrf)));
    return encryptFields(body, secret);
}

template <typename Operation> auto awaitResult(Operation const& operation) {
    if (operation.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
        operation.Cancel();
        throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    }
    return operation.get();
}
HttpClient MusicWebClient() {
    HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    return HttpClient(filter);
}
auto SendForm(HttpClient const& client, Uri const& uri,
              Windows::Foundation::Collections::IMap<hstring, hstring> const& fields, std::wstring const& cookie,
              std::wstring const& userAgent) {
    if (userAgent.find_first_of(L"\r\n") != userAgent.npos) throw hresult_invalid_argument();
    HttpRequestMessage request(HttpMethod::Post(), uri);
    request.Content(HttpFormUrlEncodedContent(fields));
    request.Headers().Referer(Uri(L"https://music.163.com/"));
    request.Headers().TryAppendWithoutValidation(L"Origin", L"https://music.163.com");
    if (!cookie.empty() && !request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie)))
        throw hresult_invalid_argument(L"Cookie header rejected");
    auto const& effectiveAgent =
        userAgent.empty() ? std::wstring_view(defaultWebUserAgent) : std::wstring_view(userAgent);
    if (!request.Headers().TryAppendWithoutValidation(L"User-Agent", hstring(effectiveAgent)))
        throw hresult_invalid_argument(L"Original User-Agent rejected");
    auto response = awaitResult(client.SendRequestAsync(request, HttpCompletionOption::ResponseContentRead));
    response.EnsureSuccessStatusCode();
    return response;
}
} // namespace

namespace ncm {
HttpFormUrlEncodedContent MakeCommentWebContent(JsonObject const& fields) {
    return HttpFormUrlEncodedContent(encryptFields(fields, randomSecret()));
}

HttpFormUrlEncodedContent MakeCommentWebContentFromJson(std::wstring_view json) {
    return HttpFormUrlEncodedContent(encryptJson(json, randomSecret()));
}

std::wstring WebRefreshCookieHeader(std::wstring const& regularCookies, std::wstring const& refreshOnlyCookie) {
    auto wire = RefreshRequestCookieHeader(regularCookies, refreshOnlyCookie);
    auto pairs = ParseCookieHeader(wire);
    for (auto key : {L"os", L"osver", L"appver", L"deviceId", L"requestId", L"channel", L"buildver", L"resolution",
                     L"mobilename", L"versioncode", L"clientSign", L"brand", L"mode"}) {
        pairs.erase(key);
    }
    // NetEase's /weapi/login/token/refresh returns bizCode 400 when os=pc is omitted or os=uwp is sent.
    pairs.insert_or_assign(L"os", L"pc");
    std::wstring result;
    for (auto const& [name, value] : pairs) {
        if (!result.empty()) result += L"; ";
        result += name + L"=" + value;
    }
    return result;
}

RefreshTransport MakeWebRefreshTransport(std::wstring userAgent, std::wstring refreshOnlyCookie) {
    auto client = MusicWebClient();
    return [client, userAgent = std::move(userAgent),
            grant = std::move(refreshOnlyCookie)](std::wstring const& regularCookies) {
        auto cookie = WebRefreshCookieHeader(regularCookies, grant);
        auto pairs = ParseCookieHeader(regularCookies);
        auto csrf = pairs.find(L"__csrf");
        auto csrfValue = csrf == pairs.end() ? std::wstring_view{} : std::wstring_view(csrf->second);
        auto fields = formFields(csrfValue, randomSecret());
        std::wstring target = refreshUri;
        if (!csrfValue.empty()) target += L"?csrf_token=" + std::wstring(Uri::EscapeComponent(hstring(csrfValue)));
        auto response = SendForm(client, Uri(target), fields, cookie, userAgent);
        int status = static_cast<int>(response.StatusCode());
        if (status >= 300) throw hresult_error(E_FAIL, L"Unexpected refresh redirect");
        auto body = JsonObject::Parse(awaitResult(response.Content().ReadAsStringAsync()));
        std::vector<std::wstring> updates;
        if (response.Headers().HasKey(L"Set-Cookie"))
            updates = SplitSetCookieHeader(std::wstring(response.Headers().Lookup(L"Set-Cookie")));
        return RefreshResponse{status, body, std::move(updates), RefreshRoute::Web, !grant.empty()};
    };
}

JsonObject PostCommentVerification(std::wstring const& path, JsonObject const& data, std::wstring const& cookieHeader,
                                   std::wstring const& userAgent) {
    // Verification is a separate user-triggered action. This transport has no
    // endpoint for sending a social write or submitting a challenge answer.
    const wchar_t* url;
    if (path == L"/api/frontrisk/verify/getqrcode")
        url = L"https://music.163.com/weapi/frontrisk/verify/getqrcode";
    else if (path == L"/api/frontrisk/verify/qrcodestatus")
        url = L"https://music.163.com/weapi/frontrisk/verify/qrcodestatus";
    else
        throw hresult_invalid_argument(L"Unknown verification endpoint");
    auto cookie = RefreshRequestCookieHeader(cookieHeader, {});
    auto session = ParseCookieHeader(cookie);
    if (session[L"MUSIC_U"].empty() || session[L"__csrf"].empty())
        throw hresult_access_denied(L"Authenticated verification session required");
    auto body = JsonObject::Parse(data.Stringify());
    body.Insert(L"csrf_token", JsonValue::CreateStringValue(hstring(session[L"__csrf"])));
    auto response = SendForm(MusicWebClient(), Uri(url), encryptFields(body, randomSecret()), cookie, userAgent);
    auto text = awaitResult(response.Content().ReadAsStringAsync());
    if (text.size() > 64 * 1024) throw hresult_invalid_argument(L"Unexpected verification response size");
    return JsonObject::Parse(text);
}

std::wstring PostDailyHistoryWeapi(std::wstring const& path, JsonObject const& data, std::wstring const& cookieHeader,
                                   std::wstring const& userAgent) {
    const wchar_t* url = nullptr;
    if (path == L"/api/discovery/recommend/songs/history/recent")
        url = L"https://music.163.com/weapi/discovery/recommend/songs/history/recent";
    else if (path == L"/api/discovery/recommend/songs/history/detail")
        url = L"https://music.163.com/weapi/discovery/recommend/songs/history/detail";
    else
        throw hresult_invalid_argument(L"Unknown daily history endpoint");
    auto cookie = WebRefreshCookieHeader(cookieHeader, {});
    auto session = ParseCookieHeader(cookie);
    auto userIt = session.find(L"MUSIC_U");
    if (userIt == session.end() || userIt->second.empty())
        throw hresult_access_denied(L"Authenticated session required for daily history");
    std::wstring csrf;
    if (auto csrfIt = session.find(L"__csrf"); csrfIt != session.end()) csrf = csrfIt->second;
    auto body = data ? JsonObject::Parse(data.Stringify()) : JsonObject{};
    body.Insert(L"csrf_token", JsonValue::CreateStringValue(hstring(csrf)));
    std::wstring target = url;
    if (!csrf.empty()) target += L"?csrf_token=" + std::wstring(Uri::EscapeComponent(hstring(csrf)));
    auto response = SendForm(MusicWebClient(), Uri(target), encryptFields(body, randomSecret()), cookie, userAgent);
    int status = static_cast<int>(response.StatusCode());
    if (status >= 300) throw hresult_error(E_FAIL, L"Unexpected daily history redirect");
    auto text = std::wstring(awaitResult(response.Content().ReadAsStringAsync()));
    if (text.size() > 4 * 1024 * 1024) throw hresult_invalid_argument(L"Unexpected daily history response size");
    return text;
}
} // namespace ncm
