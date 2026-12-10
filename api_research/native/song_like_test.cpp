// Offline WinRT IHttpFilter transport regression suite for song_like_http.
// Exercises NcmSendWithRecovery end-to-end without any network access or real secrets.
#define MakeCommentWebContent ProductionMakeCommentWebContent
#define MakeCommentWebContentFromJson ProductionMakeCommentWebContentFromJson
#include "web_refresh.cpp"
#undef MakeCommentWebContent
#undef MakeCommentWebContentFromJson
#include "song_like_http.h"
#include "comment_verify_gate.h"
#include "comment_verify_ui.h"
#include "expiry_dispatch.h"
#include "refresh_core.h"
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <string>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using SendOp = IAsyncOperationWithProgress<HttpResponseMessage, HttpProgress>;
using SendFn = HRESULT(__stdcall*)(void*, void*, void**);
extern "C" HRESULT __stdcall NcmSendWithRecovery(void*, void*, void**, SendFn) noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmExpiryCounters[16]{};

namespace {
constexpr wchar_t fixtureUser[] = L"fixture-song-user";
constexpr wchar_t fixtureCsrf[] = L"fixture-csrf-abc123";
std::atomic<unsigned> renewalCount{}, offerCount{}, verifyPostCount{};
unsigned weapiEncodeCount{};
std::wstring lastWeapiPlain;

void Require(bool ok, char const* label) {
    if (!ok) throw std::runtime_error(label);
}

std::wstring MakeEapiForm(std::wstring const& apiPath, std::wstring const& json) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(md5.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(L"nobody" + apiPath + L"use" + json + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
    auto plain = CryptographicBuffer::ConvertStringToBinary(
        hstring(apiPath + L"-36cd479b6b5-" + json + L"-36cd479b6b5-" + std::wstring(digest)),
        BinaryStringEncoding::Utf8);
    auto alg = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = alg.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
    auto hex = CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, plain, nullptr));
    return L"params=" + std::wstring(hex);
}
} // namespace

namespace ncm {
HttpFormUrlEncodedContent MakeCommentWebContent(JsonObject const& body) {
    ++weapiEncodeCount;
    lastWeapiPlain = std::wstring(body.Stringify());
    return ProductionMakeCommentWebContent(body);
}
HttpFormUrlEncodedContent MakeCommentWebContentFromJson(std::wstring_view json) {
    ++weapiEncodeCount;
    lastWeapiPlain = std::wstring(json);
    return ProductionMakeCommentWebContentFromJson(json);
}
} // namespace ncm

namespace {
struct CaptureServer : implements<CaptureServer, IHttpFilter> {
    std::wstring nextResponseBody{L"{\"code\":200,\"playlistId\":123456}"};
    HttpStatusCode nextStatus{HttpStatusCode::Ok};
    std::wstring capturedUri, capturedCookie, capturedUa, capturedReferer, capturedOrigin, capturedBody;
    unsigned sends{};

    SendOp SendRequestAsync(HttpRequestMessage request) {
        ++sends;
        capturedUri = std::wstring(request.RequestUri().AbsoluteUri());
        auto h = request.Headers();
        capturedCookie = h.HasKey(L"Cookie") ? std::wstring(h.Lookup(L"Cookie")) : L"";
        capturedUa = h.HasKey(L"User-Agent") ? std::wstring(h.Lookup(L"User-Agent")) : L"";
        capturedReferer = h.HasKey(L"Referer") ? std::wstring(h.Lookup(L"Referer")) : L"";
        capturedOrigin = h.HasKey(L"Origin") ? std::wstring(h.Lookup(L"Origin")) : L"";
        capturedBody = std::wstring(request.Content().ReadAsStringAsync().get());
        HttpResponseMessage reply(nextStatus);
        reply.RequestMessage(request);
        reply.Content(HttpStringContent(hstring(nextResponseBody)));
        co_return reply;
    }
};

HttpResponseMessage Dispatch(com_ptr<CaptureServer> const& server, std::wstring const& uriStr, std::wstring const& form,
                             std::wstring const& cookie, std::wstring const& responseBody,
                             std::optional<std::wstring> ua = std::nullopt) {
    weapiEncodeCount = 0;
    lastWeapiPlain.clear();
    server->nextResponseBody = responseBody;
    server->nextStatus = HttpStatusCode::Ok;
    HttpRequestMessage source(HttpMethod::Post(), Uri(hstring(uriStr)));
    HttpBufferContent content(CryptographicBuffer::ConvertStringToBinary(hstring(form), BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    source.Content(content);
    if (!cookie.empty()) Require(source.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie)), "cookie");
    if (ua) Require(source.Headers().TryAppendWithoutValidation(L"User-Agent", hstring(*ua)), "ua");
    auto filter = server.as<IHttpFilter>();
    auto self = get_abi(filter);
    auto send = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
    auto before = server->sends;
    void* op{};
    check_hresult(NcmSendWithRecovery(self, get_abi(source), &op, send));
    Require(op != nullptr, "non-null op");
    auto response = SendOp{op, take_ownership_from_abi}.get();
    Require(server->sends == before + 1 && !renewalCount && !verifyPostCount, "single send no side effect");
    // Verify caller's source HttpRequestMessage remained immutable.
    Require(source.RequestUri().AbsoluteUri() == hstring(uriStr), "source uri mutated");
    Require(source.Content().ReadAsStringAsync().get() == hstring(form), "source content mutated");
    return response;
}
} // namespace

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 11;
}
extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept {
    return 11;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
namespace ncm {
void MarkNativeLoginRequest(HttpRequestMessage const&, std::uint64_t) noexcept {
}
std::wstring CaptureExpirySession(std::uint64_t epoch) {
    return epoch == 11 ? L"local-session" : L"";
}
bool SameExpirySession(std::wstring const& id, std::uint64_t epoch, std::wstring const& token) {
    return id == L"local-session" && epoch == 11 && token == fixtureUser;
}
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const&, std::uint64_t, std::wstring const&) {
    ++renewalCount;
    return {};
}
bool MarkExpiryDelivery(std::wstring const&, std::uint64_t, HttpResponseMessage const&) {
    return false;
}
void OfferCommentVerification(CommentChallenge, std::function<bool()>, CommentVerificationPost) noexcept {
    ++offerCount;
}
JsonObject SendBoundCommentVerification(std::wstring const&, std::uint64_t, std::wstring const&, JsonObject const&,
                                        std::wstring const&) {
    ++verifyPostCount;
    return {};
}
} // namespace ncm

int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        auto server = make_self<CaptureServer>();
        const std::wstring uwpCookie =
            L"MUSIC_U=fixture-song-user; __csrf=fixture-csrf-abc123; NMTID=keep-me; "
            L"os=uwp; osver=10.0.26100; appver=3.1.0; deviceId=dev123; requestId=req1; channel=netease";

        // 1. SongLike (>2^31 trackId 3447540664) -> clean WEAPI + stripped UWP cookies + 200 OK
        {
            auto form = MakeEapiForm(L"/api/song/like",
                                     L"{\"trackId\":3447540664,\"userid\":0,\"like\":true,\"time\":0,\"e_r\":\"false\","
                                     L"\"header\":\"{\\\"os\\\":\\\"uwp\\\",\\\"appver\\\":\\\"3.1.0\\\",\\\"MUSIC_"
                                     L"U\\\":\\\"fixture-song-user\\\"}\"}");
            auto resp = Dispatch(server, L"https://music.163.com/eapi/song/like", form, uwpCookie,
                                 L"{\"songs\":[],\"playlistId\":999,\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/weapi/song/like", "song/like uri");
            Require(server->capturedCookie == L"MUSIC_U=fixture-song-user; __csrf=fixture-csrf-abc123; NMTID=keep-me",
                    "stripped uwp cookies");
            Require(server->capturedUa == L"NeteaseMusicUWPRebuild/3.1.0", "fallback ua");
            Require(server->capturedReferer == L"https://music.163.com/", "referer");
            Require(server->capturedOrigin == L"https://music.163.com", "origin");
            Require(weapiEncodeCount == 1, "weapi encoded");
            Require(lastWeapiPlain.find(L"\"trackId\":3447540664") != std::wstring::npos, "exact trackId");
            Require(lastWeapiPlain.find(L"\"like\":true") != std::wstring::npos, "like true");
            Require(lastWeapiPlain.find(L"\"csrf_token\":\"fixture-csrf-abc123\"") != std::wstring::npos, "csrf bound");
            Require(lastWeapiPlain.find(L"\"header\"") == std::wstring::npos &&
                        lastWeapiPlain.find(L"\"e_r\"") == std::wstring::npos,
                    "eapi envelope removed");
            Require(server->capturedBody.find(L"params=") != std::wstring::npos &&
                        server->capturedBody.find(L"encSecKey=") != std::wstring::npos,
                    "weapi form");
            Require(resp.Content().ReadAsStringAsync().get() == L"{\"songs\":[],\"playlistId\":999,\"code\":200}",
                    "200 body untouched");
            Require(NcmSongWriteResults[0] == 1 && NcmSongWriteResults[1] == 200 && NcmSongWriteResults[2] == 200 &&
                        NcmSongWriteResults[4] == 0,
                    "song/like counters");
            Require(NcmSongWriteWireProtocol[0] == 2 && NcmSongWritePrepResult[0] == 6, "protocol & prep");
        }

        // 2. SongLike >2^53 trackId & 502 already-liked treated as non-failure
        {
            auto form =
                MakeEapiForm(L"/api/song/like",
                             L"{\"trackId\":9007199254740993,\"userid\":0,\"like\":true,\"time\":0,\"e_r\":\"false\","
                             L"\"header\":{\"MUSIC_U\":\"fixture-song-user\",\"os\":\"uwp\",\"appver\":\"3.1.0\"}}");
            auto resp = Dispatch(server, L"https://music.163.com/eapi/song/like", form, uwpCookie,
                                 L"{\"code\":502,\"message\":\"already liked\"}");
            Require(lastWeapiPlain.find(L"\"trackId\":9007199254740993") != std::wstring::npos,
                    "64-bit precision preserved");
            Require(resp.Content().ReadAsStringAsync().get() == L"{\"code\":502,\"message\":\"already liked\"}",
                    "502 body untouched");
            Require(NcmSongWriteResults[0] == 2 && NcmSongWriteResults[2] == 502 && NcmSongWriteResults[4] == 0,
                    "502 not counted as failure");
        }

        // 3. SongLike server refusal (250 环境异常) -> code appended, EnvRisk classified, no bogus offer
        {
            auto beforeOffers = offerCount.load();
            auto form = MakeEapiForm(L"/api/song/like",
                                     L"{\"trackId\":3447540664,\"userid\":0,\"like\":true,\"time\":0,\"e_r\":\"false\","
                                     L"\"header\":\"{\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            auto resp = Dispatch(server, L"https://music.163.com/eapi/song/like", form, uwpCookie,
                                 L"{\"code\":250,\"message\":\"当前环境异常，已取消喜欢\"}");
            auto body = JsonObject::Parse(resp.Content().ReadAsStringAsync().get());
            Require(body.GetNamedString(L"message") == L"当前环境异常，已取消喜欢（服务端代码 250）",
                    "appended code 250");
            Require(NcmSongWriteResults[4] == 1 && NcmSongWriteErrorDetails[3] == 7 && NcmSongWriteErrorDetails[4] == 1,
                    "EnvRisk reason & adapted");
            Require(offerCount.load() == beforeOffers, "no offer without challenge");
        }

        // 4. SongLike server refusal with genuine verification challenge -> official offer dispatched
        {
            auto beforeOffers = offerCount.load();
            auto form = MakeEapiForm(L"/api/song/like",
                                     L"{\"trackId\":3447540664,\"userid\":0,\"like\":true,\"time\":0,\"e_r\":\"false\","
                                     L"\"header\":\"{\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            auto resp =
                Dispatch(server, L"https://music.163.com/eapi/song/like", form, uwpCookie,
                         L"{\"code\":-462,\"msg\":\"请完成安全验证\",\"data\":{\"verifyId\":\"1001\",\"verifyType\":"
                         L"\"10\",\"verifyToken\":\"tok_xyz\",\"params\":{\"event_id\":\"ev1\",\"sign\":\"sig1\"}}}");
            auto body = JsonObject::Parse(resp.Content().ReadAsStringAsync().get());
            Require(body.GetNamedString(L"message") == L"请完成安全验证（服务端代码 -462）",
                    "msg copied to message with code");
            Require(offerCount.load() == beforeOffers + 1, "verification offer dispatched");
        }

        // 5. RadioLike -> clean WEAPI
        {
            auto form = MakeEapiForm(
                L"/api/v1/radio/like",
                L"{\"trackId\":3447540664,\"like\":\"true\",\"time\":12,\"alg\":\"itembased\",\"e_r\":\"false\","
                L"\"header\":\"{\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            auto resp =
                Dispatch(server, L"https://music.163.com/eapi/v1/radio/like", form, uwpCookie, L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/weapi/v1/radio/like", "radio/like uri");
            Require(lastWeapiPlain.find(L"\"alg\":\"itembased\"") != std::wstring::npos, "radio alg kept");
            Require(NcmSongWriteResults[5] == 1 && NcmSongWriteWireProtocol[1] == 2, "radio stats");
        }

        // 6. PlaylistTracks -> clean WEAPI
        {
            auto form = MakeEapiForm(L"/api/playlist/manipulate/tracks",
                                     L"{\"op\":\"add\",\"pid\":555666,\"trackIds\":\"[3447540664]\",\"e_r\":\"false\","
                                     L"\"header\":\"{\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            auto resp = Dispatch(server, L"https://music.163.com/eapi/playlist/manipulate/tracks", form, uwpCookie,
                                 L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/weapi/playlist/manipulate/tracks",
                    "playlist tracks uri");
            Require(lastWeapiPlain.find(L"\"pid\":555666") != std::wstring::npos, "pid kept");
            Require(NcmSongWriteResults[10] == 1 && NcmSongWriteWireProtocol[2] == 2, "playlist stats");
        }

        // 7. QR/EAPI login session without __csrf converts cleanly with csrf_token="",
        //    while safety guards (mismatched MUSIC_U, inner __csrf with missing outer __csrf,
        //    e_r=true, guest MUSIC_A) are still NOT converted.
        {
            auto mismatchForm =
                MakeEapiForm(L"/api/song/like", L"{\"trackId\":3447540664,\"like\":true,\"e_r\":\"false\",\"header\":"
                                                L"\"{\\\"MUSIC_U\\\":\\\"other-user\\\"}\"}");
            Dispatch(server, L"https://music.163.com/eapi/song/like", mismatchForm, uwpCookie, L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/eapi/song/like" && weapiEncodeCount == 0,
                    "mismatch not converted");

            auto noCsrfCookie = L"MUSIC_U=fixture-song-user; os=uwp; appver=3.1.0";
            auto okForm =
                MakeEapiForm(L"/api/song/like", L"{\"trackId\":3447540664,\"like\":true,\"e_r\":\"false\",\"header\":"
                                                L"\"{\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            Dispatch(server, L"https://music.163.com/eapi/song/like", okForm, noCsrfCookie, L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/weapi/song/like" && weapiEncodeCount == 1,
                    "qr session without csrf converted");
            Require(server->capturedCookie == L"MUSIC_U=fixture-song-user", "qr session stripped uwp cookies");
            Require(lastWeapiPlain.find(L"\"csrf_token\":\"\"") != std::wstring::npos, "qr session empty csrf_token");

            auto innerCsrfOnlyForm = MakeEapiForm(
                L"/api/song/like", L"{\"trackId\":3447540664,\"like\":true,\"e_r\":\"false\",\"header\":\"{\\\"MUSIC_"
                                   L"U\\\":\\\"fixture-song-user\\\",\\\"__csrf\\\":\\\"stale-inner\\\"}\"}");
            Dispatch(server, L"https://music.163.com/eapi/song/like", innerCsrfOnlyForm, noCsrfCookie,
                     L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/eapi/song/like" && weapiEncodeCount == 0,
                    "inner csrf without outer csrf rejected");

            auto erTrueForm =
                MakeEapiForm(L"/api/song/like", L"{\"trackId\":3447540664,\"like\":true,\"e_r\":true,\"header\":\"{"
                                                L"\\\"MUSIC_U\\\":\\\"fixture-song-user\\\"}\"}");
            Dispatch(server, L"https://music.163.com/eapi/song/like", erTrueForm, uwpCookie, L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/eapi/song/like" && weapiEncodeCount == 0,
                    "e_r=true not converted");

            auto guestCookie = L"MUSIC_U=fixture-song-user; MUSIC_A=guest; __csrf=fixture-csrf-abc123";
            Dispatch(server, L"https://music.163.com/eapi/song/like", okForm, guestCookie, L"{\"code\":200}");
            Require(server->capturedUri == L"https://music.163.com/eapi/song/like" && weapiEncodeCount == 0,
                    "guest not converted");
        }

        std::cout << "PASS: song_like_test (song/like, 64-bit IDs, 502, refusal code/reason, verification offer, "
                     "radio/like, playlist tracks, safety guards).\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT " << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
    } catch (std::exception const& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
    }
    return 1;
}
