// Local fixtures only. Every renewal and send is supplied by the test.
#include "expired_request.h"
#include "privilege_content.h"
#include <array>
#include <atomic>
#include <cstring>
#include <future>
#include <iostream>
#include <thread>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <winrt/Windows.Web.Http.Filters.h>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Web::Http;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Storage::Streams;

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 1;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
namespace {
void Check(bool ok) {
    if (!ok) throw std::runtime_error("Expired-read fixture failed");
}
auto Bytes(hstring const& s) {
    return CryptographicBuffer::ConvertStringToBinary(s, BinaryStringEncoding::Utf8);
}
constexpr wchar_t Host[] = L"https://music.163.com";
constexpr wchar_t Path[] = L"/eapi/song/like/get";
constexpr wchar_t Stored[] = L"__csrf=csrf-a; MUSIC_U=fixture-old; NMTID=keep";
constexpr wchar_t PriorId[] = L"00000000-0000-0000-0000-000000000001";

JsonObject FormData(bool stringHeader = false) {
    JsonObject header;
    header.Insert(L"MUSIC_U", JsonValue::CreateStringValue(L"fixture-old"));
    header.Insert(L"__csrf", JsonValue::CreateStringValue(L"csrf-a"));
    header.Insert(L"MUSIC_R_U", JsonValue::CreateStringValue(L"fixture-do-not-replay"));
    header.Insert(L"requestId", JsonValue::CreateStringValue(PriorId));
    header.Insert(L"os", JsonValue::CreateStringValue(L"uwp"));
    JsonObject data;
    data.Insert(L"uid", JsonValue::CreateNumberValue(123));
    data.Insert(L"e_r", JsonValue::CreateBooleanValue(true));
    if (stringHeader)
        data.Insert(L"header", JsonValue::CreateStringValue(header.Stringify()));
    else
        data.Insert(L"header", header);
    return data;
}

HttpRequestMessage Encoded(std::wstring const& path, JsonObject const& fields, bool badDigest = false) {
    auto data = fields.Stringify();
    auto signPath = L"/api/" + path.substr(6);
    auto text = L"nobody" + signPath + L"use" + std::wstring(data) + L"md5forencrypt";
    auto hash = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5()).HashData(Bytes(hstring(text)));
    auto digest = CryptographicBuffer::EncodeToHexString(hash);
    auto plain = signPath + L"-36cd479b6b5-" + std::wstring(data) + L"-36cd479b6b5-" +
                 (badDigest ? L"BAD" : std::wstring(digest));
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(Bytes(L"e82ckenh8dichen8"));
    auto enc =
        CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, Bytes(hstring(plain)), nullptr));
    HttpRequestMessage req(HttpMethod::Post(), Uri(std::wstring(Host) + path));
    HttpBufferContent body(Bytes(hstring(L"params=" + std::wstring(enc))));
    body.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    req.Content(body);
    return req;
}
HttpRequestMessage Request(std::wstring path = Path, bool stringHeader = false, bool badDigest = false) {
    auto req = Encoded(path, FormData(stringHeader), badDigest);
    req.Headers().TryAppendWithoutValidation(L"Cookie", L"MUSIC_U=fixture-old; MUSIC_R_U=fixture-do-not-replay");
    req.Headers().TryAppendWithoutValidation(L"User-Agent", L"LocalFixture/1");
    return req;
}

HttpResponseMessage Response(HttpRequestMessage const& req, int http, int code, bool encrypted = true) {
    HttpResponseMessage response(static_cast<HttpStatusCode>(http));
    response.RequestMessage(req);
    JsonObject body;
    body.Insert(L"code", JsonValue::CreateNumberValue(code));
    body.Insert(L"marker", JsonValue::CreateStringValue(code == 200 ? L"issuer-success" : L"issuer-failure"));
    response.Content(HttpBufferContent(ncm::EncodeEapiResponse(body, encrypted)));
    return response;
}

struct Harness {
    unsigned refresh{}, sends{};
    bool grant{true}, same{}, switched{}, badReplay{}, noNewCookie{}, afterRenew{}, afterSend{}, otherAuthority{};
    std::array<unsigned, 9> events{};
    ncm::ExpiryRecoveryCallbacks Callbacks() {
        return {
            [this](std::wstring const& old) { return !switched && old == L"fixture-old"; },
            [this](std::wstring const&) -> std::optional<ncm::ExpiredReadRenewal> {
                ++refresh;
                if (!grant) return {};
                if (afterRenew) switched = true;
                ncm::ExpiredReadRenewal renewal;
                renewal.storedBefore = otherAuthority ? L"MUSIC_U=someone-else" : Stored;
                auto rotated = same ? L"fixture-old" : L"fixture-new";
                renewal.acceptedSetCookies = {L"__csrf=csrf-b; Path=/; Secure"};
                if (!noNewCookie)
                    renewal.acceptedSetCookies.push_back(L"MUSIC_U=" + std::wstring(rotated) +
                                                         L"; Path=/; Secure; HttpOnly; Max-Age=3600");
                renewal.newCookieHeader = ncm::MergeSetCookies(ncm::NormalizeStoredCookieHeader(renewal.storedBefore),
                                                               renewal.acceptedSetCookies);
                return renewal;
            },
            [this](HttpRequestMessage const& replay) {
                ++sends;
                if (afterSend) switched = true;
                auto cookie = ncm::ParseCookieHeader(std::wstring(replay.Headers().Lookup(L"Cookie")));
                Check(cookie.at(L"MUSIC_U") == (same ? L"fixture-old" : L"fixture-new"));
                Check(cookie.at(L"__csrf") == L"csrf-b" && cookie.at(L"NMTID") == L"keep");
                Check(!cookie.contains(L"MUSIC_R_U"));
                auto form = std::wstring(replay.Content().ReadAsStringAsync().get());
                auto header = ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(form, L"/api/song/like/get"));
                Check(header.at(L"MUSIC_U") == cookie.at(L"MUSIC_U") && header.at(L"__csrf") == L"csrf-b");
                Check(header.at(L"os") == L"uwp" && !header.contains(L"MUSIC_R_U") &&
                      header.at(L"requestId") != PriorId);
                auto enc = CryptographicBuffer::DecodeFromHexString(hstring(form.substr(7)));
                auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
                auto plain = std::wstring(CryptographicBuffer::ConvertBinaryToString(
                    BinaryStringEncoding::Utf8,
                    CryptographicEngine::Decrypt(aes.CreateSymmetricKey(Bytes(L"e82ckenh8dichen8")), enc, nullptr)));
                Check(plain.find(L"\"uid\":123") != plain.npos && plain.find(L"\"e_r\":true") != plain.npos);
                auto response = Response(replay, 200, badReplay ? 301 : 200);
                response.Headers().TryAppendWithoutValidation(L"Set-Cookie", L"serverWins=1; Path=/");
                return response;
            },
            [this](ncm::ExpiryReadEvent e) { ++events[static_cast<unsigned>(e)]; }};
    }
};
void Preserved(HttpResponseMessage const& original, HttpResponseMessage const& returned, int code) {
    Check(get_abi(original) == get_abi(returned));
    bool encrypted{};
    auto body = ncm::DecodeEapiResponse(original.Content().ReadAsBufferAsync().get(), encrypted);
    Check(body.GetNamedNumber(L"code") == code);
}
void Happy(int http, bool encrypted, bool stringHeader, bool same) {
    Harness h;
    h.same = same;
    auto expired = Response(Request(Path, stringHeader), http, 301, encrypted);
    auto result = ncm::TryRecoverExpiredRead(expired, h.Callbacks());
    Check(get_abi(result) != get_abi(expired) && h.refresh == 1 && h.sends == 1);
    bool cipher{};
    auto body = ncm::DecodeEapiResponse(result.Content().ReadAsBufferAsync().get(), cipher);
    Check(cipher && body.GetNamedString(L"marker") == L"issuer-success");
    auto cookies =
        ncm::ParseCookieHeader(ncm::NormalizeStoredCookieHeader(std::wstring(result.Headers().Lookup(L"Set-Cookie"))));
    Check(cookies.at(L"NMTID") == L"keep" && cookies.at(L"__csrf") == L"csrf-b" && cookies.at(L"serverWins") == L"1");
    Check(cookies.at(L"MUSIC_U") == (same ? L"fixture-old" : L"fixture-new") && !cookies.contains(L"MUSIC_R_U"));
    Check(h.events[6] == 1 && h.events[7] == (same ? 0u : 1u));
    Preserved(expired, ncm::TryRecoverExpiredRead(expired, h.Callbacks()), 301);
    Check(h.refresh == 1 && h.sends == 1);
}
void Failures() {
    for (auto [http, code] :
         {std::pair{200, 200}, {200, 302}, {301, 301}, {302, 301}, {200, 403}, {200, 10004}, {403, 301}, {401, 403}}) {
        Harness h;
        auto response = Response(Request(), http, code);
        Preserved(response, ncm::TryRecoverExpiredRead(response, h.Callbacks()), code);
        Check(!h.refresh && !h.sends);
        Check(!response.RequestMessage().Properties().HasKey(L"Ncm.ExpiredReadAttempt"));
    }
    for (unsigned i = 0; i < 8; ++i) {
        Harness h;
        h.grant = i != 0;
        h.switched = i == 1;
        h.noNewCookie = i == 2;
        h.afterRenew = i == 3;
        h.otherAuthority = i == 4;
        h.badReplay = i == 5;
        h.afterSend = i == 6;
        auto original = Response(Request(Path, false, i == 7), 200, 301);
        Preserved(original, ncm::TryRecoverExpiredRead(original, h.Callbacks()), 301);
        Check(h.refresh == (i == 1 || i == 7 ? 0u : 1u));
        Check(h.sends == (i == 5 || i == 6 ? 1u : 0u));
    }
    for (auto p : {L"/eapi/song/like/change", L"/eapi/playlist/tracks", L"/eapi/login/token/refresh",
                   L"/eapi/song/like", L"/eapi/artist/sub", L"/eapi/user/setting/update", L"/eapi/v1/radio/like",
                   L"/eapi/v1/radio/trash/add", L"/eapi/msg/private/send", L"/eapi/batch"}) {
        Harness h;
        auto response = Response(Request(p), 200, 301);
        Preserved(response, ncm::TryRecoverExpiredRead(response, h.Callbacks()), 301);
        Check(!h.refresh && !h.sends);
    }
    for (auto p : {L"/eapi/subcount/v1", L"/eapi/v1/radio/get", L"/eapi/artist/sublist",
                   L"/eapi/v1/discovery/recommend/resource", L"/eapi/user/setting", L"/eapi/v3/song/detail",
                   L"/eapi/song/lyric"}) {
        Check(ncm::IsRecoverableRead(Request(p)));
    }
    for (auto url :
         {L"http://music.163.com/eapi/song/like/get", L"https://music.163.com.evil.invalid/eapi/song/like/get",
          L"https://music.163.com:8443/eapi/song/like/get",
          L"https://music.163.com/eapi/song/like/get?token=fixture"}) {
        auto req = Request();
        req.RequestUri(Uri(url));
        Check(!ncm::IsRecoverableRead(req));
    }
    auto streamReq = Request();
    InMemoryRandomAccessStream rs;
    streamReq.Content(HttpStreamContent(rs.GetInputStreamAt(0)));
    Check(!ncm::IsRecoverableRead(streamReq));
}
void AlreadyCommittedBySibling() {
    auto hash = [](wchar_t const* text) {
        auto sha = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Sha256());
        return std::wstring(CryptographicBuffer::EncodeToHexString(sha.HashData(Bytes(text))));
    };
    for (unsigned variant = 0; variant < 4; ++variant) {
        auto orig = Response(Request(), 200, 301);
        auto successor = hash(L"fixture-new");
        auto source = hash(L"fixture-old");
        ncm::ExpiryRecoveryCallbacks cb;
        cb.coordinatedDelivery = true;
        cb.isCurrent = [](auto const& token) { return token == L"fixture-old"; };
        cb.renewWithGrant = [&](auto const&) -> std::optional<ncm::ExpiredReadRenewal> {
            return ncm::ExpiredReadRenewal{L"",
                                           L"MUSIC_U=fixture-new; __csrf=current-x; changed=after-commit",
                                           {},
                                           variant == 1 ? hash(L"other") : source,
                                           variant == 2   ? hash(L"third-account")
                                           : variant == 3 ? L""
                                                          : successor};
        };
        unsigned retried = 0;
        cb.replay = [&](HttpRequestMessage const& req) {
            ++retried;
            auto used = ncm::ParseCookieHeader(std::wstring(req.Headers().Lookup(L"Cookie")));
            Check(used.at(L"__csrf") == L"current-x" && used.at(L"changed") == L"after-commit");
            auto resp = Response(req, 200, 200);
            resp.Headers().TryAppendWithoutValidation(L"Set-Cookie", L"other=latest; Path=/");
            return resp;
        };
        auto actual = ncm::TryRecoverExpiredRead(orig, cb);
        if (variant == 0) {
            Check(retried == 1 && get_abi(actual) != get_abi(orig));
            Check(actual.Headers().Lookup(L"Set-Cookie") == L"other=latest; Path=/");
        } else {
            Check(retried == 0);
            Preserved(orig, actual, 301);
        }
    }
}
void StreamRetained() {
    Harness h;
    h.grant = false;
    auto resp = Response(Request(), 200, 301, false);
    auto bytes = resp.Content().ReadAsBufferAsync().get();
    InMemoryRandomAccessStream stream;
    stream.WriteAsync(bytes).get();
    stream.Seek(0);
    resp.Content(HttpStreamContent(stream.GetInputStreamAt(0)));
    resp.Content().Headers().ContentLength(bytes.Length());
    Preserved(resp, ncm::TryRecoverExpiredRead(resp, h.Callbacks()), 301);
    Check(h.refresh == 1 && !h.sends);
}
void ConcurrentSameRequest() {
    auto original = Response(Request(), 200, 301);
    std::promise<void> started, release;
    auto finish = release.get_future().share();
    std::atomic<unsigned> calls{};
    ncm::ExpiryRecoveryCallbacks callbacks;
    callbacks.isCurrent = [](auto const&) { return true; };
    callbacks.renewWithGrant = [&](auto const&) -> std::optional<ncm::ExpiredReadRenewal> {
        if (++calls == 1) started.set_value();
        finish.wait();
        return {};
    };
    auto thread = std::async(std::launch::async, [&] {
        init_apartment(apartment_type::multi_threaded);
        return ncm::TryRecoverExpiredRead(original, callbacks);
    });
    bool entered = started.get_future().wait_for(std::chrono::seconds(4)) == std::future_status::ready;
    if (!entered) {
        release.set_value();
        thread.get();
        Check(false);
    }
    auto repeated = ncm::TryRecoverExpiredRead(original, callbacks);
    release.set_value();
    auto first = thread.get();
    Check(calls == 1);
    Preserved(original, first, 301);
    Preserved(original, repeated, 301);
}

enum class FixtureGrant { Valid, Expired, Absent };
// The transport below is the only fake service in these three cases. Both
// the initial read and the replay go through the same issuer rules. The refresh
// response goes through production RefreshLogin/Set-Cookie selection and the
// production request re-signing and response delivery path.
void EndToEndWithIssuer(FixtureGrant grant) {
    const std::wstring expired = L"fixture-old", successor = L"fixture-server-issued";
    const std::wstring grantValue = L"fixture-eapi-path-grant";
    bool issued = false;
    unsigned refreshPosts = 0, readPosts = 0;
    auto remoteRead = [&](HttpRequestMessage const& request) {
        ++readPosts;
        auto form = std::wstring(request.Content().ReadAsStringAsync().get());
        auto header = ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(form, L"/api/song/like/get"));
        auto wire = ncm::ParseCookieHeader(std::wstring(request.Headers().Lookup(L"Cookie")));
        // Old access credentials have expired on this server. Referencing
        // the successor before the refresh endpoint issues it cannot work.
        const bool accessValid = issued && wire.at(L"MUSIC_U") == successor && header.at(L"MUSIC_U") == successor &&
                                 header.at(L"__csrf") == L"issuer-csrf";
        if (readPosts > 1) Check(!wire.contains(L"MUSIC_R_U") && !header.contains(L"MUSIC_R_U"));
        return Response(request, 200, accessValid ? 200 : 301);
    };
    ncm::ExpiryRecoveryCallbacks policy;
    policy.isCurrent = [&](std::wstring const& token) { return token == expired; };
    policy.renewWithGrant = [&](std::wstring const& token) -> std::optional<ncm::ExpiredReadRenewal> {
        if (token != expired || grant == FixtureGrant::Absent) return {};
        auto regular = ncm::NormalizeStoredCookieHeader(Stored);
        ncm::RefreshTransport issuer = [&](std::wstring const& ordinary) {
            ++refreshPosts;
            // Exactly the wire-cookie builder used by MakeRefreshHttpsTransport:
            // only a grant for this particular fixture's EAPI refresh URI.
            auto cookie = ncm::ParseCookieHeader(ncm::RefreshRequestCookieHeader(ordinary, L"MUSIC_R_U=" + grantValue));
            const bool allowed = grant == FixtureGrant::Valid && cookie.at(L"MUSIC_U") == expired &&
                                 cookie.at(L"MUSIC_R_U") == grantValue && !issued;
            ncm::RefreshResponse response{200, JsonObject{}, {}, ncm::RefreshRoute::Eapi, true};
            response.body.Insert(L"code", JsonValue::CreateNumberValue(allowed ? 200 : 301));
            if (allowed) {
                issued = true;
                response.setCookies = {
                    L"MUSIC_U=" + successor + L"; Domain=.music.163.com; Path=/; Secure; HttpOnly; Max-Age=7200",
                    L"__csrf=issuer-csrf; Domain=.music.163.com; Path=/; Secure",
                    L"MUSIC_R_U=fixture-next-grant; Domain=.music.163.com; Path=/eapi/login/token/refresh; Secure"};
            }
            return response;
        };
        auto result = JsonObject::Parse(hstring(ncm::RefreshLogin(regular, issuer)));
        if (!result.GetNamedBoolean(L"renewed", false)) return {};
        ncm::ExpiredReadRenewal update;
        update.storedBefore = Stored;
        update.newCookieHeader = std::wstring(result.GetNamedString(L"cookieHeader"));
        for (auto const& entry : result.GetNamedArray(L"setCookie"))
            update.acceptedSetCookies.emplace_back(entry.GetString());
        Check(update.acceptedSetCookies.size() == 2 && result.GetNamedArray(L"refreshCookieUpdates").Size() == 1);
        return update;
    };
    policy.replay = remoteRead;
    auto request = Request();
    request.Headers().Remove(L"Cookie");
    request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(Stored));
    auto original = remoteRead(request);
    bool cipher{};
    Check(ncm::DecodeEapiResponse(original.Content().ReadAsBufferAsync().get(), cipher).GetNamedNumber(L"code") == 301);
    auto final = ncm::TryRecoverExpiredRead(original, policy);
    auto finalCode = static_cast<int>(
        ncm::DecodeEapiResponse(final.Content().ReadAsBufferAsync().get(), cipher).GetNamedNumber(L"code"));
    const bool changed = get_abi(final) != get_abi(original);
    Check(finalCode == (grant == FixtureGrant::Valid ? 200 : 301));
    Check(refreshPosts == (grant == FixtureGrant::Absent ? 0u : 1u) &&
          readPosts == (grant == FixtureGrant::Valid ? 2u : 1u));
    Check(changed == (grant == FixtureGrant::Valid));
    if (changed) {
        auto cookies = ncm::ParseCookieHeader(
            ncm::NormalizeStoredCookieHeader(std::wstring(final.Headers().Lookup(L"Set-Cookie"))));
        Check(cookies.at(L"MUSIC_U") == successor && cookies.at(L"__csrf") == L"issuer-csrf" &&
              cookies.at(L"NMTID") == L"keep" && !cookies.contains(L"MUSIC_R_U"));
    }
    const char* label = grant == FixtureGrant::Valid     ? "expired_access_valid_grant"
                        : grant == FixtureGrant::Expired ? "expired_access_expired_grant"
                                                         : "expired_access_no_grant";
    std::cout << "{\"case\":\"" << label << "\",\"initialBusinessCode\":301,\"issuerRefreshCalls\":" << refreshPosts
              << ",\"readAttempts\":" << readPosts << ",\"actualFinalBusinessCode\":" << finalCode
              << ",\"changed\":" << (changed ? "true" : "false") << "}\n";
}

// An actual nonseekable WinRT stream. The response has no Content-Length,
// returns at most small fragments per ReadAsync, and records bytes consumed.
class Fragments : public implements<Fragments, IInputStream, IClosable> {
    std::vector<std::uint8_t> payload_;
    std::size_t position_{};
    unsigned chunk_;

  public:
    Fragments(std::vector<std::uint8_t> data, unsigned chunk) : payload_(std::move(data)), chunk_(chunk) {}
    auto consumed() const { return position_; }
    IAsyncOperationWithProgress<IBuffer, std::uint32_t> ReadAsync(IBuffer const& target, std::uint32_t count,
                                                                  InputStreamOptions) {
        auto len = static_cast<std::uint32_t>(std::min<std::size_t>({count, chunk_, payload_.size() - position_}));
        if (len) std::memcpy(target.data(), payload_.data() + position_, len);
        position_ += len;
        target.Length(len);
        co_return target;
    }
    void Close() {}
};
auto StreamResponse(HttpRequestMessage const& req, int status, IBuffer const& data, unsigned chunk) {
    HttpResponseMessage resp(static_cast<HttpStatusCode>(status));
    resp.RequestMessage(req);
    std::vector<std::uint8_t> raw;
    if (data.Length()) raw.assign(data.data(), data.data() + data.Length());
    auto fragments = make_self<Fragments>(std::move(raw), chunk);
    HttpStreamContent content(fragments.as<IInputStream>());
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/json"));
    resp.Content(content);
    std::uint64_t known = 0;
    Check(!content.Headers().ContentLength() && !content.TryComputeLength(known));
    return std::make_pair(resp, fragments);
}
void ChunkedResponses() {
    auto req = Request();
    JsonObject failure;
    failure.Insert(L"code", JsonValue::CreateNumberValue(301));
    auto smallBody = ncm::EncodeEapiResponse(failure, true);
    auto [err, smallStream] = StreamResponse(req, 200, smallBody, 5);
    std::cout << "chunked small stream prepared\n";
    Harness h;
    auto recovered = ncm::TryRecoverExpiredRead(err, h.Callbacks());
    Check(h.refresh == 1 && h.sends == 1 && get_abi(err) != get_abi(recovered) &&
          smallStream->consumed() == smallBody.Length());
    bool cipher{};
    Check(ncm::DecodeEapiResponse(err.Content().ReadAsBufferAsync().get(), cipher).GetNamedNumber(L"code") == 301 &&
          cipher);
    auto emptyReq = Request();
    auto [empty, emptyStream] = StreamResponse(emptyReq, 401, Buffer(1), 3);
    std::cout << "chunked empty stream prepared\n";
    Harness e;
    auto emptyRecovered = ncm::TryRecoverExpiredRead(empty, e.Callbacks());
    Check(e.refresh == 1 && e.sends == 1 && get_abi(empty) != get_abi(emptyRecovered));
    auto bigText = std::wstring(L"{\"code\":200,\"filler\":\"") + std::wstring(200000, L'Q') + L"\"}";
    auto big = Bytes(hstring(bigText));
    auto [large, source] = StreamResponse(Request(), 200, big, 777);
    std::cout << "chunked large stream prepared\n";
    Harness skipped;
    auto retained = ncm::TryRecoverExpiredRead(large, skipped.Callbacks());
    Check(!skipped.refresh && !skipped.sends && get_abi(large) == get_abi(retained));
    std::cout << "chunked inspected=" << source->consumed() << "\n";
    Check(source->consumed() == 65537 && retained.Content().Headers().ContentType() &&
          retained.Content().Headers().ContentType().MediaType() == L"application/json");
    auto reread = retained.Content().ReadAsBufferAsync().get();
    Check(reread.Length() == big.Length() && std::memcmp(reread.data(), big.data(), big.Length()) == 0);
    std::cout << "PASS unknown-length 301/empty 401 and 200 KB nonseekable response retained after 65537-byte peek\n";
}

int ProbeLoggedOut() {
    // Anonymous on purpose: this branch never receives account data, persisted
    // settings, a User-Agent from another client, or synthetic credentials.
    JsonObject data;
    data.Insert(L"header", JsonObject{});
    data.Insert(L"e_r", JsonValue::CreateBooleanValue(true));
    data.Insert(L"limit", JsonValue::CreateNumberValue(1));
    data.Insert(L"offset", JsonValue::CreateNumberValue(0));
    auto req = Encoded(L"/eapi/v1/cloud/get", data);
    Windows::Web::Http::Filters::HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(Windows::Web::Http::Filters::HttpCookieUsageBehavior::NoCookies);
    HttpClient client(filter);
    unsigned expired{}, refresh{}, replay{};
    auto op = client.SendRequestAsync(req, HttpCompletionOption::ResponseHeadersRead);
    if (op.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
        op.Cancel();
        return 2;
    }
    auto original = op.get();
    auto originalLength = original.Content().Headers().ContentLength();
    bool chunked = original.Headers().HasKey(L"Transfer-Encoding") &&
                   std::wstring(original.Headers().Lookup(L"Transfer-Encoding")).find(L"chunked") != std::wstring::npos;
    ncm::ExpiryRecoveryCallbacks callbacks;
    callbacks.isCurrent = [](auto const&) { return false; };
    callbacks.renewWithGrant = [&](auto const&) -> std::optional<ncm::ExpiredReadRenewal> {
        ++refresh;
        return {};
    };
    callbacks.replay = [&](auto const&) {
        ++replay;
        return HttpResponseMessage{nullptr};
    };
    callbacks.onEvent = [&](auto e) {
        if (e == ncm::ExpiryReadEvent::ExpiredResponse) ++expired;
    };
    auto retained = ncm::TryRecoverExpiredRead(original, callbacks);
    auto body = retained.Content().ReadAsBufferAsync().get();
    bool encrypted{};
    int code = static_cast<int>(ncm::DecodeEapiResponse(body, encrypted).GetNamedNumber(L"code", 0));
    std::cout << "anonymous http=" << static_cast<unsigned>(retained.StatusCode()) << " business=" << code
              << " chunked=" << chunked << " content_length_present=" << !!originalLength
              << " body_bytes=" << body.Length() << " detected=" << expired << " refreshes=" << refresh
              << " retries=" << replay << "\n";
    return code == 301 && get_abi(original) == get_abi(retained) && expired == 1 && !refresh && !replay ? 0 : 1;
}
} // namespace

int main(int argc, char** argv) {
    try {
        init_apartment(apartment_type::multi_threaded);
        if (argc == 2 && std::string_view(argv[1]) == "--probe-logged-out") return ProbeLoggedOut();
        Happy(200, true, false, false);
        Happy(401, false, true, false);
        Happy(200, false, true, true);
        Failures();
        StreamRetained();
        ConcurrentSameRequest();
        AlreadyCommittedBySibling();
        std::cout << "PASS bounded-length recovery cases\n";
        ChunkedResponses();
        EndToEndWithIssuer(FixtureGrant::Valid);
        EndToEndWithIssuer(FixtureGrant::Expired);
        EndToEndWithIssuer(FixtureGrant::Absent);
        std::cout << "PASS: expired access, valid grant, one read retry; changed/same issued token, CSRF, "
                     "real response and cookie writeback, refusal, epoch switch, no replay of mutations, "
                     "concurrency and preserved failure body. Offline fixtures only.\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT " << std::hex << static_cast<unsigned>(e.code()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
