// Compile the real encoder here and observe its synthetic input at the public
// boundary. The actual request still uses its random production encryption.
#define MakeCommentWebContent ProductionMakeCommentWebContent
#include "web_refresh.cpp"
#undef MakeCommentWebContent
#include "comment_verify_ui.h"
#include "expiry_dispatch.h"
#include <atomic>
#include <iostream>
#include <map>
#include <stdexcept>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using SendOp = IAsyncOperationWithProgress<HttpResponseMessage, HttpProgress>;
using SendFn = HRESULT(__stdcall*)(void*, void*, void**);
extern "C" HRESULT __stdcall NcmSendWithRecovery(void*, void*, void**, SendFn) noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmExpiryCounters[16]{};

namespace {
constexpr wchar_t fixtureUser[] = L"fixture-active";
constexpr wchar_t fixtureCsrf[] = L"0123456789abcdef0123456789abcdef";
constexpr wchar_t fixtureMedia[] = L"application/x-www-form-urlencoded";
constexpr wchar_t fixtureDenial[] = L"系统检测到您的设备存在安全风险";
std::atomic<unsigned> renewalCount{}, verificationCount{};
unsigned encodingCount{};
JsonObject encodedInput{nullptr};
hstring vectorParams, vectorKey;

void Require(bool ok, char const* label) {
    if (!ok) throw std::runtime_error(label);
}
} // namespace

namespace ncm {
HttpFormUrlEncodedContent MakeCommentWebContent(JsonObject const& body) {
    ++encodingCount;
    encodedInput = JsonObject::Parse(body.Stringify());
    auto fixed = encryptFields(body, L"abcdefghijklmnop");
    vectorParams = fixed.Lookup(L"params");
    vectorKey = fixed.Lookup(L"encSecKey");
    return ProductionMakeCommentWebContent(body);
}
} // namespace ncm

namespace {
struct CommentServer : implements<CommentServer, IHttpFilter> {
    JsonObject scenario{nullptr};
    std::wstring sentForm;
    unsigned sends{};
    std::map<std::wstring, bool> likedByComment;
    HttpResponseMessage reply{nullptr};

    SendOp SendRequestAsync(HttpRequestMessage request) {
        ++sends;
        auto expectedPath = scenario.GetNamedString(L"wirePath");
        Require(request.RequestUri().AbsoluteUri() == hstring(L"https://music.163.com" + std::wstring(expectedPath)),
                "expected URI at actual filter");
        Require(request.Method().Method() == L"POST", "POST method");
        Require(request.Headers().Lookup(L"Cookie") == scenario.GetNamedString(L"cookie"), "original cookie");
        auto expectedAgent = scenario.GetNamedString(L"expectedUserAgent");
        Require(request.Headers().Lookup(L"User-Agent") == expectedAgent, "expected user agent");
        auto parsedAgent = request.Headers().UserAgent();
        Require(parsedAgent.Size() == 1 && parsedAgent.GetAt(0).ToString() == expectedAgent,
                "user agent parses as one product");
        Require(request.Content().Headers().ContentType().MediaType() == fixtureMedia, "form media type");
        Require(request.Headers().Lookup(L"X-Fixture-Trace") == L"one-click", "unrelated header");
        sentForm = request.Content().ReadAsStringAsync().get();
        auto converted = scenario.GetNamedBoolean(L"converted");
        Require(encodingCount == (converted ? 1u : 0u), "single preparation only when eligible");
        if (scenario.GetNamedBoolean(L"transportError")) throw hresult_error(E_ABORT);

        JsonObject body;
        int code = static_cast<int>(scenario.GetNamedNumber(L"code"));
        auto http = static_cast<unsigned>(scenario.GetNamedNumber(L"http"));
        auto& liked = likedByComment[std::wstring(scenario.GetNamedString(L"commentId"))];
        if (expectedPath == L"/eapi/v1/resource/comments/get") {
            JsonObject row;
            row.SetNamedValue(L"commentId", JsonValue::CreateStringValue(scenario.GetNamedString(L"commentId")));
            row.SetNamedValue(L"liked", JsonValue::CreateBooleanValue(liked));
            row.SetNamedValue(L"likedCount", JsonValue::CreateNumberValue(liked ? 42 : 41));
            JsonArray rows;
            rows.Append(row);
            body.SetNamedValue(L"comments", rows);
        } else if (converted) {
            auto cookie = ncm::ParseCookieHeader(std::wstring(request.Headers().Lookup(L"Cookie")));
            auto expectedCsrf = scenario.GetNamedString(L"expectedCsrf", fixtureCsrf);
            const std::wstring actualCsrf = cookie.contains(L"__csrf") ? cookie[L"__csrf"] : L"";
            Require(cookie[L"MUSIC_U"] == fixtureUser && actualCsrf == expectedCsrf,
                    "same authenticated synthetic session");
            Require(encodedInput && encodedInput.Size() == 3, "WEAPI business fields");
            Require(encodedInput.GetNamedString(L"commentId") == scenario.GetNamedString(L"commentId"),
                    "exact target ID");
            Require(encodedInput.GetNamedString(L"threadId") == L"R_SO_4_314159", "same comment thread");
            Require(encodedInput.GetNamedString(L"csrf_token") == expectedCsrf, "same-session CSRF");
            if (code == 200 && http / 100 == 2) liked = expectedPath == L"/weapi/v1/comment/like";
        }
        if (code == 250) body.SetNamedValue(L"msg", JsonValue::CreateStringValue(fixtureDenial));
        body.SetNamedValue(L"code", JsonValue::CreateNumberValue(code));
        body.SetNamedValue(L"marker", JsonValue::CreateStringValue(L"local-comment-server"));
        reply = HttpResponseMessage(static_cast<HttpStatusCode>(http));
        reply.RequestMessage(request);
        reply.Content(HttpStringContent(body.Stringify()));
        co_return reply;
    }
};

void ClickOrRefresh(com_ptr<CommentServer> const& server, JsonObject const& scenario) {
    server->scenario = scenario;
    encodingCount = 0;
    encodedInput = nullptr;
    vectorParams = vectorKey = L"";
    auto sourceForm = scenario.GetNamedString(L"form");
    auto sourcePath = scenario.GetNamedString(L"path");
    HttpRequestMessage source(HttpMethod::Post(), Uri(L"https://music.163.com" + std::wstring(sourcePath)));
    HttpBufferContent content(CryptographicBuffer::ConvertStringToBinary(sourceForm, BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(fixtureMedia));
    source.Content(content);
    Require(source.Headers().TryAppendWithoutValidation(L"Cookie", scenario.GetNamedString(L"cookie")),
            "set test cookie");
    auto sourceAgent = scenario.GetNamedValue(L"userAgent");
    const bool hadAgent = sourceAgent.ValueType() == JsonValueType::String;
    if (hadAgent)
        Require(source.Headers().TryAppendWithoutValidation(L"User-Agent", sourceAgent.GetString()), "set test agent");
    Require(source.Headers().TryAppendWithoutValidation(L"X-Fixture-Trace", L"one-click"), "set test header");
    auto filter = server.as<IHttpFilter>();
    auto self = get_abi(filter);
    auto send = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
    auto sendsBefore = server->sends;
    void* operation{};
    auto hr = NcmSendWithRecovery(self, get_abi(source), &operation, send);
    bool aborted = false;
    HttpResponseMessage response{nullptr};
    try {
        check_hresult(hr);
        Require(operation != nullptr, "returned send operation");
        response = SendOp{operation, take_ownership_from_abi}.get();
    } catch (hresult_error const& e) {
        aborted = e.code() == E_ABORT;
        if (!aborted) throw;
    }
    Require(server->sends == sendsBefore + 1 && !renewalCount && !verificationCount,
            "one outgoing operation and no automatic transport");
    Require(aborted == scenario.GetNamedBoolean(L"transportError"), "original transport error");
    auto liked = server->likedByComment[std::wstring(scenario.GetNamedString(L"commentId"))];
    Require(liked == scenario.GetNamedBoolean(L"expectLiked"), "server owns this comment's like state");
    if (!aborted) {
        Require(get_abi(response) == get_abi(server->reply), "original server response object");
        Require(static_cast<unsigned>(response.StatusCode()) == scenario.GetNamedNumber(L"http"),
                "original HTTP status");
        auto body = JsonObject::Parse(response.Content().ReadAsStringAsync().get());
        Require(body.GetNamedNumber(L"code") == scenario.GetNamedNumber(L"code"), "original business code");
        Require(body.GetNamedString(L"marker") == L"local-comment-server", "original response fields");
        if (body.GetNamedNumber(L"code") == 250) {
            auto text = body.GetNamedString(L"message");
            Require(std::wstring_view(text).find(fixtureDenial) != std::wstring_view::npos, "preserved refusal");
        }
        if (sourcePath == L"/eapi/v1/resource/comments/get") {
            auto row = body.GetNamedArray(L"comments").GetObjectAt(0);
            Require(row.GetNamedBoolean(L"liked") == liked, "refreshed authoritative state");
            Require(row.GetNamedNumber(L"likedCount") == (liked ? 42 : 41), "refreshed authoritative count");
        }
    }
    Require(source.RequestUri().AbsoluteUri() == hstring(L"https://music.163.com" + std::wstring(sourcePath)),
            "source URI retained");
    Require(source.Content().ReadAsStringAsync().get() == sourceForm, "source payload retained");
    Require(source.Headers().HasKey(L"User-Agent") == hadAgent, "source user agent presence retained");
    if (hadAgent)
        Require(source.Headers().Lookup(L"User-Agent") == sourceAgent.GetString(), "source user agent value retained");
    JsonObject report;
    report.SetNamedValue(L"wire", JsonValue::CreateStringValue(server->sentForm));
    if (encodedInput)
        report.SetNamedValue(L"plaintext", encodedInput);
    else
        report.SetNamedValue(L"plaintext", JsonValue::CreateNullValue());
    report.SetNamedValue(L"vectorParams", JsonValue::CreateStringValue(vectorParams));
    report.SetNamedValue(L"vectorKey", JsonValue::CreateStringValue(vectorKey));
    std::cout << to_string(report.Stringify()) << '\n';
}
} // namespace

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 9;
}
extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept {
    return 9;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
namespace ncm {
void MarkNativeLoginRequest(HttpRequestMessage const&, std::uint64_t) noexcept {
}
std::wstring CaptureExpirySession(std::uint64_t epoch) {
    return epoch == 9 ? L"local-session" : L"";
}
bool SameExpirySession(std::wstring const& identity, std::uint64_t epoch, std::wstring const& token) {
    return identity == L"local-session" && epoch == 9 && token == fixtureUser;
}
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const&, std::uint64_t, std::wstring const&) {
    ++renewalCount;
    return {};
}
bool MarkExpiryDelivery(std::wstring const&, std::uint64_t, HttpResponseMessage const&) {
    return false;
}
void OfferCommentVerification(CommentChallenge, std::function<bool()>, CommentVerificationPost) noexcept {
    ++verificationCount;
}
JsonObject SendBoundCommentVerification(std::wstring const&, std::uint64_t, std::wstring const&, JsonObject const&,
                                        std::wstring const&) {
    ++verificationCount;
    return {};
}
} // namespace ncm

int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        auto server = make_self<CommentServer>();
        for (std::string line; std::getline(std::cin, line);)
            ClickOrRefresh(server, JsonObject::Parse(to_hstring(line)));
        Require(server->sends > 0, "at least one test operation");
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "fixture HRESULT " << std::hex << static_cast<unsigned>(e.code()) << '\n';
    } catch (std::exception const& e) {
        std::cerr << "fixture failed " << e.what() << '\n';
    }
    return 1;
}
