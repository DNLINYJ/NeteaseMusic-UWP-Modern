// A fake WinRT server owns the comment state. A refresh can only report a
// successful like if the real UWP send adapter delivered an accepted write.
#include "comment_verify_ui.h"
#include "expiry_dispatch.h"
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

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
constexpr wchar_t user[] = L"fixture-active";
constexpr wchar_t csrf[] = L"0123456789abcdef0123456789abcdef";
constexpr wchar_t agent[] = L"LocalUwpFixture/1";
constexpr wchar_t mediaType[] = L"application/x-www-form-urlencoded";
constexpr wchar_t denialText[] = L"系统检测到您的设备存在安全风险";
std::atomic<unsigned> renewals{}, verificationCalls{};

void Require(bool ok, char const* text) {
    if (!ok) throw std::runtime_error(text);
}

struct LocalFilter : implements<LocalFilter, IHttpFilter> {
    JsonObject scenario{nullptr};
    std::wstring sentForm;
    unsigned sends{};
    bool liked = false;
    HttpResponseMessage reply{nullptr};

    SendOp SendRequestAsync(HttpRequestMessage request) {
        ++sends;
        auto path = scenario.GetNamedString(L"path");
        Require(request.RequestUri().AbsoluteUri() == hstring(L"https://music.163.com" + std::wstring(path)),
                "original URI at filter");
        Require(request.Method() == HttpMethod::Post() || request.Method().Method() == L"POST", "HTTP method");
        Require(request.Headers().Lookup(L"Cookie") == scenario.GetNamedString(L"cookie"), "unchanged outer cookie");
        Require(request.Headers().Lookup(L"User-Agent") == agent, "unchanged client identity");
        Require(request.Content().Headers().ContentType().MediaType() == mediaType, "form content type");
        sentForm = request.Content().ReadAsStringAsync().get();
        int code = 200;
        JsonObject body;
        if (path == L"/eapi/v1/resource/comments/get") {
            JsonObject row;
            row.SetNamedValue(L"commentId", JsonValue::CreateStringValue(L"9007199254740993"));
            row.SetNamedValue(L"liked", JsonValue::CreateBooleanValue(liked));
            row.SetNamedValue(L"likedCount", JsonValue::CreateNumberValue(liked ? 42 : 41));
            JsonArray comments;
            comments.Append(row);
            body.SetNamedValue(L"comments", comments);
        } else {
            auto inner =
                ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(sentForm, L"/api/" + std::wstring(path).substr(6)));
            auto outer = ncm::ParseCookieHeader(std::wstring(request.Headers().Lookup(L"Cookie")));
            bool authenticated = inner[L"MUSIC_U"] == user && outer[L"MUSIC_U"] == user && inner[L"MUSIC_A"].empty() &&
                                 outer[L"MUSIC_A"].empty();
            if (!authenticated) {
                code = 401;
            } else if (scenario.GetNamedBoolean(L"deny") || inner[L"__csrf"] != csrf || outer[L"__csrf"] != csrf) {
                code = 250;
                body.SetNamedValue(L"msg", JsonValue::CreateStringValue(denialText));
            } else {
                Require(path == L"/eapi/v1/comment/like" || path == L"/eapi/v1/comment/unlike", "write route");
                liked = path == L"/eapi/v1/comment/like";
            }
        }
        body.SetNamedValue(L"code", JsonValue::CreateNumberValue(code));
        body.SetNamedValue(L"marker", JsonValue::CreateStringValue(L"local-filter"));
        reply = HttpResponseMessage(HttpStatusCode::Ok);
        reply.RequestMessage(request);
        reply.Content(HttpStringContent(body.Stringify()));
        co_return reply;
    }
};

void ClickOrRefresh(com_ptr<LocalFilter> const& server, JsonObject const& scenario) {
    server->scenario = scenario;
    auto path = scenario.GetNamedString(L"path");
    auto originalForm = scenario.GetNamedString(L"form");
    HttpRequestMessage request(HttpMethod::Post(), Uri(L"https://music.163.com" + std::wstring(path)));
    HttpBufferContent content(CryptographicBuffer::ConvertStringToBinary(originalForm, BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(mediaType));
    request.Content(content);
    Require(request.Headers().TryAppendWithoutValidation(L"Cookie", scenario.GetNamedString(L"cookie")),
            "fixture cookie");
    Require(request.Headers().TryAppendWithoutValidation(L"User-Agent", agent), "fixture user agent");
    auto filter = server.as<IHttpFilter>();
    auto self = get_abi(filter);
    auto send = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
    void* result{};
    auto previous = server->sends;
    check_hresult(NcmSendWithRecovery(self, get_abi(request), &result, send));
    Require(result != nullptr, "adapter returned no operation");
    auto response = SendOp{result, take_ownership_from_abi}.get();
    Require(server->sends == previous + 1 && !renewals && !verificationCalls,
            "one original request, no other transport");
    Require(get_abi(response) == get_abi(server->reply) && response.StatusCode() == HttpStatusCode::Ok,
            "original response identity and HTTP status");
    auto body = JsonObject::Parse(response.Content().ReadAsStringAsync().get());
    Require(body.GetNamedNumber(L"code") == scenario.GetNamedNumber(L"expectCode"), "service business code");
    Require(body.GetNamedString(L"marker") == L"local-filter", "original response marker");
    Require(server->liked == scenario.GetNamedBoolean(L"expectLiked"), "server owns successful state");
    if (body.GetNamedNumber(L"code") == 250) {
        auto message = body.GetNamedString(L"message");
        Require(std::wstring_view(message).find(denialText) != std::wstring_view::npos, "original device refusal");
    }
    if (path == L"/eapi/v1/resource/comments/get") {
        auto row = body.GetNamedArray(L"comments").GetObjectAt(0);
        Require(row.GetNamedString(L"commentId") == L"9007199254740993", "same comment on refresh");
        Require(row.GetNamedBoolean(L"liked") == server->liked &&
                    row.GetNamedNumber(L"likedCount") == (server->liked ? 42 : 41),
                "persisted state on refresh");
    }
    if (!scenario.GetNamedBoolean(L"change")) {
        Require(server->sentForm == originalForm, "unexpected mutation of original form bytes");
    }
    // stdout is read by a local Python oracle. Every input is synthetic.
    std::cout << to_string(hstring(server->sentForm)) << '\n';
}
} // namespace

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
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
    return identity == L"local-session" && epoch == 9 && token == user;
}
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const&, std::uint64_t, std::wstring const&) {
    ++renewals;
    return {};
}
bool MarkExpiryDelivery(std::wstring const&, std::uint64_t, HttpResponseMessage const&) {
    return false;
}
void OfferCommentVerification(CommentChallenge, std::function<bool()>, CommentVerificationPost) noexcept {
    ++verificationCalls;
}
JsonObject SendBoundCommentVerification(std::wstring const&, std::uint64_t, std::wstring const&, JsonObject const&,
                                        std::wstring const&) {
    ++verificationCalls;
    return {};
}
} // namespace ncm

int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        auto filter = make_self<LocalFilter>();
        for (std::string line; std::getline(std::cin, line);)
            ClickOrRefresh(filter, JsonObject::Parse(to_hstring(line)));
        Require(filter->sends > 0, "no fixture requests");
        return 0;
    } catch (std::exception const& e) {
        std::cerr << "fixture failed: " << e.what() << '\n';
    }
    return 1;
}
