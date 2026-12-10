// Multi-profile offline transport test for NCM_COMMENT_PROFILE = 1, 2, 3.
// Uses real WinRT HttpRequestMessage/IHttpFilter ABI with deterministic test capture.
#define MakeCommentWebContent ProductionMakeCommentWebContent
#define MakeCommentWebContentFromJson ProductionMakeCommentWebContentFromJson
#include "web_refresh.cpp"
#undef MakeCommentWebContent
#undef MakeCommentWebContentFromJson
#include "comment_http.h"
#include "comment_verify_gate.h"
#include "comment_verify_ui.h"
#include "expiry_dispatch.h"
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <string>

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
constexpr wchar_t fixtureMedia[] = L"application/x-www-form-urlencoded";
std::atomic<unsigned> renewalCount{}, offerCount{}, verifyPostCount{};
unsigned weapiEncodeCount{};
std::wstring lastWeapiPlain;

void Require(bool ok, char const* label) {
    if (!ok) throw std::runtime_error(label);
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
    JsonObject scenario{nullptr};
    std::wstring capturedUri, capturedCookie, capturedUa, capturedReferer, capturedOrigin, capturedHost, capturedBody;
    bool hasCookie{}, hasUa{}, hasReferer{}, hasOrigin{}, hasHost{};
    unsigned sends{};

    SendOp SendRequestAsync(HttpRequestMessage request) {
        ++sends;
        capturedUri = std::wstring(request.RequestUri().AbsoluteUri());
        auto h = request.Headers();
        hasCookie = h.HasKey(L"Cookie");
        capturedCookie = hasCookie ? std::wstring(h.Lookup(L"Cookie")) : L"";
        hasUa = h.HasKey(L"User-Agent");
        capturedUa = hasUa ? std::wstring(h.Lookup(L"User-Agent")) : L"";
        hasReferer = h.HasKey(L"Referer");
        capturedReferer = hasReferer ? std::wstring(h.Lookup(L"Referer")) : L"";
        hasOrigin = h.HasKey(L"Origin");
        capturedOrigin = hasOrigin ? std::wstring(h.Lookup(L"Origin")) : L"";
        hasHost = h.HasKey(L"Host");
        capturedHost = hasHost ? std::wstring(h.Lookup(L"Host")) : L"";
        capturedBody = std::wstring(request.Content().ReadAsStringAsync().get());
        HttpResponseMessage reply(HttpStatusCode::Ok);
        reply.RequestMessage(request);
        reply.Content(HttpStringContent(scenario.GetNamedString(L"responseBody")));
        co_return reply;
    }
};

void RunCase(com_ptr<CaptureServer> const& server, JsonObject const& scenario) {
    server->scenario = scenario;
    weapiEncodeCount = 0;
    lastWeapiPlain.clear();
    auto offersBefore = offerCount.load();
    auto sendsBefore = server->sends;
    auto sourcePath = scenario.GetNamedString(L"path");
    auto sourceForm = scenario.GetNamedString(L"form");
    HttpRequestMessage source(HttpMethod::Post(), Uri(L"https://music.163.com" + std::wstring(sourcePath)));
    HttpBufferContent content(CryptographicBuffer::ConvertStringToBinary(sourceForm, BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(fixtureMedia));
    source.Content(content);
    auto cookieVal = scenario.GetNamedValue(L"cookie");
    if (cookieVal.ValueType() == JsonValueType::String)
        Require(source.Headers().TryAppendWithoutValidation(L"Cookie", cookieVal.GetString()), "set cookie");
    auto uaVal = scenario.GetNamedValue(L"userAgent");
    const bool hadUa = uaVal.ValueType() == JsonValueType::String;
    if (hadUa) Require(source.Headers().TryAppendWithoutValidation(L"User-Agent", uaVal.GetString()), "set ua");
    if (scenario.GetNamedBoolean(L"setHost", false))
        Require(source.Headers().TryAppendWithoutValidation(L"Host", L"music.163.com"), "set host");
    auto filter = server.as<IHttpFilter>();
    auto self = get_abi(filter);
    auto send = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
    void* op{};
    check_hresult(NcmSendWithRecovery(self, get_abi(source), &op, send));
    Require(op != nullptr, "send op");
    auto response = SendOp{op, take_ownership_from_abi}.get();
    Require(server->sends == sendsBefore + 1 && !renewalCount && !verifyPostCount, "single send");
    // Verify caller's original request object stayed completely immutable.
    Require(source.RequestUri().AbsoluteUri() == hstring(L"https://music.163.com" + std::wstring(sourcePath)),
            "source uri unchanged");
    Require(source.Content().ReadAsStringAsync().get() == sourceForm, "source form unchanged");
    Require(source.Headers().HasKey(L"User-Agent") == hadUa, "source ua presence unchanged");

    JsonObject out;
    out.SetNamedValue(L"profile", JsonValue::CreateNumberValue(static_cast<double>(NcmCommentProfile.load())));
    out.SetNamedValue(L"uri", JsonValue::CreateStringValue(hstring(server->capturedUri)));
    out.SetNamedValue(L"hasCookie", JsonValue::CreateBooleanValue(server->hasCookie));
    out.SetNamedValue(L"cookie", JsonValue::CreateStringValue(hstring(server->capturedCookie)));
    out.SetNamedValue(L"hasUa", JsonValue::CreateBooleanValue(server->hasUa));
    out.SetNamedValue(L"ua", JsonValue::CreateStringValue(hstring(server->capturedUa)));
    out.SetNamedValue(L"referer", JsonValue::CreateStringValue(hstring(server->capturedReferer)));
    out.SetNamedValue(L"origin", JsonValue::CreateStringValue(hstring(server->capturedOrigin)));
    out.SetNamedValue(L"hasHost", JsonValue::CreateBooleanValue(server->hasHost));
    out.SetNamedValue(L"wire", JsonValue::CreateStringValue(hstring(server->capturedBody)));
    out.SetNamedValue(L"weapiCount", JsonValue::CreateNumberValue(weapiEncodeCount));
    out.SetNamedValue(L"weapiPlain", JsonValue::CreateStringValue(hstring(lastWeapiPlain)));
    out.SetNamedValue(L"offersAdded", JsonValue::CreateNumberValue(offerCount.load() - offersBefore));
    out.SetNamedValue(L"wireProtocolList",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmCommentWireProtocol[0].load())));
    out.SetNamedValue(L"wireProtocolLike",
                      JsonValue::CreateNumberValue(static_cast<double>(NcmCommentWireProtocol[1].load())));
    out.SetNamedValue(L"listStatus", JsonValue::CreateNumberValue(static_cast<double>(NcmCommentListResult.load())));
    out.SetNamedValue(L"responseBody", JsonValue::CreateStringValue(response.Content().ReadAsStringAsync().get()));
    std::cout << to_string(out.Stringify()) << '\n';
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
        for (std::string line; std::getline(std::cin, line);) {
            if (!line.empty()) RunCase(server, JsonObject::Parse(to_hstring(line)));
        }
        Require(server->sends > 0, "at least one test");
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT " << std::hex << static_cast<unsigned>(e.code()) << '\n';
    } catch (std::exception const& e) {
        std::cerr << "FAIL " << e.what() << '\n';
    }
    return 1;
}
