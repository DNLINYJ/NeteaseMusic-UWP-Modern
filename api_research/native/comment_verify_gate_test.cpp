// This fixture uses the production send adapter and a local WinRT filter.
// The only substitutes are the session store, UI and transport.
#include "comment_verify_ui.h"
#include "comment_verify_gate.h"
#include "expiry_dispatch.h"
#include "refresh_core.h"
#include <atomic>
#include <iostream>
#include <optional>
#include <winrt/Windows.Foundation.h>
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
constexpr wchar_t likeUrl[] = L"https://music.163.com/eapi/v1/comment/like";
// The fixed synthetic form from comment_http_test.cpp, containing a fake user.
constexpr wchar_t form[] =
    L"params="
    L"F2A71742E43F6E363D3775EBB71C73EF6D0F83F8043BE9CFDBD034C5CA7CD0D6DB12850CDC325CA4711E802A4072CE8892306D6AE685B2715"
    L"0F353DE0E0450E535050040937CE3C51533296523CA23F48913B16C0A26E99199CD338C8096940A605F73C6D40183C27A50226749E62C9C18"
    L"0EAC4C284E243ACBAFD2DA32CFA35DEA94A45221D6A79C6C74CCB33D8D2C3B2936A882C27B86FDBEEA95D113880290";
std::atomic<std::uint64_t> epoch{7};
std::wstring activeIdentity = L"fixture-one", signedUser;
std::atomic<unsigned> offers{}, creates{}, checks{}, originalSends{}, renewals{};
struct Offer {
    ncm::CommentChallenge challenge;
    std::function<bool()> current;
    ncm::CommentVerificationPost post;
};
std::optional<Offer> offer;
void Require(bool ok, char const* label) {
    if (!ok) throw std::runtime_error(label);
}

struct LocalFilter : implements<LocalFilter, IHttpFilter> {
    HttpResponseMessage reply{nullptr};
    bool substitute{}, changeEpoch{};
    SendOp SendRequestAsync(HttpRequestMessage request) {
        ++originalSends;
        if (substitute) {
            HttpRequestMessage other(request.Method(), request.RequestUri());
            other.Content(request.Content());
            reply.RequestMessage(other);
        } else
            reply.RequestMessage(request);
        if (changeEpoch) ++epoch;
        co_return reply;
    }
};

JsonObject Complete(int code = 250) {
    auto body = JsonObject::Parse(
        LR"({"data":{"verifyId":"fixture-id","verifyType":"fixture-type","verifyToken":"fixture-token","params":{"event_id":"fixture-event","sign":"fixture-sign"}},"msg":"系统检测到您的设备存在安全风险，请更换设备后再尝试操作哦"})");
    body.SetNamedValue(L"code", JsonValue::CreateNumberValue(code));
    return body;
}
JsonObject Send(JsonObject const& body, unsigned expectedOffers, char const* scenario, wchar_t const* url = likeUrl,
                HttpStatusCode status = HttpStatusCode::Ok, bool substitute = false, bool changeEpoch = false) {
    offer.reset();
    auto before = originalSends.load(), previousOffers = offers.load(), previousPosts = creates.load() + checks.load();
    HttpRequestMessage request(HttpMethod::Post(), Uri(url));
    request.Content(HttpBufferContent(CryptographicBuffer::ConvertStringToBinary(form, BinaryStringEncoding::Utf8)));
    Require(request.Headers().TryAppendWithoutValidation(L"User-Agent", L"fixture-uwp"), "fixture header");
    auto local = make_self<LocalFilter>();
    local->reply = HttpResponseMessage(status);
    local->reply.Content(HttpStringContent(body.Stringify()));
    local->substitute = substitute;
    local->changeEpoch = changeEpoch;
    auto filter = local.as<IHttpFilter>();
    auto self = get_abi(filter);
    auto original = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
    void* raw{};
    check_hresult(NcmSendWithRecovery(self, get_abi(request), &raw, original));
    Require(raw != nullptr, "ABI send output");
    auto response = SendOp{raw, take_ownership_from_abi}.get();
    Require(get_abi(response) == get_abi(local->reply) && response.StatusCode() == status, "original HTTP response");
    Require(request.Content().ReadAsStringAsync().get() == form, "original write body unchanged");
    Require(originalSends == before + 1 && !renewals, "single write without replay or renew");
    Require(offers == previousOffers + expectedOffers && offer.has_value() == (expectedOffers != 0), scenario);
    if (expectedOffers) {
        ncm::CheckCommentVerificationOffer(response, body, epoch);
        Require(offers == previousOffers + 1, "a second observer cannot offer the same challenge twice");
    }
    Require(creates + checks == previousPosts, "receipt must never send a verification request");
    auto out = JsonObject::Parse(response.Content().ReadAsStringAsync().get());
    Require(out.GetNamedNumber(L"code") == body.GetNamedNumber(L"code"), "original business code");
    return out;
}
} // namespace

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return epoch;
}
extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept {
    return epoch;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
namespace ncm {
void MarkNativeLoginRequest(HttpRequestMessage const&, std::uint64_t) noexcept {
}
std::wstring CaptureExpirySession(std::uint64_t value) {
    return epoch == value ? activeIdentity : L"";
}
bool SameExpirySession(std::wstring const& id, std::uint64_t value, std::wstring const& user) {
    return value == epoch && id == L"fixture-one" && activeIdentity == id && user == signedUser;
}
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const&, std::uint64_t, std::wstring const&) {
    ++renewals;
    return {};
}
bool MarkExpiryDelivery(std::wstring const&, std::uint64_t, HttpResponseMessage const&) {
    return false;
}
void OfferCommentVerification(CommentChallenge c, std::function<bool()> current,
                              CommentVerificationPost post) noexcept {
    ++offers;
    offer.emplace(Offer{std::move(c), std::move(current), std::move(post)});
}
JsonObject SendBoundCommentVerification(std::wstring const& identity, std::uint64_t value, std::wstring const& path,
                                        JsonObject const& fields, std::wstring const& agent) {
    Require(value == epoch && identity == L"fixture-one" && agent == L"fixture-uwp", "bound verification session");
    if (path == L"/api/frontrisk/verify/getqrcode") {
        ++creates;
        Require(fields.GetNamedString(L"token") == L"fixture-token", "challenge token binding");
        return JsonObject::Parse(LR"({"code":200,"data":{"qrCode":"fixture-qr"}})");
    }
    Require(path == L"/api/frontrisk/verify/qrcodestatus", "only the status route is reachable");
    ++checks;
    Require(fields.Size() == 1 && fields.GetNamedString(L"qrCode") == L"fixture-qr", "status QR binding");
    return JsonObject::Parse(LR"({"code":200,"data":{"qrCodeStatus":20,"detailReason":0}})");
}
} // namespace ncm

int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        signedUser = ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(form, L"/api/v1/comment/like")).at(L"MUSIC_U");
        auto plain = Complete();
        plain.Remove(L"data");
        auto plainResult = Send(plain, 0, "plain device risk must not offer a challenge");
        Require(std::wstring(plainResult.GetNamedString(L"msg")).find(L"设备存在安全风险") != std::wstring::npos,
                "retain actual denial message");

        auto rejected = Send(Complete(), 1, "complete challenge offer");
        auto sends = originalSends.load();
        Require(offer->current(), "bound prompt active");
        auto qr = ncm::BeginCommentVerification(offer->challenge, offer->post); // User clicks create.
        Require(creates == 1 && checks == 0 && qr.qrCode == L"fixture-qr", "explicit create only");
        Require(ncm::CheckCommentVerification(qr, offer->post) == ncm::CommentVerifyStatus::Verified,
                "explicit status check");
        Require(checks == 1 && creates == 1 && rejected.GetNamedNumber(L"code") == 250 && originalSends == sends,
                "verification cannot mark the write successful or replay it");

        Send(Complete(), 1, "cancel fixture offered");
        offer.reset(); // Closing the dialog without requesting a QR.
        Require(creates == 1 && checks == 1, "cancel produces no post");
        Send(Complete(), 1, "offer before switching user");
        activeIdentity = L"fixture-two";
        Require(!offer->current(), "expired offer after account switch");
        bool canceled = false;
        try {
            ncm::BeginCommentVerification(offer->challenge, offer->post);
        } catch (hresult_canceled const&) {
            canceled = true;
        }
        Require(canceled && creates == 1, "stale callback cannot initiate transport");
        Send(Complete(), 0, "wrong active user");
        activeIdentity.clear();
        Send(Complete(), 0, "signed-out request");
        activeIdentity = L"fixture-one";
        Send(Complete(), 0, "epoch changed during send", likeUrl, HttpStatusCode::Ok, false, true);
        Send(Complete(), 0, "cross-origin", L"https://example.invalid/eapi/v1/comment/like");
        Send(Complete(), 0, "signed for a different operation", L"https://music.163.com/eapi/v1/comment/unlike");
        Send(Complete(200), 0, "business success");
        Send(Complete(401), 0, "business unauthorized");
        Send(Complete(), 0, "HTTP unauthorized", likeUrl, HttpStatusCode::Unauthorized);
        Send(Complete(), 0, "different originating comment request", likeUrl, HttpStatusCode::Ok, true);
        Require(creates == 1 && checks == 1 && renewals == 0, "no implicit transport");
        std::cout << "PASS offline comment verification via IHttpFilter ABI, manual consent, identity and status "
                     "boundaries, single original write\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "FAIL fixture HRESULT " << std::hex << static_cast<unsigned>(e.code()) << "\n";
    } catch (std::exception const& e) {
        std::cerr << "FAIL " << e.what() << "\n";
    }
    return 1;
}
