#include "comment_verify.h"
#include "../../analysis_auth/qr_render.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.Collections.h>

using namespace ncm;
using namespace winrt;
using namespace Windows::Data::Json;

namespace {
void Require(bool value, char const* label) {
    if (!value) throw std::runtime_error(label);
}

JsonObject ChallengeBody() {
    return JsonObject::Parse(
        LR"({"code":250,"data":{"verifyId":12,"verifyType":"type+","verifyToken":"example&token","params":{"event_id":42,"sign":"样例&%","unused":"ignored"}}})");
}

void TestParsing() {
    auto body = ChallengeBody();
    auto c = ParseCommentChallenge(body);
    Require(c && c->verifyId == L"12" && c->verifyUrl.empty(), "complete nested challenge");
    auto params = JsonObject::Parse(c->paramsJson);
    Require(params.Size() == 2 && params.GetNamedNumber(L"event_id") == 42, "selected params");
    auto data = body.GetNamedObject(L"data");
    data.SetNamedValue(L"params", JsonValue::CreateStringValue(params.Stringify()));
    data.SetNamedValue(L"code", JsonValue::CreateNumberValue(250));
    Require(ParseCommentChallenge(data).has_value(), "top-level challenge, JSON-text params");
    data.Remove(L"verifyToken");
    body.SetNamedValue(L"verifyToken", JsonValue::CreateStringValue(L"unrelated"));
    Require(!ParseCommentChallenge(body), "must not combine root and data");
    Require(!ParseCommentChallenge(JsonObject::Parse(LR"({"code":250,"message":"risk"})")), "no challenge");
    body = ChallengeBody();
    body.SetNamedValue(L"code", JsonValue::CreateNumberValue(200));
    Require(!ParseCommentChallenge(body), "success is not a challenge");
    body.SetNamedValue(L"code", JsonValue::CreateStringValue(L"-462"));
    Require(ParseCommentChallenge(body).has_value(), "negative string code with complete challenge");
    body.SetNamedValue(L"code", JsonValue::CreateStringValue(L"250x"));
    Require(!ParseCommentChallenge(body), "invalid denial code");
    for (auto key : {L"verifyId", L"verifyType", L"verifyToken", L"params"}) {
        body = ChallengeBody();
        body.GetNamedObject(L"data").Remove(key);
        Require(!ParseCommentChallenge(body), "incomplete fields");
    }
    for (auto key : {L"event_id", L"sign"}) {
        body = ChallengeBody();
        body.GetNamedObject(L"data").GetNamedObject(L"params").Remove(key);
        Require(!ParseCommentChallenge(body), "incomplete signed params");
    }
}

void TestDirectUrl() {
    auto body = JsonObject::Parse(LR"({"code":250})");
    for (auto url :
         {L"http://st.music.163.com/encrypt-pages?qrCode=q",
          L"https://st.music.163.com.example.org/encrypt-pages?qrCode=q",
          L"https://st.music.163.com@example.org/encrypt-pages?qrCode=q", L"https://st.music.163.com/redirect?qrCode=q",
          L"https://st.music.163.com/encrypt-pages?qrCode=q\r\n",
          L"https://st.music.163.com/encrypt-pages?qrCode=q#redirect",
          L"https://st.music.163.com/encrypt-pages?verifyId=1", L"https://st.music.163.com/encrypt-pages?qrCode=",
          L"https://st.music.163.com/encrypt-pages?qrCode=%20",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&qrCode=b",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&verifyId=1&verifyId=1",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&redirect=https%3A%2F%2Fexample.org",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&verifyToken=q%26redirect%3Doutside",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&verifyToken=https%253A%252F%252Fexample.org",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&params=%7B%22redirect%22%3A%22outside%22%7D",
          L"https://st.music.163.com/"
          L"encrypt-pages?qrCode=a&params=%7B%22event_id%22%3A1%2C%22sign%22%3A%22https%3A%2F%2Fexample.org%22%7D",
          L"https://st.music.163.com/encrypt-pages?qrCode=a&verifyToken=%X0",
          L"https://st.music.163.com/encrypt-pages?qrCode=q&"}) {
        body.SetNamedValue(L"verifyUrl", JsonValue::CreateStringValue(url));
        Require(!ParseCommentChallenge(body), "untrusted URL");
    }
    std::wstring official = L"https://st.music.163.com/encrypt-pages?qrCode=issued";
    body.SetNamedValue(L"verifyUrl", JsonValue::CreateStringValue(official));
    auto c = ParseCommentChallenge(body);
    Require(c.has_value(), "official direct URL");
    auto qr = BeginCommentVerification(*c, {});
    Require(qr.url == official && qr.qrCode.empty(), "direct URL requires no transport");
    Require(CheckCommentVerification(qr, {}) == CommentVerifyStatus::Unknown, "direct URL cannot claim completion");
    c->verifyUrl = L"https://example.org/";
    bool blocked = false;
    try {
        BeginCommentVerification(*c, {});
    } catch (hresult_error const&) {
        blocked = true;
    }
    Require(blocked, "recheck direct URL before display");
}

void TestQr() {
    auto c = *ParseCommentChallenge(ChallengeBody());
    unsigned calls = 0;
    auto qr = BeginCommentVerification(c, [&](auto const& path, JsonObject const& data) {
        ++calls;
        Require(path == L"/api/frontrisk/verify/getqrcode", "QR request path");
        Require(data.GetNamedString(L"verifyConfigId") == L"12" && data.GetNamedString(L"verifyType") == L"type+",
                "QR request identifiers");
        Require(data.GetNamedString(L"token") == L"example&token" && data.GetNamedNumber(L"size") == 150,
                "QR request fields");
        auto p = JsonObject::Parse(data.GetNamedString(L"params"));
        Require(p.Size() == 2 && p.GetNamedString(L"sign") == L"样例&%", "QR params");
        return JsonObject::Parse(LR"({"code":200,"data":{"qrCode":"fake&+%/key"}})");
    });
    Require(calls == 1 && qr.qrCode == L"fake&+%/key", "single QR request");
    Require(qr.url.starts_with(L"https://st.music.163.com/"
                               L"encrypt-pages?qrCode=fake%26%2B%25%2Fkey&verifyToken=example%26token&verifyId=12&"
                               L"verifyType=type%2B&params="),
            "escaped URL");
    Require(qr.url.find(L"%E6%A0%B7%E4%BE%8B%26%25") != std::wstring::npos, "UTF-8 QR params");
    JsonObject direct = JsonObject::Parse(LR"({"code":250})");
    direct.SetNamedValue(L"verifyUrl", JsonValue::CreateStringValue(qr.url));
    auto validated = ParseCommentChallenge(direct);
    Require(validated && validated->verifyUrl == qr.url, "accept complete generated URL as a direct link");
    auto image = RenderQr(qr.url);
    Require(image.width > 0 && image.bgra.size() == size_t(image.width) * image.width &&
                std::count(image.bgra.begin(), image.bgra.end(), 0xff000000U) > 0,
            "local QR renderer");
    for (auto json : {LR"({"code":250,"data":{"qrCode":"fake"}})", LR"({"code":200,"data":{}})"}) {
        bool rejected = false;
        try {
            BeginCommentVerification(c, [&](auto const&, auto const&) { return JsonObject::Parse(json); });
        } catch (hresult_error const&) {
            rejected = true;
        }
        Require(rejected, "invalid response cannot produce QR");
    }
    struct Case {
        wchar_t const* json;
        CommentVerifyStatus expected;
    };
    for (Case item :
         {Case{LR"({"code":200,"data":{"qrCodeStatus":0,"detailReason":0}})", CommentVerifyStatus::Waiting},
          Case{LR"({"code":200,"data":{"qrCodeStatus":0,"detailReason":303}})", CommentVerifyStatus::AccountMismatch},
          Case{LR"({"code":200,"qrCodeStatus":10,"detailReason":0})", CommentVerifyStatus::Scanned},
          Case{LR"({"code":200,"data":{"qrCodeStatus":20,"detailReason":0}})", CommentVerifyStatus::Verified},
          Case{LR"({"code":200,"data":{"qrCodeStatus":21,"detailReason":0}})", CommentVerifyStatus::Expired},
          Case{LR"({"code":250,"data":{"qrCodeStatus":20,"detailReason":0}})", CommentVerifyStatus::Unknown},
          Case{LR"({"code":200,"data":{"qrCodeStatus":20,"detailReason":9}})", CommentVerifyStatus::Unknown},
          Case{LR"({"code":200,"qrCodeStatus":21,"detailReason":0,"data":{"qrCodeStatus":20,"detailReason":0}})",
               CommentVerifyStatus::Unknown},
          Case{LR"({"code":200,"qrCodeStatus":20,"detailReason":0,"data":false})", CommentVerifyStatus::Unknown},
          Case{LR"({"code":200,"data":{"qrCodeStatus":"20","detailReason":0}})", CommentVerifyStatus::Unknown},
          Case{LR"({"code":200,"detailReason":0,"data":{"qrCodeStatus":20}})", CommentVerifyStatus::Unknown},
          Case{LR"({"code":200})", CommentVerifyStatus::Unknown}}) {
        calls = 0;
        auto status = CheckCommentVerification(qr, [&](auto const& path, JsonObject const& data) {
            ++calls;
            Require(path == L"/api/frontrisk/verify/qrcodestatus", "status request path");
            Require(data.Size() == 1 && data.GetNamedString(L"qrCode") == qr.qrCode, "status request fields");
            return JsonObject::Parse(item.json);
        });
        Require(calls == 1 && status == item.expected, "one lookup, strict status mapping");
    }
}
} // namespace

int main() {
    try {
        winrt::init_apartment();
        TestParsing();
        TestDirectUrl();
        TestQr();
        std::cout << "PASS comment verification parsing, local QR, explicit status checks (offline)\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "FAIL HRESULT " << std::hex << static_cast<unsigned>(e.code().value) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << "FAIL " << e.what() << "\n";
        return 1;
    }
}
