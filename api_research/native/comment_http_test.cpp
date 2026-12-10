// All response objects and cookies in this host are local fixtures.
#include "comment_http.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include <iostream>
#include <source_location>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Web::Http;

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 1;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
void Check(bool ok, std::source_location site = std::source_location::current()) {
    if (!ok) throw std::runtime_error("Comment response assertion failed at line " + std::to_string(site.line()));
}
void CheckSession(wchar_t const* form, std::wstring const& explicitCookie, std::uint64_t expected,
                  wchar_t const* url = L"https://music.163.com/eapi/v1/comment/like",
                  ncm::CommentOperation operation = ncm::CommentOperation::Like) {
    HttpRequestMessage request(HttpMethod::Post(), Uri(url));
    auto bytes = CryptographicBuffer::ConvertStringToBinary(form, BinaryStringEncoding::Utf8);
    auto content = HttpBufferContent(bytes);
    request.Content(content);
    if (!explicitCookie.empty())
        Check(request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(explicitCookie)));
    HttpResponseMessage response(HttpStatusCode::Ok);
    response.RequestMessage(request);
    response.Content(HttpStringContent(LR"({"code":250,"msg":"设备安全风险"})"));
    ncm::ObserveCommentResponse(operation, response);
    Check(NcmCommentSessionFlags[static_cast<unsigned>(operation) - 1].load() == expected);
    Check(get_abi(request.Content()) == get_abi(content));
    Check(request.Content().ReadAsStringAsync().get() == form);
    Check(request.Headers().HasKey(L"Cookie") == !explicitCookie.empty());
    if (!explicitCookie.empty()) Check(request.Headers().Lookup(L"Cookie") == explicitCookie);
    Check(response.StatusCode() == HttpStatusCode::Ok);
    auto result = JsonObject::Parse(response.Content().ReadAsStringAsync().get());
    Check(result.GetNamedNumber(L"code") == 250 && result.GetNamedString(L"msg") == L"设备安全风险（服务端代码 250）");
}
void Case(ncm::CommentOperation op, int http, hstring const& input, bool encrypted, std::wstring_view expected,
          unsigned mask, unsigned placeholder, unsigned category) {
    auto operation = static_cast<unsigned>(op);
    auto db = (operation - 1) * 6;
    auto countBefore = NcmCommentErrorDetails[db + 4].load();
    auto fixture = JsonObject::Parse(input);
    auto bytes = ncm::EncodeEapiResponse(fixture, encrypted);
    HttpResponseMessage response(static_cast<HttpStatusCode>(http));
    response.Content(HttpBufferContent(bytes));
    response.Content().Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/octet-stream"));
    Check(response.Content().Headers().TryAppendWithoutValidation(L"Content-Encoding", L"fixture"));
    Check(response.Content().Headers().TryAppendWithoutValidation(L"Content-Language", L"zh-CN"));
    Check(response.Headers().TryAppendWithoutValidation(L"X-Server", L"preserved"));
    ncm::ObserveCommentResponse(op, response);
    Check(static_cast<unsigned>(response.StatusCode()) == static_cast<unsigned>(http));
    Check(response.Headers().Lookup(L"X-Server") == L"preserved");
    auto updated = response.Content().ReadAsBufferAsync().get();
    bool encryptedAfter{};
    auto result = ncm::DecodeEapiResponse(updated, encryptedAfter);
    Check(encrypted == encryptedAfter &&
          result.GetNamedValue(L"code").Stringify() == fixture.GetNamedValue(L"code").Stringify());
    Check(NcmCommentErrorDetails[db] == mask && NcmCommentErrorDetails[db + 1] == placeholder &&
          NcmCommentErrorDetails[db + 2] == (encrypted ? 2 : 1) && NcmCommentErrorDetails[db + 3] == category);
    if (expected.empty()) {
        Check(CryptographicBuffer::Compare(bytes, updated));
        Check(NcmCommentErrorDetails[db + 4] == countBefore);
    } else {
        Check(result.GetNamedString(L"msg") == expected && result.GetNamedString(L"message") == expected);
        Check(!response.Content().Headers().HasKey(L"Content-Encoding"));
        Check(response.Content().Headers().ContentType().MediaType() == L"application/octet-stream");
        Check(response.Content().Headers().Lookup(L"Content-Language") == L"zh-CN");
        auto length = response.Content().Headers().ContentLength();
        Check(!length || updated.Length() == length.Value());
        Check(NcmCommentErrorDetails[db + 4] == countBefore + 1);
        for (auto const& entry : fixture) {
            if (entry.Key() == L"msg" || entry.Key() == L"message") continue;
            Check(result.GetNamedValue(entry.Key()).Stringify() == entry.Value().Stringify());
        }
    }
}
int main() {
    winrt::init_apartment(apartment_type::multi_threaded);
    using Op = ncm::CommentOperation;
    try {
        Case(Op::Like, 200, LR"({"code":200,"liked":true,"likedCount":10})", true, L"", 0, 0, 0);
        Case(Op::List, 200, LR"({"code":200,"comments":[],"total":0,"more":false})", false, L"", 0, 0, 0);
        Case(Op::Like, 200,
             LR"({"code":250,"msg":"操作过于频繁","data":{"verifyUrl":"https://example.invalid/challenge"}})", true,
             L"操作过于频繁（服务端代码 250）", 5, 0, 3);
        Case(Op::Like, 200, LR"({"code":"250","message":"请先完成安全验证","verifyCode":8801})", false,
             L"请先完成安全验证（服务端代码 250）", 10, 0, 2);
        Case(Op::Unlike, 403, LR"({"code":250,"msg":"未知错误","message":"未点赞","count":4})", true,
             L"未点赞（服务端代码 250）", 15, 1, 4);
        Case(Op::List, 200, LR"({"code":250,"msg":null,"message":"unknown error"})", false,
             L"评论刷新未完成（服务端代码 250）", 11, 2, 1);
        Case(Op::Like, 200, LR"({"code":250,"msg":null})", true, L"评论点赞未完成（服务端代码 250）", 1, 0, 1);
        Case(Op::Unlike, 200, LR"({"code":301,"msg":"请先登录"})", false, L"请先登录（服务端代码 301）", 5, 0, 5);
        Case(Op::Like, 200, LR"({"code":250,"message":"评论已被删除"})", true, L"评论已被删除（服务端代码 250）", 10, 0,
             6);
        Case(Op::Like, 200, LR"({"code":250,"msg":"未知错误","message":"  这是另一种提示  "})", false,
             L"这是另一种提示（服务端代码 250）", 15, 1, 7);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/comment/like"))) == Op::Like);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/comment/unlike"))) == Op::Unlike);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/resource/comments/R_SO_4_123"))) == Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/resource/comments/A_PL_0_5027615630"))) ==
              Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/weapi/v1/resource/comments/get"))) == Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/weapi/v1/resource/comments/A_PL_0_5027615630"))) ==
              Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://interfacepc.music.163.com/eapi/v1/comment/like"))) == Op::Like);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://interfacepc.music.163.com/eapi/v1/resource/comments/get"))) ==
              Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/resource/comments/A_EV_2_123_456"))) ==
              Op::List);
        Check(ncm::IdentifyCommentRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/resource/comments/R_SO_4_123/reply"))) ==
              Op::None);
        Check(ncm::IdentifyCommentRequest(
                  HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/song/like"))) == Op::None);
        // Signed offline request fixtures, with and without a guest cookie.
        std::pair<const wchar_t*, unsigned> cases[] = {
            {L"params="
             L"F2A71742E43F6E363D3775EBB71C73EF6D0F83F8043BE9CFDBD034C5CA7CD0D6DB12850CDC325CA4711E802A4072CE8892306D6A"
             L"E685B27150F353DE0E0450E535050040937CE3C51533296523CA23F48913B16C0A26E99199CD338C8096940A605F73C6D40183C2"
             L"7A50226749E62C9C180EAC4C284E243ACBAFD2DA32CFA35DEA94A45221D6A79C6C74CCB33D8D2C3B2936A882C27B86FDBEEA95D1"
             L"13880290",
             11u},
            {L"params="
             L"F2A71742E43F6E363D3775EBB71C73EF6D0F83F8043BE9CFDBD034C5CA7CD0D6DB12850CDC325CA4711E802A4072CE88AB0AA6B2"
             L"7708D64480426704EF7BF4590D46FEA56B83065DDF3FCDFFF198B5CB499524D3C548BDD7BB395DB556BE7D0681D6CE82AB3024CF"
             L"198456C3CFA40B239BC2D0C32FC3B5E456EA694C2F277D25BD318FFE458C65446996D2EB06B6A88F84E4F6A2655BBA57C1C6FFDC"
             L"D08C60B72DB3D0C384A514424D0231A264A176A0",
             15u}};
        for (auto const& [form, flags] : cases) {
            CheckSession(form, L"", flags | 2048);
        }
        auto form = cases[0].first;
        auto fixture = ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(form, L"/api/v1/comment/like"));
        auto user = L"MUSIC_U=" + fixture.at(L"MUSIC_U");
        auto matching = user + L"; __csrf=" + fixture.at(L"__csrf");
        constexpr unsigned observed = 2048, visible = 16, parsed = 32, u = 64, guest = 128, csrf = 256, sameUser = 512,
                           sameCsrf = 1024;
        constexpr unsigned ordinary = 11 | observed | visible | parsed;
        CheckSession(form, matching, ordinary | u | csrf | sameUser | sameCsrf);
        CheckSession(form, user + L"; __csrf=another-fixture", ordinary | u | csrf | sameUser);
        CheckSession(form, L"MUSIC_U=different-fixture; __csrf=" + fixture.at(L"__csrf"), ordinary | u | csrf);
        CheckSession(form, user + L"; __csrf=", ordinary | u | sameUser);
        CheckSession(form, matching + L"; MUSIC_A=guest", ordinary | u | csrf | guest | sameUser);
        CheckSession(form, L"theme=fixture", ordinary);
        CheckSession(form, matching + L"; __csrf=conflict", 11 | observed | visible);
        CheckSession(form, L"malformed", 11 | observed | visible);
        CheckSession(form, matching, 0, L"https://example.invalid/eapi/v1/comment/like");
        CheckSession(form, matching, 0, L"https://music.163.com/eapi/v1/comment/like?unused=1");
        CheckSession(form, matching, 0, L"https://music.163.com/eapi/v1/comment/like#other");
        // The fixture was signed for like. The outer header remains observable
        // on unlike, but no signed identity can be reported or compared.
        CheckSession(form, matching, observed | visible | parsed | u | csrf,
                     L"https://music.163.com/eapi/v1/comment/unlike", Op::Unlike);
        std::cout << "PASS: comment read/like/unlike, success bytes, JSON and EAPI, 250 msg/message/placeholder/null, "
                     "server fields, HTTP status, content headers, and redacted reason classes. No network.\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT " << std::hex << static_cast<unsigned>(e.code()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
