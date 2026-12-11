// Offline fixture test for login_http.cpp (no network, no user credentials).
#include "login_http.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 1;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}

namespace {
void Check(bool ok, char const* msg) {
    if (!ok) throw std::runtime_error(msg);
}

HttpBufferContent MakeEapiRequestContent(std::wstring const& route, std::wstring const& json) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(md5.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(L"nobody" + route + L"use" + json + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
    auto plain = CryptographicBuffer::ConvertStringToBinary(
        hstring(route + L"-36cd479b6b5-" + json + L"-36cd479b6b5-" + std::wstring(digest)), BinaryStringEncoding::Utf8);
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
    auto hex = std::wstring(CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, plain, nullptr)));
    HttpBufferContent content(
        CryptographicBuffer::ConvertStringToBinary(hstring(L"params=" + hex), BinaryStringEncoding::Utf8));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    return content;
}
} // namespace

int main() {
    init_apartment(apartment_type::multi_threaded);
    try {
        // 1. IdentifyLoginRequest
        Check(ncm::IdentifyLoginRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login"))) == ncm::LoginOperation::Email,
              "email eapi");
        Check(ncm::IdentifyLoginRequest(HttpRequestMessage(
                  HttpMethod::Post(), Uri(L"https://music.163.com/weapi/login"))) == ncm::LoginOperation::Email,
              "email weapi");
        Check(ncm::IdentifyLoginRequest(
                  HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login/cellphone"))) ==
                  ncm::LoginOperation::Phone,
              "phone eapi");
        Check(ncm::IdentifyLoginRequest(
                  HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/weapi/w/login/cellphone"))) ==
                  ncm::LoginOperation::Phone,
              "phone weapi/w");
        Check(ncm::IdentifyLoginRequest(
                  HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/register/anonimous"))) ==
                  ncm::LoginOperation::None,
              "anon ignored");
        Check(ncm::IdentifyLoginRequest(HttpRequestMessage(
                  HttpMethod::Get(), Uri(L"https://music.163.com/eapi/login"))) == ncm::LoginOperation::None,
              "get ignored");

        // 2. Email login: /eapi/login -> /weapi/login + stale cookie strip + e_r re-encryption
        {
            HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login"));
            req.Headers().TryAppendWithoutValidation(
                L"Cookie", L"MUSIC_A=stale_guest; MUSIC_U=stale_user; NMTID=keep123; os=uwp; appver=1.4.1.0");
            req.Content(MakeEapiRequestContent(
                L"/api/login",
                LR"({"username":"fixture@163.com","password":"deadbeef0123456789abcdef01234567","header":{"os":"uwp","MUSIC_A":"stale"},"e_r":true})"));

            auto prepared = ncm::PrepareLoginRequest(req);
            Check(prepared != nullptr, "email prepared");
            Check(prepared.RequestUri().Path() == L"/weapi/login", "email rewritten to weapi");
            auto cookie = std::wstring(prepared.Headers().Lookup(L"Cookie"));
            Check(cookie.find(L"MUSIC_A=") == std::wstring::npos, "stale MUSIC_A stripped");
            Check(cookie.find(L"MUSIC_U=") == std::wstring::npos, "stale MUSIC_U stripped");
            Check(cookie.find(L"NMTID=keep123") != std::wstring::npos, "NMTID preserved");
            Check(prepared.Headers().HasKey(L"Referer") && prepared.Headers().HasKey(L"Origin"), "web headers set");
            auto bodyStr = std::wstring(prepared.Content().ReadAsStringAsync().get());
            Check(bodyStr.find(L"params=") != std::wstring::npos && bodyStr.find(L"encSecKey=") != std::wstring::npos,
                  "weapi form");

            // Simulate plain WEAPI JSON response with 18-digit avatarImgId + redundant cross-domain deletion cookie
            HttpResponseMessage resp(HttpStatusCode::Ok);
            resp.RequestMessage(prepared);
            resp.Headers().TryAppendWithoutValidation(
                L"Set-Cookie", L"MUSIC_U=live_session_1; Domain=.music.163.com; Path=/; HttpOnly, "
                               L"MUSIC_U=; Domain=.163.com; Path=/; Max-Age=0, "
                               L"MUSIC_R_U=grant1; Domain=.music.163.com; Path=/eapi/login/token/refresh; HttpOnly");
            std::wstring rawJson =
                LR"({"code":200,"account":{"id":42},"profile":{"userId":42,"avatarImgId":109951174102570642}})";
            resp.Content(HttpBufferContent(ncm::EncodeEapiResponseRaw(rawJson, false)));

            ncm::ObserveLoginResponse(ncm::LoginOperation::Email, resp, req);
            auto outSetCookie = std::wstring(resp.Headers().Lookup(L"Set-Cookie"));
            Check(outSetCookie.find(L"MUSIC_U=live_session_1") != std::wstring::npos, "live MUSIC_U kept");
            Check(outSetCookie.find(L"Max-Age=0") == std::wstring::npos, "redundant cross-domain deletion stripped");
            Check(outSetCookie.find(L"MUSIC_R_U=grant1") != std::wstring::npos,
                  "MUSIC_R_U preserved for grant capture");
            // Verify response was re-encrypted to match e_r: true AND preserved exact 18-digit ID!
            auto buf = resp.Content().ReadAsBufferAsync().get();
            bool enc{};
            auto decoded = ncm::DecodeEapiResponseRaw(buf, enc);
            Check(enc == true, "re-encrypted for e_r:true caller");
            Check(decoded.find(L"109951174102570642") != std::wstring::npos, "18-digit int64 preserved");
        }

        // 3. Phone password login: /eapi/login/cellphone -> /weapi/w/login/cellphone + deviceId + web cookies + risk
        {
            HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login/cellphone"));
            req.Headers().TryAppendWithoutValidation(L"Cookie", L"MUSIC_A=stale_guest; NMTID=keep456");
            req.Content(MakeEapiRequestContent(
                L"/api/login/cellphone",
                LR"({"phone":"13800138000","password":"deadbeef0123456789abcdef01234567","header":{"os":"uwp","deviceId":"dev-guid-01","MUSIC_A":"stale"},"e_r":true})"));
            auto prepared = ncm::PrepareLoginRequest(req);
            Check(prepared != nullptr, "phone prepared");
            Check(prepared.RequestUri().Path() == L"/weapi/w/login/cellphone", "phone rewritten to weapi/w");
            Check(prepared.Headers().HasKey(L"Referer") && prepared.Headers().HasKey(L"Origin"), "phone web headers");
            auto cookie = std::wstring(prepared.Headers().Lookup(L"Cookie"));
            Check(cookie.find(L"MUSIC_A=") == std::wstring::npos, "phone stale MUSIC_A stripped");
            Check(cookie.find(L"deviceId=dev-guid-01") != std::wstring::npos, "deviceId preserved in Cookie");
            Check(cookie.find(L"NMTID=keep456") != std::wstring::npos, "NMTID preserved in Cookie");
            Check(cookie.find(L"WNMCID=") != std::wstring::npos && cookie.find(L"_ntes_nuid=") != std::wstring::npos,
                  "web session cookies present");
            auto form = std::wstring(prepared.Content().ReadAsStringAsync().get());
            Check(form.find(L"params=") != std::wstring::npos && form.find(L"encSecKey=") != std::wstring::npos,
                  "phone weapi form");

            // Risk-control error keeps original code & message, adds SMS/QR hint, and re-encrypts for e_r:true
            HttpResponseMessage riskResp(HttpStatusCode::Ok);
            riskResp.RequestMessage(prepared);
            riskResp.Content(HttpBufferContent(
                ncm::EncodeEapiResponseRaw(LR"({"code":8821,"message":"您当前的网络环境存在安全风险"})", false)));
            ncm::ObserveLoginResponse(ncm::LoginOperation::Phone, riskResp, req);
            auto buf = riskResp.Content().ReadAsBufferAsync().get();
            bool enc{};
            auto parsedRisk = JsonObject::Parse(hstring(ncm::DecodeEapiResponseRaw(buf, enc)));
            Check(enc == true, "phone response re-encrypted for e_r:true");
            Check(static_cast<int>(parsedRisk.GetNamedNumber(L"code")) == 8821, "risk code preserved");
            auto msg = std::wstring(parsedRisk.GetNamedString(L"message"));
            Check(msg.find(L"您当前的网络环境存在安全风险") != std::wstring::npos, "original risk message kept");
            Check(msg.find(L"短信验证码") != std::wstring::npos && msg.find(L"扫码登录") != std::wstring::npos,
                  "fallback hint appended");
        }

        // 4. Phone SMS captcha login mode (/weapi/w/login/cellphone)
        {
            ncm::SetPendingSmsLogin(L"+86 138-0013-8000", L"1234");
            Check(ncm::HasPendingSmsLogin(L"13800138000"), "sms state normalized match");
            HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/login/cellphone"));
            req.Content(MakeEapiRequestContent(
                L"/api/login/cellphone", LR"({"phone":"13800138000","password":"dummy_placeholder_md5","e_r":false})"));
            auto prepared = ncm::PrepareLoginRequest(req);
            Check(prepared != nullptr, "phone sms prepared");
            Check(prepared.RequestUri().Path() == L"/weapi/w/login/cellphone", "phone sms rewritten to weapi/w");
            auto form = std::wstring(prepared.Content().ReadAsStringAsync().get());
            Check(form.find(L"params=") != std::wstring::npos && form.find(L"encSecKey=") != std::wstring::npos,
                  "phone sms weapi form");

            // Risk-control error in SMS mode points to QR login
            HttpResponseMessage smsRiskResp(HttpStatusCode::Ok);
            smsRiskResp.RequestMessage(prepared);
            smsRiskResp.Content(HttpBufferContent(
                ncm::EncodeEapiResponseRaw(LR"({"code":10004,"message":"当前登录存在安全风险，请稍后再试"})", false)));
            ncm::ObserveLoginResponse(ncm::LoginOperation::Phone, smsRiskResp, req);
            bool smsRiskEnc{};
            auto parsedSmsRisk = JsonObject::Parse(
                hstring(ncm::DecodeEapiResponseRaw(smsRiskResp.Content().ReadAsBufferAsync().get(), smsRiskEnc)));
            Check(std::wstring(parsedSmsRisk.GetNamedString(L"message")).find(L"扫码登录") != std::wstring::npos,
                  "sms risk hint appended");
            Check(ncm::HasPendingSmsLogin(L"13800138000"), "sms state retained on non-200");

            // On code == 200, pending SMS login state must be wiped immediately
            HttpResponseMessage resp(HttpStatusCode::Ok);
            resp.RequestMessage(prepared);
            resp.Content(HttpBufferContent(ncm::EncodeEapiResponseRaw(LR"({"code":200,"account":{"id":7}})", false)));
            ncm::ObserveLoginResponse(ncm::LoginOperation::Phone, resp, req);
            Check(!ncm::HasPendingSmsLogin(L"13800138000"), "sms state cleared on 200");
        }

        // 5. MergeSetCookies cross-domain deletion survival + standalone deletion
        {
            auto merged = ncm::MergeSetCookies(L"", {L"MUSIC_U=live_val; Domain=.music.163.com; Path=/; Max-Age=3600",
                                                     L"MUSIC_U=; Domain=.163.com; Path=/; Max-Age=0"});
            Check(merged == L"MUSIC_U=live_val", "cross-domain deletion must not erase live .music.163.com cookie");
            auto deleted =
                ncm::MergeSetCookies(L"MUSIC_U=old_val", {L"MUSIC_U=; Domain=.music.163.com; Path=/; Max-Age=0"});
            Check(deleted.empty(), "explicit deletion still erases old value");
            auto sameDomainOverwrite =
                ncm::MergeSetCookies(L"", {L"MUSIC_U=v1; Domain=.music.163.com; Path=/",
                                           L"MUSIC_U=; Domain=.music.163.com; Path=/; Max-Age=0"});
            Check(sameDomainOverwrite.empty(), "same-domain later deletion wins");
        }

        std::cout << "PASS: login_http offline test (email WEAPI, e_r, int64, phone EAPI, SMS mode, Set-Cookie "
                     "cross-domain deletion)\n";
        return 0;
    } catch (std::exception const& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "FAIL: unknown exception\n";
        return 1;
    }
}
