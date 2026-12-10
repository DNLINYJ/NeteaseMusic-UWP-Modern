#include "banner_http.h"
#include <iostream>
#include <stdexcept>
#include <string>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;

namespace {
auto Utf8(std::wstring_view text) {
    return CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
}

CryptographicKey Key() {
    return SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7())
        .CreateSymmetricKey(Utf8(L"e82ckenh8dichen8"));
}

std::wstring MakeEapiForm(std::wstring const& path, JsonObject const& payload) {
    auto text = std::wstring(payload.Stringify());
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = std::wstring(CryptographicBuffer::EncodeToHexString(
        md5.HashData(Utf8(L"nobody" + path + L"use" + text + L"md5forencrypt"))));
    auto plain = path + L"-36cd479b6b5-" + text + L"-36cd479b6b5-" + digest;
    auto enc = CryptographicEngine::Encrypt(Key(), Utf8(plain), nullptr);
    return L"params=" + std::wstring(CryptographicBuffer::EncodeToHexString(enc));
}

JsonObject DecodeEapiForm(std::wstring const& form, std::wstring const& expectedPath) {
    if (!form.starts_with(L"params=")) throw std::runtime_error("missing params=");
    auto bin = CryptographicBuffer::DecodeFromHexString(hstring(form.substr(7)));
    auto plain = std::wstring(CryptographicBuffer::ConvertBinaryToString(
        BinaryStringEncoding::Utf8, CryptographicEngine::Decrypt(Key(), bin, nullptr)));
    std::wstring sep = L"-36cd479b6b5-";
    auto first = plain.find(sep), last = plain.rfind(sep);
    if (first == plain.npos || first == last || plain.substr(0, first) != expectedPath)
        throw std::runtime_error("wrong route");
    auto body = plain.substr(first + sep.size(), last - first - sep.size());
    return JsonObject::Parse(hstring(body));
}

void Assert(bool cond, char const* msg) {
    if (!cond) throw std::runtime_error(msg);
}

HttpRequestMessage MakeRequest(std::wstring const& url, std::wstring const& form) {
    HttpRequestMessage req(HttpMethod::Post(), Uri(hstring(url)));
    HttpBufferContent content(Utf8(form));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    req.Content(content);
    req.Headers().TryAppendWithoutValidation(L"User-Agent", L"Mozilla/5.0");
    return req;
}
} // namespace

int main() {
    init_apartment();
    try {
        // 1. Batch request with /api/v2/banner/get clientType="uwp" + sibling endpoints + header
        JsonObject subBanner;
        subBanner.SetNamedValue(L"withProgramInfo", JsonValue::CreateStringValue(L"True"));
        subBanner.SetNamedValue(L"imageSizeType", JsonValue::CreateNullValue());
        subBanner.SetNamedValue(L"clientType", JsonValue::CreateStringValue(L"uwp"));

        JsonObject headerObj;
        headerObj.SetNamedValue(L"os", JsonValue::CreateStringValue(L"uwp"));
        headerObj.SetNamedValue(L"appver", JsonValue::CreateStringValue(L"1.4.1"));

        JsonObject batchPayload;
        batchPayload.SetNamedValue(L"/api/v2/banner/get", JsonValue::CreateStringValue(subBanner.Stringify()));
        batchPayload.SetNamedValue(L"/api/personalized/playlist", JsonValue::CreateStringValue(L"{\"limit\":6}"));
        batchPayload.SetNamedValue(L"header", JsonValue::CreateStringValue(headerObj.Stringify()));

        auto batchForm = MakeEapiForm(L"/api/batch", batchPayload);
        auto batchReq = MakeRequest(L"https://music.163.com/eapi/batch", batchForm);
        Assert(ncm::RewriteBannerClientType(batchReq), "batch request should rewrite");

        auto rewrittenForm = std::wstring(batchReq.Content().ReadAsStringAsync().get());
        auto decoded = DecodeEapiForm(rewrittenForm, L"/api/batch");
        auto decodedBanner = JsonObject::Parse(decoded.GetNamedString(L"/api/v2/banner/get"));
        Assert(decodedBanner.GetNamedString(L"clientType") == L"ipad", "banner clientType must become ipad");
        Assert(decodedBanner.GetNamedString(L"withProgramInfo") == L"True", "withProgramInfo preserved");
        Assert(decoded.GetNamedString(L"/api/personalized/playlist") == L"{\"limit\":6}", "sibling route untouched");
        auto decodedHeader = JsonObject::Parse(decoded.GetNamedString(L"header"));
        Assert(decodedHeader.GetNamedString(L"os") == L"uwp", "header.os must stay uwp");

        // Idempotent: second call returns false
        Assert(!ncm::RewriteBannerClientType(batchReq), "already-ipad batch must be no-op");

        // 2. Direct /eapi/v2/banner/get rewrite
        auto directForm = MakeEapiForm(L"/api/v2/banner/get", subBanner);
        auto directReq = MakeRequest(L"https://music.163.com/eapi/v2/banner/get", directForm);
        Assert(ncm::RewriteBannerClientType(directReq), "direct request should rewrite");
        auto decodedDirect =
            DecodeEapiForm(std::wstring(directReq.Content().ReadAsStringAsync().get()), L"/api/v2/banner/get");
        Assert(decodedDirect.GetNamedString(L"clientType") == L"ipad", "direct clientType must become ipad");

        // 3. Batch without banner route -> no-op
        JsonObject otherBatch;
        otherBatch.SetNamedValue(L"/api/personalized/playlist", JsonValue::CreateStringValue(L"{\"limit\":6}"));
        auto otherReq = MakeRequest(L"https://music.163.com/eapi/batch", MakeEapiForm(L"/api/batch", otherBatch));
        Assert(!ncm::RewriteBannerClientType(otherReq), "non-banner batch must be no-op");

        // 4. Non-banner path & tampered checksum -> fail-safe no-op
        auto unrelatedReq = MakeRequest(L"https://music.163.com/eapi/user/playlist", batchForm);
        Assert(!ncm::RewriteBannerClientType(unrelatedReq), "unrelated path must be no-op");
        Assert(!ncm::RewriteBannerEapiForm(L"params=deadbeef", L"/api/batch").has_value(), "bad ciphertext no-op");

        // 5. Live public round-trip of the EXACT rewritten WinRT HttpRequestMessage against music.163.com
        HttpClient client;
        auto resp = client.SendRequestAsync(batchReq).get();
        Assert(static_cast<unsigned>(resp.StatusCode()) == 200, "live /eapi/batch HTTP 200");
        auto rawBuf = resp.Content().ReadAsBufferAsync().get();
        std::wstring respText;
        try {
            respText = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, rawBuf));
            JsonObject::Parse(hstring(respText));
        } catch (...) {
            auto decBuf = CryptographicEngine::Decrypt(Key(), rawBuf, nullptr);
            respText = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, decBuf));
        }
        auto respJson = JsonObject::Parse(hstring(respText));
        Assert(respJson.GetNamedNumber(L"code") == 200, "live batch envelope code 200");
        auto bannerRespVal = respJson.GetNamedValue(L"/api/v2/banner/get");
        auto bannerResp = bannerRespVal.ValueType() == JsonValueType::String
                              ? JsonObject::Parse(bannerRespVal.GetString())
                              : bannerRespVal.GetObject();
        auto banners = bannerResp.GetNamedArray(L"banners");
        Assert(banners.Size() > 0, "live banners non-empty");
        auto first = banners.GetObjectAt(0);
        auto bannerId = std::wstring(first.GetNamedString(L"bannerId", L""));
        auto pic = std::wstring(first.GetNamedString(L"pic", L""));
        auto titleColor = std::wstring(first.GetNamedString(L"titleColor", L""));
        Assert(!pic.empty(), "live ipad banner has pic field");
        Assert(!titleColor.empty(), "live ipad banner has non-empty titleColor");
        Assert(bannerId != L"1752060143505921", "must not return frozen 2025-07-09 uwp banner");

        std::wcout << L"PASS: count=" << banners.Size() << L" first_bannerId=" << bannerId << L" titleColor="
                   << titleColor << L" counters=[" << NcmBannerCounters[0].load() << L"," << NcmBannerCounters[1].load()
                   << L"," << NcmBannerCounters[2].load() << L"," << NcmBannerCounters[3].load() << L"]\n";
        return 0;
    } catch (std::exception const& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    } catch (hresult_error const& e) {
        std::wcerr << L"FAIL HRESULT " << std::hex << e.code().value << L": " << e.message().c_str() << L"\n";
        return 1;
    }
}
