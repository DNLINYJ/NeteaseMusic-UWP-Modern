#include "qr_render.h"
#include "qr/qrcodegen.hpp"
#include "../api_research/native/json_int64.h"
#include <winrt/base.h>
#include <winrt/Windows.Data.Json.h>
#include <algorithm>

ncm::QrPixels ncm::RenderQr(std::wstring const& url) {
    auto text = winrt::to_string(url);
    auto qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    unsigned size = static_cast<unsigned>(qr.getSize());
    unsigned scale = std::max(2u, 256u / (size + 8u));
    unsigned width = (size + 8u) * scale;
    QrPixels result{width, std::vector<std::uint32_t>(width * width, 0xFFFFFFFFu)};
    for (unsigned y = 0; y < size; ++y)
        for (unsigned x = 0; x < size; ++x) {
            if (!qr.getModule(x, y)) continue;
            for (unsigned dy = 0; dy < scale; ++dy)
                for (unsigned dx = 0; dx < scale; ++dx)
                    result.bgra[((y + 4) * scale + dy) * width + (x + 4) * scale + dx] = 0xFF000000u;
        }
    return result;
}
#ifndef NCM_VERIFY_RENDER_ONLY
std::wstring ncm::LegacyCallbackHtml(std::wstring const& verifiedJson) {
    // Profile names are untrusted text. Escaping these characters as JSON unicode
    // sequences keeps outerHTML valid JSON without inserting markup or scripts.
    using namespace winrt::Windows::Data::Json;
    auto json = ncm::ParseJsonPreservingInt64(verifiedJson);
    if (json.GetNamedNumber(L"code", 0) != 200 || json.GetNamedString(L"callbackType", L"") != L"Login")
        throw winrt::hresult_invalid_argument(L"Not a verified login callback");
    auto account = json.GetNamedObject(L"account");
    auto profile = json.GetNamedObject(L"profile");
    auto uid = ncm::ExtractExactInt64String(account, L"id");
    auto profileUid = ncm::ExtractExactInt64String(profile, L"userId");
    if (uid.empty() || uid[0] == L'-' || uid == L"0" || uid != profileUid)
        throw winrt::hresult_invalid_argument(L"Inconsistent callback account");
    std::wstring safe;
    for (auto c : ncm::StringifyJsonPreservingInt64(json)) {
        switch (c) {
        case L'<': safe += L"\\u003c"; break;
        case L'>': safe += L"\\u003e"; break;
        case L'&': safe += L"\\u0026"; break;
        default: safe += c;
        }
    }
    return L"<!doctype html><html><head><meta charset='utf-8'></head><body>" + safe + L"</body></html>";
}
#endif
