#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "comment_verify.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>

using namespace winrt;
using namespace Windows::Data::Json;

namespace {
using namespace ncm;
constexpr std::wstring_view verifyPage = L"https://st.music.163.com/encrypt-pages?";
constexpr std::wstring_view verifyOrigin = L"https://st.music.163.com";

bool CleanField(std::wstring_view text) {
    return !text.empty() && text.size() <= 4096 &&
           std::none_of(text.begin(), text.end(), [](wchar_t c) { return c <= L' ' || c == 127; });
}

std::wstring Field(IJsonValue const& value, bool allowNumber = false) {
    if (!value) return {};
    if (allowNumber && value.ValueType() == JsonValueType::Number) {
        double n = value.GetNumber();
        if (std::isfinite(n) && n >= 0 && n <= 9007199254740991.0 && n == std::floor(n))
            return std::to_wstring(static_cast<std::uint64_t>(n));
    }
    if (value.ValueType() != JsonValueType::String) return {};
    std::wstring s(value.GetString());
    return CleanField(s) ? s : std::wstring{};
}

std::optional<int> BusinessCode(JsonObject const& object) {
    auto value = object.GetNamedValue(L"code", nullptr);
    if (!value) return {};
    if (value.ValueType() == JsonValueType::Number) {
        double n = value.GetNumber();
        if (std::isfinite(n) && n == std::floor(n) && n >= (std::numeric_limits<int>::min)() &&
            n <= (std::numeric_limits<int>::max)())
            return static_cast<int>(n);
        return {};
    }
    if (value.ValueType() != JsonValueType::String) return {};
    auto s = value.GetString();
    if (s.empty() || s.size() > 11) return {};
    auto ascii = to_string(s);
    int code{};
    auto end = ascii.data() + ascii.size();
    auto [after, error] = std::from_chars(ascii.data(), end, code);
    if (error == std::errc{} && after == end) return code;
    return {};
}

bool HexDigit(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
}

bool OpaqueQueryValue(std::wstring_view text) {
    if (!CleanField(text) || text.starts_with(L"//") || text.find_first_of(L":?#\\{}[]<>;") != text.npos) return false;
    // An opaque ID can end in base64 padding, but cannot be a nested query.
    auto equals = text.find(L'=');
    if (equals != text.npos && text.find_first_not_of(L'=', equals) != text.npos) return false;
    for (size_t i = 0; i + 2 < text.size(); ++i)
        if (text[i] == L'%' && HexDigit(text[i + 1]) && HexDigit(text[i + 2])) return false;
    return true;
}

bool VerificationQuery(std::wstring_view query) {
    constexpr std::array<std::wstring_view, 5> names{L"qrCode", L"verifyId", L"verifyType", L"verifyToken", L"params"};
    std::array<bool, names.size()> seen{};
    while (true) {
        auto end = query.find(L'&');
        auto pair = query.substr(0, end);
        auto equal = pair.find(L'=');
        if (equal == pair.npos) return false;
        auto key = pair.substr(0, equal);
        auto pos = std::find(names.begin(), names.end(), key);
        if (pos == names.end() || seen[pos - names.begin()]) return false;
        seen[pos - names.begin()] = true;
        auto encoded = pair.substr(equal + 1);
        for (size_t i = 0; i < encoded.size(); ++i) {
            if (encoded[i] != L'%') continue;
            if (i + 2 >= encoded.size() || !HexDigit(encoded[i + 1]) || !HexDigit(encoded[i + 2])) return false;
            i += 2;
        }
        auto value = Windows::Foundation::Uri::UnescapeComponent(hstring(encoded));
        if (key == L"params") {
            JsonObject params{nullptr};
            if (!JsonObject::TryParse(value, params) || params.Size() != 2 ||
                !OpaqueQueryValue(Field(params.GetNamedValue(L"event_id", nullptr), true)) ||
                !OpaqueQueryValue(Field(params.GetNamedValue(L"sign", nullptr))))
                return false;
        } else if (!OpaqueQueryValue(value))
            return false;
        if (end == query.npos) return seen[0];
        query.remove_prefix(end + 1);
    }
}

bool TrustedPage(std::wstring_view url) {
    if (url.size() <= verifyPage.size() || url.size() > 8192) return false;
    for (size_t i = 0; i < verifyPage.size(); ++i) {
        wchar_t c = url[i];
        if (i < verifyOrigin.size() && c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (c != verifyPage[i]) return false;
    }
    if (std::any_of(url.begin(), url.end(), [](wchar_t c) { return c <= L' ' || c >= 127 || c == L'\\' || c == L'#'; }))
        return false;
    try {
        return VerificationQuery(url.substr(verifyPage.size()));
    } catch (hresult_error const&) {
        return false;
    }
}

JsonObject ObjectField(JsonObject const& src, wchar_t const* key, bool acceptJsonText = false) {
    auto v = src.GetNamedValue(key, nullptr);
    if (v && v.ValueType() == JsonValueType::Object) return v.GetObject();
    JsonObject result{nullptr};
    if (acceptJsonText && v && v.ValueType() == JsonValueType::String) {
        auto text = v.GetString();
        if (text.size() <= 16384 && JsonObject::TryParse(text, result)) return result;
    }
    return nullptr;
}

std::optional<CommentChallenge> ReadChallenge(JsonObject const& source) {
    CommentChallenge c;
    auto url = source.GetNamedValue(L"verifyUrl", nullptr);
    if (url && url.ValueType() == JsonValueType::String && TrustedPage(url.GetString())) {
        c.verifyUrl = url.GetString();
        return c;
    }
    c.verifyId = Field(source.GetNamedValue(L"verifyId", nullptr), true);
    c.verifyType = Field(source.GetNamedValue(L"verifyType", nullptr), true);
    c.verifyToken = Field(source.GetNamedValue(L"verifyToken", nullptr));
    auto params = ObjectField(source, L"params", true);
    if (c.verifyId.empty() || c.verifyType.empty() || c.verifyToken.empty() || !params) return std::nullopt;
    auto eventId = params.GetNamedValue(L"event_id", nullptr);
    auto sign = params.GetNamedValue(L"sign", nullptr);
    if (Field(eventId, true).empty() || Field(sign).empty()) return std::nullopt;
    JsonObject selected;
    selected.SetNamedValue(L"event_id", eventId);
    selected.SetNamedValue(L"sign", sign);
    c.paramsJson = selected.Stringify();
    return c;
}

std::wstring Escape(std::wstring const& s) {
    constexpr wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring encoded;
    for (unsigned char c : to_string(s)) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~')
            encoded += static_cast<wchar_t>(c);
        else {
            encoded += L'%';
            encoded += hex[c >> 4];
            encoded += hex[c & 15];
        }
    }
    return encoded;
}

CommentVerifyStatus Status(JsonObject const& data) {
    auto state = data.GetNamedValue(L"qrCodeStatus", nullptr);
    auto detail = data.GetNamedValue(L"detailReason", nullptr);
    if (!state || !detail || state.ValueType() != JsonValueType::Number || detail.ValueType() != JsonValueType::Number)
        return CommentVerifyStatus::Unknown;
    auto status = state.GetNumber();
    auto reason = detail.GetNumber();
    if (status == 0 && reason == 303) return CommentVerifyStatus::AccountMismatch;
    if (reason != 0) return CommentVerifyStatus::Unknown;
    if (status == 0) return CommentVerifyStatus::Waiting;
    if (status == 10) return CommentVerifyStatus::Scanned;
    if (status == 20) return CommentVerifyStatus::Verified;
    if (status == 21) return CommentVerifyStatus::Expired;
    return CommentVerifyStatus::Unknown;
}
} // namespace

std::optional<ncm::CommentChallenge> ncm::ParseCommentChallenge(JsonObject const& response) {
    if (!response) return std::nullopt;
    auto code = BusinessCode(response);
    if (!code || *code == 200 || *code == 301 || *code == 302 || *code == 401) return std::nullopt;
    if (auto root = ReadChallenge(response)) return root;
    auto data = ObjectField(response, L"data");
    return data ? ReadChallenge(data) : std::nullopt;
}

ncm::CommentVerificationQr ncm::BeginCommentVerification(CommentChallenge const& c,
                                                         CommentVerificationPost const& post) {
    if (!c.verifyUrl.empty()) {
        if (!TrustedPage(c.verifyUrl)) throw hresult_invalid_argument();
        return {{}, c.verifyUrl};
    }
    if (!post || c.verifyId.empty() || c.verifyType.empty() || c.verifyToken.empty() || c.paramsJson.empty())
        throw hresult_invalid_argument();
    JsonObject data;
    data.SetNamedValue(L"verifyConfigId", JsonValue::CreateStringValue(c.verifyId));
    data.SetNamedValue(L"verifyType", JsonValue::CreateStringValue(c.verifyType));
    data.SetNamedValue(L"token", JsonValue::CreateStringValue(c.verifyToken));
    data.SetNamedValue(L"params", JsonValue::CreateStringValue(c.paramsJson));
    data.SetNamedValue(L"size", JsonValue::CreateNumberValue(150));
    auto reply = post(L"/api/frontrisk/verify/getqrcode", data);
    if (!reply || BusinessCode(reply) != 200) throw hresult_error(E_FAIL);
    auto payload = ObjectField(reply, L"data");
    std::wstring qr = payload ? Field(payload.GetNamedValue(L"qrCode", nullptr)) : std::wstring{};
    if (qr.empty()) throw hresult_error(E_FAIL);
    auto url = std::wstring(verifyPage) + L"qrCode=" + Escape(qr) + L"&verifyToken=" + Escape(c.verifyToken) +
               L"&verifyId=" + Escape(c.verifyId) + L"&verifyType=" + Escape(c.verifyType) + L"&params=" +
               Escape(c.paramsJson);
    return {qr, std::move(url)};
}

ncm::CommentVerifyStatus ncm::CheckCommentVerification(CommentVerificationQr const& qr,
                                                       CommentVerificationPost const& post) {
    if (!post || qr.qrCode.empty()) return CommentVerifyStatus::Unknown;
    JsonObject data;
    data.SetNamedValue(L"qrCode", JsonValue::CreateStringValue(qr.qrCode));
    auto reply = post(L"/api/frontrisk/verify/qrcodestatus", data);
    if (!reply || BusinessCode(reply) != 200) return CommentVerifyStatus::Unknown;
    if (!reply.HasKey(L"data")) return Status(reply);
    auto payload = ObjectField(reply, L"data");
    if (!payload) return CommentVerifyStatus::Unknown;
    auto result = Status(payload);
    // A second, inconsistent result cannot confirm the user's verification.
    if ((reply.HasKey(L"qrCodeStatus") || reply.HasKey(L"detailReason")) && Status(reply) != result)
        return CommentVerifyStatus::Unknown;
    return result;
}
