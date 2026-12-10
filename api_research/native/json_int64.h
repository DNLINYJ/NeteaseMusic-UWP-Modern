#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cwctype>
#include <string>
#include <string_view>
#include <vector>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>

namespace ncm {

inline constexpr std::wstring_view kProtectedInt64Prefix = L"__NCM_I64__:";
inline constexpr std::wstring_view kEscapedInt64Prefix = L"__NCM_I64_ESC__:";
inline constexpr double kMaxExactDoubleInt = 9007199254740991.0;

inline bool IsValidJsonIntegerLiteral(std::wstring_view text) noexcept {
    if (text.empty()) return false;
    std::size_t pos = 0;
    if (text[pos] == L'-') {
        ++pos;
        if (pos >= text.size()) return false;
    }
    const std::size_t digits = text.size() - pos;
    if (digits == 0 || digits > 20) return false;
    if (digits > 1 && text[pos] == L'0') return false;
    for (std::size_t i = pos; i < text.size(); ++i) {
        if (text[i] < L'0' || text[i] > L'9') return false;
    }
    return true;
}

inline bool IsUnsafeDoubleInteger(std::wstring_view token) noexcept {
    if (!IsValidJsonIntegerLiteral(token)) return false;
    std::wstring_view digits = token.front() == L'-' ? token.substr(1) : token;
    if (digits.size() <= 15) return false;
    if (digits.size() >= 17) return true;
    return digits > L"9007199254740991";
}

namespace detail {

inline bool HexDigitValue(wchar_t c, unsigned& out) noexcept {
    if (c >= L'0' && c <= L'9') {
        out = static_cast<unsigned>(c - L'0');
        return true;
    }
    if (c >= L'a' && c <= L'f') {
        out = static_cast<unsigned>(10 + (c - L'a'));
        return true;
    }
    if (c >= L'A' && c <= L'F') {
        out = static_cast<unsigned>(10 + (c - L'A'));
        return true;
    }
    return false;
}

// Decode up to maxChars characters from the inside of a raw JSON string literal
// so even \u005f-escaped prefixes are detected and escaped safely.
inline std::wstring DecodeJsonStringPrefix(std::wstring_view inner, std::size_t maxChars) {
    std::wstring out;
    out.reserve(std::min(inner.size(), maxChars));
    for (std::size_t i = 0; i < inner.size() && out.size() < maxChars; ++i) {
        wchar_t c = inner[i];
        if (c != L'\\') {
            out.push_back(c);
            continue;
        }
        if (i + 1 >= inner.size()) break;
        wchar_t esc = inner[++i];
        switch (esc) {
        case L'"': out.push_back(L'"'); break;
        case L'\\': out.push_back(L'\\'); break;
        case L'/': out.push_back(L'/'); break;
        case L'b': out.push_back(L'\b'); break;
        case L'f': out.push_back(L'\f'); break;
        case L'n': out.push_back(L'\n'); break;
        case L'r': out.push_back(L'\r'); break;
        case L't': out.push_back(L'\t'); break;
        case L'u': {
            if (i + 4 < inner.size()) {
                unsigned h0{}, h1{}, h2{}, h3{};
                if (HexDigitValue(inner[i + 1], h0) && HexDigitValue(inner[i + 2], h1) &&
                    HexDigitValue(inner[i + 3], h2) && HexDigitValue(inner[i + 4], h3)) {
                    out.push_back(static_cast<wchar_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3));
                    i += 4;
                    break;
                }
            }
            return out;
        }
        default: out.push_back(esc); break;
        }
    }
    return out;
}

inline std::size_t FindJsonStringEnd(std::wstring_view json, std::size_t openQuote) noexcept {
    std::size_t i = openQuote + 1;
    while (i < json.size()) {
        wchar_t c = json[i];
        if (c == L'\\') {
            i += 2;
            continue;
        }
        if (c == L'"') return i;
        ++i;
    }
    return json.size();
}

} // namespace detail

inline std::wstring ProtectLargeJsonIntegers(std::wstring_view rawJson) {
    std::wstring out;
    out.reserve(rawJson.size() + 64);
    std::size_t i = 0;
    const std::size_t n = rawJson.size();
    while (i < n) {
        wchar_t c = rawJson[i];
        if (c == L'"') {
            const std::size_t end = detail::FindJsonStringEnd(rawJson, i);
            if (end >= n) {
                out.append(rawJson.substr(i));
                break;
            }
            const auto inner = rawJson.substr(i + 1, end - i - 1);
            bool needsEscape = false;
            if (!inner.empty() && (inner[0] == L'_' || inner[0] == L'\\')) {
                auto decoded = detail::DecodeJsonStringPrefix(inner, kEscapedInt64Prefix.size());
                if (decoded.starts_with(kProtectedInt64Prefix) || decoded.starts_with(kEscapedInt64Prefix)) {
                    needsEscape = true;
                }
            }
            if (needsEscape) {
                out.push_back(L'"');
                out.append(kEscapedInt64Prefix);
                out.append(inner);
                out.push_back(L'"');
            } else {
                out.append(rawJson.substr(i, end - i + 1));
            }
            i = end + 1;
            continue;
        }
        if (c == L'-' || (c >= L'0' && c <= L'9')) {
            std::size_t j = i;
            if (rawJson[j] == L'-') ++j;
            const std::size_t intStart = j;
            while (j < n && rawJson[j] >= L'0' && rawJson[j] <= L'9')
                ++j;
            bool hasFractionOrExp = false;
            if (j < n && rawJson[j] == L'.') {
                hasFractionOrExp = true;
                ++j;
                while (j < n && rawJson[j] >= L'0' && rawJson[j] <= L'9')
                    ++j;
            }
            if (j < n && (rawJson[j] == L'e' || rawJson[j] == L'E')) {
                hasFractionOrExp = true;
                ++j;
                if (j < n && (rawJson[j] == L'+' || rawJson[j] == L'-')) ++j;
                while (j < n && rawJson[j] >= L'0' && rawJson[j] <= L'9')
                    ++j;
            }
            const auto token = rawJson.substr(i, j - i);
            if (!hasFractionOrExp && j > intStart && IsUnsafeDoubleInteger(token)) {
                out.push_back(L'"');
                out.append(kProtectedInt64Prefix);
                out.append(token);
                out.push_back(L'"');
            } else {
                out.append(token);
            }
            i = j;
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

inline std::wstring RestoreLargeJsonIntegers(std::wstring_view stringifiedJson) {
    std::wstring out;
    out.reserve(stringifiedJson.size());
    std::size_t i = 0;
    const std::size_t n = stringifiedJson.size();
    while (i < n) {
        wchar_t c = stringifiedJson[i];
        if (c == L'"') {
            const std::size_t end = detail::FindJsonStringEnd(stringifiedJson, i);
            if (end >= n) {
                out.append(stringifiedJson.substr(i));
                break;
            }
            const auto inner = stringifiedJson.substr(i + 1, end - i - 1);
            if (inner.starts_with(kProtectedInt64Prefix)) {
                const auto num = inner.substr(kProtectedInt64Prefix.size());
                if (IsValidJsonIntegerLiteral(num)) {
                    out.append(num);
                    i = end + 1;
                    continue;
                }
            } else if (inner.starts_with(kEscapedInt64Prefix)) {
                out.push_back(L'"');
                out.append(inner.substr(kEscapedInt64Prefix.size()));
                out.push_back(L'"');
                i = end + 1;
                continue;
            }
            out.append(stringifiedJson.substr(i, end - i + 1));
            i = end + 1;
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

inline winrt::Windows::Data::Json::JsonObject ParseJsonPreservingInt64(std::wstring_view rawJson) {
    auto protectedJson = ProtectLargeJsonIntegers(rawJson);
    return winrt::Windows::Data::Json::JsonObject::Parse(winrt::hstring(protectedJson));
}

inline bool TryParseJsonPreservingInt64(std::wstring_view rawJson, winrt::Windows::Data::Json::JsonObject& out) {
    auto protectedJson = ProtectLargeJsonIntegers(rawJson);
    return winrt::Windows::Data::Json::JsonObject::TryParse(winrt::hstring(protectedJson), out);
}

inline std::wstring StringifyJsonPreservingInt64(winrt::Windows::Data::Json::JsonObject const& obj) {
    return RestoreLargeJsonIntegers(std::wstring(obj.Stringify()));
}

inline std::wstring ExtractExactInt64String(winrt::Windows::Data::Json::JsonObject const& obj, wchar_t const* key) {
    using namespace winrt::Windows::Data::Json;
    if (!obj || !key || !obj.HasKey(key)) return {};
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() == JsonValueType::String) {
        std::wstring s(val.GetString());
        if (s.starts_with(kProtectedInt64Prefix)) {
            s.erase(0, kProtectedInt64Prefix.size());
        }
        return IsValidJsonIntegerLiteral(s) ? s : std::wstring{};
    }
    if (val.ValueType() == JsonValueType::Number) {
        const double n = val.GetNumber();
        if (std::isfinite(n) && std::floor(n) == n && n >= -kMaxExactDoubleInt && n <= kMaxExactDoubleInt) {
            return std::to_wstring(static_cast<std::int64_t>(n));
        }
        if (std::isfinite(n) && std::fabs(n) <= 9.0e18) {
            return std::to_wstring(static_cast<std::int64_t>(std::llround(n)));
        }
    }
    return {};
}

inline winrt::Windows::Data::Json::IJsonValue MakeExactInt64JsonValue(std::wstring_view digits) {
    using namespace winrt::Windows::Data::Json;
    if (!IsValidJsonIntegerLiteral(digits)) {
        return JsonValue::CreateNumberValue(0);
    }
    if (IsUnsafeDoubleInteger(digits)) {
        std::wstring sentinel;
        sentinel.reserve(kProtectedInt64Prefix.size() + digits.size());
        sentinel.append(kProtectedInt64Prefix);
        sentinel.append(digits);
        return JsonValue::CreateStringValue(winrt::hstring(sentinel));
    }
    return JsonValue::CreateNumberValue(static_cast<double>(std::stoll(std::wstring(digits))));
}

inline std::wstring ExtractPicIdFromUrl(std::wstring_view url) {
    if (url.empty()) return {};
    const auto qPos = url.find_first_of(L"?#");
    const auto path = qPos == std::wstring_view::npos ? url : url.substr(0, qPos);
    const auto slash = path.rfind(L'/');
    if (slash == std::wstring_view::npos || slash + 1 >= path.size()) return {};
    const auto filename = path.substr(slash + 1);
    const auto dot = filename.rfind(L'.');
    if (dot == std::wstring_view::npos || dot == 0 || dot + 1 >= filename.size()) return {};
    const auto stem = filename.substr(0, dot);
    std::wstring ext(filename.substr(dot + 1));
    std::transform(ext.begin(), ext.end(), ext.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    if (ext != L"jpg" && ext != L"jpeg" && ext != L"png" && ext != L"webp") return {};
    if (stem.size() < 15 || stem.size() > 20 || stem[0] == L'0') return {};
    if (!IsValidJsonIntegerLiteral(stem)) return {};
    return std::wstring(stem);
}

inline bool RepairRoundedPicIdsInJsonValue(winrt::Windows::Data::Json::IJsonValue const& value);

inline bool RepairRoundedPicIdsInJsonObject(winrt::Windows::Data::Json::JsonObject const& obj) {
    using namespace winrt::Windows::Data::Json;
    if (!obj) return false;
    bool changed = false;

    auto readStr = [&](wchar_t const* key) -> std::wstring {
        if (!key || !obj.HasKey(key)) return {};
        auto v = obj.GetNamedValue(key);
        return v.ValueType() == JsonValueType::String ? std::wstring(v.GetString()) : std::wstring{};
    };

    auto resolveExactFromSources = [&](wchar_t const* strKey1, wchar_t const* strKey2, wchar_t const* urlKey1,
                                       wchar_t const* urlKey2) -> std::wstring {
        for (wchar_t const* sk : {strKey1, strKey2}) {
            auto s = readStr(sk);
            if (IsUnsafeDoubleInteger(s)) return s;
        }
        for (wchar_t const* uk : {urlKey1, urlKey2}) {
            auto s = ExtractPicIdFromUrl(readStr(uk));
            if (IsUnsafeDoubleInteger(s)) return s;
        }
        return {};
    };

    auto healNumericKey = [&](wchar_t const* numKey, std::wstring const& exactDigits) {
        if (exactDigits.empty() || !obj.HasKey(numKey)) return;
        auto cur = obj.GetNamedValue(numKey);
        std::int64_t approx = 0;
        if (cur.ValueType() == JsonValueType::Number) {
            const double num = cur.GetNumber();
            if (!std::isfinite(num) || num <= kMaxExactDoubleInt || num > 9.0e18) return;
            approx = static_cast<std::int64_t>(std::llround(num));
        } else if (cur.ValueType() == JsonValueType::String) {
            std::wstring s(cur.GetString());
            if (!s.starts_with(kProtectedInt64Prefix)) return;
            s.erase(0, kProtectedInt64Prefix.size());
            if (s == exactDigits || !IsValidJsonIntegerLiteral(s)) return;
            try {
                approx = std::stoll(s);
            } catch (...) {
                return;
            }
        } else {
            return;
        }
        try {
            const std::int64_t exact = std::stoll(exactDigits);
            if (cur.ValueType() == JsonValueType::String && approx == exact) return;
            const std::int64_t diff = approx >= exact ? (approx - exact) : (exact - approx);
            if (diff <= 1024) {
                obj.Insert(numKey, MakeExactInt64JsonValue(exactDigits));
                changed = true;
            }
        } catch (...) {}
    };

    if (obj.HasKey(L"pic") || obj.HasKey(L"picId")) {
        auto exact = resolveExactFromSources(L"pic_str", L"picId_str", L"picUrl", L"blurPicUrl");
        healNumericKey(L"pic", exact);
        healNumericKey(L"picId", exact);
    }
    if (obj.HasKey(L"img1v1Id")) {
        auto exact = resolveExactFromSources(L"img1v1Id_str", nullptr, L"img1v1Url", nullptr);
        healNumericKey(L"img1v1Id", exact);
    }
    if (obj.HasKey(L"coverImgId")) {
        auto exact = resolveExactFromSources(L"coverImgId_str", nullptr, L"coverImgUrl", nullptr);
        healNumericKey(L"coverImgId", exact);
    }
    if (obj.HasKey(L"avatarImgId")) {
        auto exact = resolveExactFromSources(L"avatarImgId_str", L"avatarImgIdStr", L"avatarUrl", nullptr);
        healNumericKey(L"avatarImgId", exact);
    }
    if (obj.HasKey(L"backgroundImgId")) {
        auto exact = resolveExactFromSources(L"backgroundImgId_str", L"backgroundImgIdStr", L"backgroundUrl", nullptr);
        healNumericKey(L"backgroundImgId", exact);
    }

    std::vector<winrt::hstring> keys;
    keys.reserve(obj.Size());
    for (auto const& kv : obj)
        keys.push_back(kv.Key());
    for (auto const& k : keys) {
        if (RepairRoundedPicIdsInJsonValue(obj.GetNamedValue(k))) changed = true;
    }
    return changed;
}

inline bool RepairRoundedPicIdsInJsonValue(winrt::Windows::Data::Json::IJsonValue const& value) {
    using namespace winrt::Windows::Data::Json;
    if (!value) return false;
    bool changed = false;
    if (value.ValueType() == JsonValueType::Object) {
        return RepairRoundedPicIdsInJsonObject(value.GetObject());
    }
    if (value.ValueType() == JsonValueType::Array) {
        for (auto const& item : value.GetArray()) {
            if (RepairRoundedPicIdsInJsonValue(item)) changed = true;
        }
    }
    return changed;
}

} // namespace ncm
