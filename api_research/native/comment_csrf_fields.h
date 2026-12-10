#pragma once
#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>

namespace ncm::comment_fields {
using namespace winrt::Windows::Data::Json;
using Text = std::wstring_view;
struct Span {
    size_t begin, end;
};

// The WinRT JSON parser validates each object. Use source offsets for the edit
// because serializing a parsed object would round 64-bit numeric comment IDs.
inline size_t EndString(Text source, size_t pos) {
    for (++pos; pos < source.size(); ++pos) {
        if (source[pos] == L'"') return pos + 1;
        if (source[pos] == L'\\') ++pos;
    }
    throw winrt::hresult_invalid_argument();
}

inline std::map<std::wstring, Span> Members(Text source) {
    std::map<std::wstring, Span> result;
    constexpr Text whitespace = L" \t\r\n";
    auto pos = source.find_first_not_of(whitespace);
    if (pos == source.npos || source[pos] != L'{') throw winrt::hresult_invalid_argument();
    for (;;) {
        pos = source.find_first_not_of(whitespace, pos + 1);
        if (pos == source.npos) throw winrt::hresult_invalid_argument();
        if (source[pos] == L'}') return result;
        if (source[pos] != L'"') throw winrt::hresult_invalid_argument();
        auto afterKey = EndString(source, pos);
        auto key = JsonValue::Parse(winrt::hstring(source.substr(pos, afterKey - pos))).GetString();
        auto colon = source.find_first_not_of(whitespace, afterKey);
        if (colon == source.npos || source[colon] != L':') throw winrt::hresult_invalid_argument();
        auto begin = source.find_first_not_of(whitespace, colon + 1);
        size_t depth = 0;
        for (pos = begin; pos < source.size(); ++pos) {
            auto c = source[pos];
            if (c == L'"')
                pos = EndString(source, pos) - 1;
            else if (c == L'{' || c == L'[')
                ++depth;
            else if (depth && (c == L'}' || c == L']'))
                --depth;
            else if (!depth && (c == L'}' || c == L','))
                break;
        }
        if (pos == source.size() || begin == source.npos) throw winrt::hresult_invalid_argument();
        auto end = source.find_last_not_of(whitespace, pos - 1) + 1;
        if (!result.emplace(std::wstring(key), Span{begin, end}).second) throw winrt::hresult_invalid_argument();
        if (source[pos] == L'}') return result;
    }
}

// Map a UTF-16 offset inside a JSON string to its offset in the original
// escaped literal. Existing escapes elsewhere in the header stay intact.
inline size_t LiteralOffset(Text literal, size_t offset) {
    size_t pos = 1;
    for (size_t i = 0; i < offset; ++i) {
        if (pos >= literal.size() - 1) throw winrt::hresult_invalid_argument();
        if (literal[pos] == L'\\')
            pos += literal[pos + 1] == L'u' ? 6 : 2;
        else
            ++pos;
    }
    if (pos >= literal.size()) throw winrt::hresult_invalid_argument();
    return pos;
}

inline std::optional<std::wstring> WithCsrf(std::wstring payload, std::wstring const& user, std::wstring const& csrf) {
    auto root = JsonObject::Parse(winrt::hstring(payload));
    auto members = Members(payload);
    auto headerAt = members.at(L"header");
    auto raw = Text(payload).substr(headerAt.begin, headerAt.end - headerAt.begin);
    auto value = root.GetNamedValue(L"header");
    const bool quoted = value.ValueType() == JsonValueType::String;
    std::wstring decoded = quoted ? std::wstring(value.GetString()) : std::wstring(raw);
    auto header = quoted ? JsonObject::Parse(winrt::hstring(decoded)) : value.GetObject();
    auto fields = Members(decoded);
    if (user.empty() || csrf.empty() || header.GetNamedString(L"MUSIC_U") != user ||
        (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A").empty()))
        return {};
    if (root.HasKey(L"csrf_token")) {
        auto token = root.GetNamedString(L"csrf_token");
        if (!token.empty() && token != csrf) return {};
    }
    auto thread = root.GetNamedString(L"threadId");
    auto id = members.at(L"commentId");
    Text idText = Text(payload).substr(id.begin, id.end - id.begin);
    if (idText.size() >= 2 && idText.front() == L'"' && idText.back() == L'"')
        idText = idText.substr(1, idText.size() - 2);
    if (thread.empty() || idText.empty() || idText.find_first_not_of(L"0123456789") != Text::npos ||
        idText.find_first_not_of(L'0') == Text::npos)
        return {};

    auto escaped = std::wstring(JsonValue::CreateStringValue(winrt::hstring(csrf)).Stringify());
    size_t begin = 0, end = 0;
    if (auto existing = fields.find(L"__csrf"); existing != fields.end()) {
        if (!header.GetNamedString(L"__csrf").empty()) return {};
        begin = existing->second.begin;
        end = existing->second.end;
    } else {
        begin = end = decoded.find(L'{') + 1;
        escaped = L"\"__csrf\":" + escaped + L",";
    }
    if (quoted) {
        begin = LiteralOffset(raw, begin);
        end = LiteralOffset(raw, end);
        auto literal = std::wstring(JsonValue::CreateStringValue(winrt::hstring(escaped)).Stringify());
        escaped = literal.substr(1, literal.size() - 2);
    }
    payload.replace(headerAt.begin + begin, end - begin, escaped);
    return payload;
}

inline std::optional<std::wstring> AmendEapiHeader(std::wstring payload, std::wstring const& user,
                                                   std::wstring const& csrf, std::wstring const& newAppver) {
    auto root = JsonObject::Parse(winrt::hstring(payload));
    auto members = Members(payload);
    auto headerAt = members.at(L"header");
    auto raw = Text(payload).substr(headerAt.begin, headerAt.end - headerAt.begin);
    auto value = root.GetNamedValue(L"header");
    const bool quoted = value.ValueType() == JsonValueType::String;
    std::wstring decoded = quoted ? std::wstring(value.GetString()) : std::wstring(raw);
    auto header = quoted ? JsonObject::Parse(winrt::hstring(decoded)) : value.GetObject();
    auto fields = Members(decoded);
    if (!user.empty()) {
        if (header.GetNamedString(L"MUSIC_U", L"") != user ||
            (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A", L"").empty()))
            return {};
        if (!csrf.empty() && root.HasKey(L"csrf_token")) {
            auto token = root.GetNamedString(L"csrf_token", L"");
            if (!token.empty() && token != csrf) return {};
        }
    }
    struct Edit {
        size_t begin, end;
        std::wstring text;
    };
    std::vector<Edit> edits;
    std::wstring prefixInsert;
    if (!csrf.empty()) {
        auto escaped = std::wstring(JsonValue::CreateStringValue(winrt::hstring(csrf)).Stringify());
        if (auto it = fields.find(L"__csrf"); it != fields.end()) {
            auto current = header.GetNamedString(L"__csrf", L"");
            if (!current.empty() && current != csrf) return {};
            if (current.empty()) edits.push_back({it->second.begin, it->second.end, std::move(escaped)});
        } else {
            prefixInsert += L"\"__csrf\":" + escaped + L",";
        }
    }
    if (!newAppver.empty()) {
        auto escaped = std::wstring(JsonValue::CreateStringValue(winrt::hstring(newAppver)).Stringify());
        if (auto it = fields.find(L"appver"); it != fields.end()) {
            auto current = header.GetNamedString(L"appver", L"");
            if (current != newAppver) edits.push_back({it->second.begin, it->second.end, std::move(escaped)});
        } else {
            prefixInsert += L"\"appver\":" + escaped + L",";
        }
    }
    if (!prefixInsert.empty()) {
        auto brace = decoded.find(L'{');
        if (brace == std::wstring::npos) return {};
        if (fields.empty()) prefixInsert.pop_back();
        edits.push_back({brace + 1, brace + 1, std::move(prefixInsert)});
    }
    if (edits.empty()) return {};
    std::sort(edits.begin(), edits.end(), [](Edit const& a, Edit const& b) { return a.begin > b.begin; });
    for (size_t i = 0; i + 1 < edits.size(); ++i) {
        if (edits[i].begin < edits[i + 1].end) return {};
    }
    for (auto const& edit : edits)
        decoded.replace(edit.begin, edit.end - edit.begin, edit.text);
    (void)JsonObject::Parse(winrt::hstring(decoded));
    auto replacement =
        quoted ? std::wstring(JsonValue::CreateStringValue(winrt::hstring(decoded)).Stringify()) : decoded;
    payload.replace(headerAt.begin, headerAt.end - headerAt.begin, replacement);
    return payload;
}
} // namespace ncm::comment_fields
