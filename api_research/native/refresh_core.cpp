#include "refresh_core.h"
#include "comment_csrf_fields.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cwctype>
#include <limits>
#include <set>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;

namespace {
std::wstring Trim(std::wstring_view input) {
    auto first = input.find_first_not_of(L" \t");
    if (first == input.npos) return {};
    auto last = input.find_last_not_of(L" \t");
    return std::wstring(input.substr(first, last - first + 1));
}
std::wstring Lower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return value;
}
bool Token(wchar_t c) {
    return c > 32 && c < 127 && std::wstring_view(L"()<>@,;:\\\"/[]?={} \t").find(c) == std::wstring_view::npos;
}
bool Name(std::wstring_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), Token);
}
void ValidateHeader(std::wstring_view input) {
    if (input.find_first_of(L"\r\n") != input.npos)
        throw hresult_invalid_argument(L"Cookie header contains a line break");
}
int NumericField(JsonObject const& object, wchar_t const* key) {
    if (!object.HasKey(key)) return -1;
    auto value = object.GetNamedValue(key);
    if (value.ValueType() == JsonValueType::Number) {
        auto number = value.GetNumber();
        if (!std::isfinite(number) || std::trunc(number) != number || number < (std::numeric_limits<int>::min)() ||
            number > (std::numeric_limits<int>::max)())
            return -1;
        return static_cast<int>(number);
    }
    if (value.ValueType() != JsonValueType::String) return -1;
    const std::wstring text(value.GetString());
    try {
        std::size_t used = 0;
        auto number = std::stoi(text, &used, 10);
        return used == text.size() ? number : -1;
    } catch (std::invalid_argument const&) {
        return -1;
    } catch (std::out_of_range const&) {
        return -1;
    }
}
int InnerCode(JsonObject const& body) {
    auto result = NumericField(body, L"bizCode");
    if (result != -1 || !body.HasKey(L"data")) return result;
    auto data = body.GetNamedValue(L"data");
    return data.ValueType() == JsonValueType::Object ? NumericField(data.GetObject(), L"bizCode") : -1;
}
std::vector<std::wstring> Parts(std::wstring const& input) {
    std::vector<std::wstring> result;
    std::size_t start{};
    bool quoted = false;
    for (std::size_t i = 0; i <= input.size(); ++i) {
        if (i < input.size() && input[i] == L'"') quoted = !quoted;
        if (i == input.size() || (input[i] == L';' && !quoted)) {
            result.push_back(Trim(std::wstring_view(input).substr(start, i - start)));
            start = i + 1;
        }
    }
    if (quoted) throw hresult_invalid_argument(L"Unterminated cookie quote");
    return result;
}
std::pair<std::wstring, std::wstring> Pair(std::wstring const& part) {
    auto equal = part.find(L'=');
    if (equal == part.npos) return {Trim(part), L""};
    return {Trim(std::wstring_view(part).substr(0, equal)), Trim(std::wstring_view(part).substr(equal + 1))};
}
enum class DomainScope { Music, Parent, Issuer, HostOnly, Other };
enum class PathScope { Root, Scoped, Default };

// Bits for diagnostics only. They never change cookie path matching.
unsigned PathFlag(std::wstring const& path) {
    if (path == L"/") return 1u;
    if (path == L"/api" || path == L"/api/") return 2u;
    if (path == L"/eapi" || path == L"/eapi/") return 4u;
    if (path == L"/weapi" || path == L"/weapi/") return 8u;
    return path.empty() ? 32u : 16u;
}

// Refresh and the old application's flat cookie dictionary use the same HTTPS
// origin. A host-only cookie therefore belongs to music.163.com. Attributes
// naming sibling hosts, subdomains or public suffixes are not portable.
DomainScope ClassifyDomain(std::wstring value) {
    value = Lower(Trim(value));
    if (!value.empty() && value.front() == L'.') value.erase(0, 1);
    if (value == L"music.163.com") return DomainScope::Music;
    if (value == L"163.com") return DomainScope::Parent;
    if (value == L"interfacepc.music.163.com" || value == L"interface.music.163.com") return DomainScope::Issuer;
    return DomainScope::Other;
}
struct ParsedSetCookie {
    std::wstring name, value;
    bool accepted{true}, erase{};
    DomainScope domain{DomainScope::HostOnly};
    PathScope path{PathScope::Default};
    unsigned pathFlag{32};
    std::wstring pathValue;
};
ParsedSetCookie ParseSetCookie(std::wstring const& line) {
    ValidateHeader(line);
    auto parts = Parts(line);
    auto [name, value] = Pair(parts.at(0));
    if (!Name(name) || parts[0].find(L'=') == std::wstring::npos)
        throw hresult_invalid_argument(L"Invalid Set-Cookie name/value");
    ParsedSetCookie result{name, value, true, false};
    bool maxAgeSeen = false;
    bool expiresPast = false;
    for (std::size_t i = 1; i < parts.size(); ++i) {
        auto [key, attribute] = Pair(parts[i]);
        key = Lower(key);
        if (key == L"domain") {
            result.domain = attribute.empty() ? DomainScope::HostOnly : ClassifyDomain(attribute);
        } else if (key == L"path") {
            result.pathValue = attribute;
            result.pathFlag = PathFlag(attribute);
            if (attribute == L"/")
                result.path = PathScope::Root;
            else if (attribute.empty() || attribute.front() != L'/')
                result.path = PathScope::Default;
            else
                result.path = PathScope::Scoped;
        } else if (key == L"max-age") {
            std::size_t consumed{};
            try {
                auto seconds = std::stoll(attribute, &consumed);
                if (consumed != attribute.size()) throw std::invalid_argument("bad max-age");
                result.erase = seconds <= 0;
                maxAgeSeen = true;
            } catch (std::exception const&) {
                throw hresult_invalid_argument(L"Invalid cookie Max-Age");
            }
        } else if (key == L"expires") {
            Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue date{nullptr};
            if (Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue::TryParse(hstring(attribute), date) &&
                date.Date())
                expiresPast = date.Date().Value() <= clock::now();
        }
    }
    if (!maxAgeSeen) result.erase = expiresPast;
    // General merge/ack callers operate on cookies for their own origin.
    // The network refresh path below also verifies the actual issuing host and
    // requires an explicitly root-scoped path before passing any record here.
    result.accepted = (result.domain == DomainScope::HostOnly || result.domain == DomainScope::Music ||
                       result.domain == DomainScope::Parent) &&
                      result.path != PathScope::Scoped;
    return result;
}

struct ScopedRecord {
    ParsedSetCookie cookie;
    std::wstring original;
};

std::vector<ScopedRecord> SelectRefreshCookies(std::vector<std::wstring> const& lines,
                                               std::array<std::uint32_t, 16>& counts, unsigned& userDomainFlags,
                                               unsigned& userPathFlags, JsonArray const& refreshOnlyUpdates,
                                               std::array<std::uint32_t, 8>& refreshOnlyCounts,
                                               std::uint32_t& webRefreshOnlyReceived, bool issuerSubdomain) {
    // Simulate replacement by (name, effective domain, path). If both eligible domains
    // have a live record, use the narrower one for the legacy single-value map.
    std::map<std::wstring, std::map<DomainScope, ScopedRecord>> byName;
    std::uint32_t eligible = 0;
    for (auto const& line : lines) {
        auto cookie = ParseSetCookie(line);
        bool isUser = cookie.name == L"MUSIC_U";
        if (isUser) {
            userPathFlags |= cookie.pathFlag;
            userDomainFlags |= 1u << static_cast<unsigned>(cookie.domain);
        }
        ++counts[isUser ? 0 : cookie.name == L"__csrf" ? 1 : 2];
        ++counts[3 + static_cast<unsigned>(cookie.domain)];
        ++counts[8 + static_cast<unsigned>(cookie.path)];
        if (cookie.erase) ++counts[11];
        // A host-only cookie from interface.music.163.com / interfacepc.music.163.com
        // does not apply to music.163.com; require Domain=.music.163.com or .163.com.
        bool domainMatches = cookie.domain == DomainScope::Music || cookie.domain == DomainScope::Parent ||
                             (!issuerSubdomain && cookie.domain == DomainScope::HostOnly);
        if (cookie.name == L"MUSIC_R_U") {
            ++refreshOnlyCounts[2];
            const bool forEapi = cookie.pathValue == L"/eapi/login/token/refresh";
            const bool forApi = cookie.pathValue == L"/api/login/token/refresh";
            const bool forWeb = cookie.pathValue == L"/weapi/login/token/refresh";
            if (domainMatches && (forEapi || forApi || forWeb)) {
                if (forWeb)
                    ++webRefreshOnlyReceived;
                else
                    ++refreshOnlyCounts[forEapi ? 3 : 4];
                if (cookie.erase || cookie.value.empty()) ++refreshOnlyCounts[5];
                refreshOnlyUpdates.Append(JsonValue::CreateStringValue(hstring(line)));
            }
            continue; // Never put this credential into the app-wide flat cookie map.
        }
        if (cookie.pathValue.ends_with(L"/clientlog") || cookie.pathValue.ends_with(L"/feedback")) {
            if (cookie.name == L"MUSIC_A_T") ++refreshOnlyCounts[6];
            if (cookie.name == L"MUSIC_R_T") ++refreshOnlyCounts[7];
        }
        if (isUser && !domainMatches) ++counts[12];
        if (isUser && cookie.path != PathScope::Root) ++counts[13];
        if (!domainMatches || cookie.path != PathScope::Root) continue;
        if (isUser && !cookie.erase && !cookie.value.empty()) ++counts[14];
        ++eligible;
        auto storageDomain = cookie.domain == DomainScope::HostOnly ? DomainScope::Music : cookie.domain;
        byName[cookie.name].insert_or_assign(storageDomain, ScopedRecord{cookie, line});
    }
    std::vector<ScopedRecord> selected;
    for (auto const& [name, domains] : byName) {
        auto chosen = domains.begin();
        for (auto i = domains.begin(); i != domains.end(); ++i) {
            if (!i->second.cookie.erase && !i->second.cookie.value.empty()) {
                chosen = i;
                break;
            }
        }
        selected.push_back(chosen->second);
    }
    counts[15] = eligible - static_cast<std::uint32_t>(selected.size());
    return selected;
}
std::wstring Join(ncm::CookiePairs const& pairs) {
    std::wstring result;
    for (auto const& [name, value] : pairs) {
        if (!result.empty()) result += L"; ";
        result += name + L"=" + value;
    }
    return result;
}
hstring EapiDigest(std::wstring const& route, std::wstring const& serialized) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    return CryptographicBuffer::EncodeToHexString(md5.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(L"nobody" + route + L"use" + serialized + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
}
auto EapiKey() {
    auto algorithm = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    return algorithm.CreateSymmetricKey(
        CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
}
hstring EncodeEapiPayload(std::wstring const& route, std::wstring const& serialized) {
    auto digest = EapiDigest(route, serialized);
    auto plain = CryptographicBuffer::ConvertStringToBinary(
        hstring(route + L"-36cd479b6b5-" + serialized + L"-36cd479b6b5-" + std::wstring(digest)),
        BinaryStringEncoding::Utf8);
    return CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(EapiKey(), plain, nullptr));
}
std::wstring MakeModernRequestId() {
    auto nowMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    auto suffix = std::to_wstring(CryptographicBuffer::GenerateRandomNumber() % 10000u);
    if (suffix.size() < 4) suffix.insert(0, 4 - suffix.size(), L'0');
    return std::to_wstring(nowMs) + L"_" + suffix;
}
ncm::CookiePairs ModernHeaderPairs(std::wstring const& cookie, ncm::RefreshEapiProfile profile,
                                   std::wstring const& deviceIdOverride = {}) {
    auto input = ncm::ParseCookieHeader(cookie);
    input.erase(L"MUSIC_R_U");
    if (profile == ncm::RefreshEapiProfile::LegacyUwp) return input;
    ncm::CookiePairs header;
    auto copyIfPresent = [&](wchar_t const* key) {
        auto it = input.find(key);
        if (it != input.end() && !it->second.empty()) header.insert_or_assign(key, it->second);
    };
    copyIfPresent(L"MUSIC_U");
    copyIfPresent(L"MUSIC_A");
    auto csrf = input.find(L"__csrf");
    header.insert_or_assign(L"__csrf", csrf == input.end() ? L"" : csrf->second);
    if (!deviceIdOverride.empty()) {
        if (deviceIdOverride.find_first_of(L";\r\n") != deviceIdOverride.npos)
            throw hresult_invalid_argument(L"Invalid deviceId");
        header.insert_or_assign(L"deviceId", deviceIdOverride);
    } else if (auto dev = input.find(L"deviceId"); dev != input.end() && !dev->second.empty()) {
        header.insert_or_assign(L"deviceId", dev->second);
    } else {
        header.insert_or_assign(L"deviceId", L"");
    }
    auto req = input.find(L"requestId");
    const bool hasModernReq = req != input.end() && !req->second.empty() && req->second.find(L'_') != req->second.npos;
    header.insert_or_assign(L"requestId", hasModernReq ? req->second : MakeModernRequestId());
    if (profile == ncm::RefreshEapiProfile::ModernIphone) {
        header.insert_or_assign(L"os", L"iPhone OS");
        header.insert_or_assign(L"osver", L"27.0");
        header.insert_or_assign(L"appver", L"9.6.20");
        header.insert_or_assign(L"channel", L"distribution");
    } else {
        header.insert_or_assign(L"os", L"pc");
        header.insert_or_assign(L"osver", L"Microsoft-Windows-10-Professional-build-19045-64bit");
        header.insert_or_assign(L"appver", L"3.1.17.204416");
        header.insert_or_assign(L"channel", L"netease");
    }
    return header;
}
hstring Eapi(std::wstring const& cookie, ncm::RefreshEapiProfile profile = ncm::RefreshEapiProfile::LegacyUwp) {
    JsonObject header;
    for (auto const& [key, value] : ModernHeaderPairs(cookie, profile))
        header.Insert(hstring(key), JsonValue::CreateStringValue(hstring(value)));
    JsonObject data;
    data.Insert(L"header", header);
    data.Insert(L"e_r", JsonValue::CreateBooleanValue(false));
    return EncodeEapiPayload(L"/api/login/token/refresh", std::wstring(data.Stringify()));
}
JsonObject DecodeRefreshBody(Windows::Storage::Streams::IBuffer const& buffer) {
    if (!buffer || !buffer.Length()) throw hresult_invalid_argument(L"Empty refresh response body");
    JsonObject body{nullptr};
    try {
        auto text = CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, buffer);
        if (JsonObject::TryParse(text, body)) return body;
    } catch (...) {}
    if ((buffer.Length() % 16u) != 0u) throw hresult_invalid_argument(L"Unparseable refresh response body");
    auto plain = CryptographicEngine::Decrypt(EapiKey(), buffer, nullptr);
    auto text = CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, plain);
    return JsonObject::Parse(text);
}
} // namespace

namespace ncm {
std::wstring NormalizeStoredCookieHeader(std::wstring const& persisted) {
    static const std::set<std::wstring> attributes = {L"expires",     L"max-age",  L"domain",   L"path",
                                                      L"secure",      L"httponly", L"samesite", L"priority",
                                                      L"partitioned", L"comment",  L"version"};
    CookiePairs values;
    for (auto const& record : SplitSetCookieHeader(persisted)) {
        for (auto const& part : Parts(record)) {
            if (part.empty()) continue;
            auto [name, value] = Pair(part);
            if (attributes.contains(Lower(name)) || name == L"MUSIC_R_U") continue;
            if (!Name(name) || part.find(L'=') == part.npos)
                throw hresult_invalid_argument(L"Invalid stored cookie name/value");
            values.insert_or_assign(name, value);
        }
    }
    return Join(values);
}
bool ContainsSetCookieUpdates(std::wstring const& persisted, std::vector<std::wstring> const& updates) {
    if (updates.empty()) return false;
    auto current = ParseCookieHeader(NormalizeStoredCookieHeader(persisted));
    bool applicable = false;
    for (auto const& line : updates) {
        auto expected = ParseSetCookie(line);
        if (!expected.accepted || expected.name == L"MUSIC_R_U") continue;
        applicable = true;
        auto found = current.find(expected.name);
        if (expected.erase) {
            if (found != current.end() && !found->second.empty()) return false;
        } else if (found == current.end() || found->second != expected.value)
            return false;
    }
    return applicable;
}
static std::wstring ReadEapiPayload(std::wstring const& form, std::wstring const& internalPath) {
    auto position = form.find(L"params=");
    if (position == form.npos || (position && form[position - 1] != L'&'))
        throw hresult_invalid_argument(L"No EAPI params field");
    position += 7;
    auto end = form.find(L'&', position);
    auto hex = Uri::UnescapeComponent(hstring(form.substr(position, end == form.npos ? end : end - position)));
    auto binary = CryptographicEngine::Decrypt(EapiKey(), CryptographicBuffer::DecodeFromHexString(hex), nullptr);
    std::wstring plain(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, binary));
    std::wstring separator = L"-36cd479b6b5-";
    auto first = plain.find(separator), last = plain.rfind(separator);
    if (first == plain.npos || first == last || plain.substr(0, first) != internalPath)
        throw hresult_invalid_argument(L"EAPI signed path mismatch");
    auto serialized = plain.substr(first + separator.size(), last - first - separator.size());
    auto actual = EapiDigest(internalPath, serialized);
    if (plain.substr(last + separator.size()) != std::wstring(actual))
        throw hresult_invalid_argument(L"EAPI checksum mismatch");
    return serialized;
}
static bool IsCommentListInternalPath(std::wstring_view path) {
    if (path == L"/api/v1/resource/comments" || path == L"/api/v1/resource/comments/get") return true;
    constexpr std::wstring_view prefix = L"/api/v1/resource/comments/";
    if (!path.starts_with(prefix)) return false;
    auto suffix = path.substr(prefix.size());
    for (std::wstring_view kind : {L"R_SO_4_", L"A_PL_0_", L"R_PL_0_", L"R_MV_5_", L"R_AL_3_", L"A_DJ_1_", L"A_EV_2_",
                                   L"R_VI_62_", L"A_DR_14_"}) {
        if (!suffix.starts_with(kind)) continue;
        auto id = suffix.substr(kind.size());
        return !id.empty() && id.size() <= 128 && std::all_of(id.begin(), id.end(), [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || c == L'_' ||
                   c == L'-';
        });
    }
    return false;
}
std::optional<std::wstring> BindCommentFormCsrf(std::wstring const& form, std::wstring const& path,
                                                std::wstring const& user, std::wstring const& csrf) {
    if ((path != L"/api/v1/comment/like" && path != L"/api/v1/comment/unlike") || !form.starts_with(L"params=") ||
        form.size() > 128 * 1024 || form.find_first_not_of(L"0123456789ABCDEFabcdef", 7) != form.npos)
        return {};
    auto payload = comment_fields::WithCsrf(ReadEapiPayload(form, path), user, csrf);
    if (!payload) return {};
    return L"params=" + std::wstring(EncodeEapiPayload(path, *payload));
}
static bool IsCommentWriteInternalPath(std::wstring_view path) {
    return path == L"/api/v1/comment/like" || path == L"/api/v1/comment/unlike" ||
           path == L"/api/v1/resource/comments/add" || path == L"/api/v1/resource/comments/reply" ||
           path == L"/api/resource/comments/delete" || path == L"/api/user/comments/reply" ||
           path == L"/api/user/comments/delete";
}
static std::wstring ExtractExactPositiveId(JsonObject const& root,
                                           std::map<std::wstring, comment_fields::Span> const& members,
                                           std::wstring const& payload, wchar_t const* key) {
    auto it = members.find(key);
    if (it == members.end()) throw hresult_invalid_argument();
    auto val = root.GetNamedValue(key);
    std::wstring exact = val.ValueType() == JsonValueType::String
                             ? std::wstring(val.GetString())
                             : payload.substr(it->second.begin, it->second.end - it->second.begin);
    if (exact.empty() || exact.size() > 20 || exact.find_first_not_of(L"0123456789") != exact.npos ||
        exact.find_first_not_of(L'0') == exact.npos)
        throw hresult_invalid_argument();
    return exact;
}
static std::wstring ResolveCommentThreadId(JsonObject const& root,
                                           std::map<std::wstring, comment_fields::Span> const& members,
                                           std::wstring const& payload) {
    if (root.HasKey(L"threadId")) {
        auto v = root.GetNamedValue(L"threadId");
        if (v.ValueType() == JsonValueType::String) {
            std::wstring thread(v.GetString());
            if (!thread.empty()) {
                if (thread.size() > 256) throw hresult_invalid_argument();
                return thread;
            }
        } else if (v.ValueType() != JsonValueType::Null) {
            throw hresult_invalid_argument();
        }
    }
    int resourceType = NumericField(root, L"resourceType");
    auto exactResourceId = ExtractExactPositiveId(root, members, payload, L"resourceId");
    wchar_t const* prefix = nullptr;
    switch (resourceType) {
    case 0: prefix = L"A_PL_0_"; break;
    case 1: prefix = L"A_DJ_1_"; break;
    case 2: prefix = L"A_EV_2_"; break;
    case 3: prefix = L"R_AL_3_"; break;
    case 4: prefix = L"R_SO_4_"; break;
    case 5: prefix = L"R_MV_5_"; break;
    case 6: prefix = L"A_MC_6_"; break;
    case 7: prefix = L"A_RL_7_"; break;
    case 14: prefix = L"A_DR_14_"; break;
    case 62: prefix = L"R_VI_62_"; break;
    default: throw hresult_invalid_argument();
    }
    return std::wstring(prefix) + exactResourceId;
}
std::optional<std::wstring> AmendCommentEapiForm(std::wstring const& form, std::wstring const& path,
                                                 std::wstring const& user, std::wstring const& csrf,
                                                 std::wstring const& newAppver) {
    const bool isWrite = IsCommentWriteInternalPath(path);
    const bool isRead = IsCommentListInternalPath(path);
    if ((!isWrite && !isRead) || !form.starts_with(L"params=") || form.size() > 128 * 1024 ||
        form.find_first_not_of(L"0123456789ABCDEFabcdef", 7) != form.npos)
        throw hresult_invalid_argument();
    auto payload = ReadEapiPayload(form, path);
    auto root = JsonObject::Parse(hstring(payload));
    auto members = comment_fields::Members(payload);
    auto headerValue = root.GetNamedValue(L"header");
    auto header = headerValue.ValueType() == JsonValueType::String ? JsonObject::Parse(headerValue.GetString())
                                                                   : headerValue.GetObject();
    auto headerText =
        headerValue.ValueType() == JsonValueType::String
            ? std::wstring(headerValue.GetString())
            : payload.substr(members.at(L"header").begin, members.at(L"header").end - members.at(L"header").begin);
    comment_fields::Members(headerText);
    if (isWrite) {
        (void)CommentWebFields(form, path, user, csrf);
    } else if (!user.empty()) {
        if (header.GetNamedString(L"MUSIC_U", L"") != user ||
            (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A", L"").empty()))
            throw hresult_invalid_argument();
    } else if (!header.GetNamedString(L"MUSIC_U", L"").empty()) {
        throw hresult_invalid_argument();
    }
    for (auto const& pair : {std::pair{header, L"__csrf"}, std::pair{root, L"csrf_token"}}) {
        if (!pair.first.HasKey(pair.second)) continue;
        auto supplied = pair.first.GetNamedString(pair.second, L"");
        if (!supplied.empty() && supplied != csrf) throw hresult_invalid_argument();
    }
    auto amended = comment_fields::AmendEapiHeader(payload, user, csrf, newAppver);
    if (!amended) return std::nullopt;
    return L"params=" + std::wstring(EncodeEapiPayload(path, *amended));
}
std::optional<std::wstring> CommentListWebJson(std::wstring const& form, std::wstring const& path,
                                               std::wstring const& user, std::wstring const& csrf) {
    if (!IsCommentListInternalPath(path) || !form.starts_with(L"params=") || form.size() > 128 * 1024 ||
        form.find_first_not_of(L"0123456789ABCDEFabcdef", 7) != form.npos)
        return std::nullopt;
    auto payload = ReadEapiPayload(form, path);
    auto root = JsonObject::Parse(hstring(payload));
    auto members = comment_fields::Members(payload);
    if (root.HasKey(L"e_r")) {
        auto er = root.GetNamedValue(L"e_r");
        if (er.ValueType() == JsonValueType::Boolean && er.GetBoolean()) return std::nullopt;
        if (er.ValueType() == JsonValueType::String && Lower(std::wstring(er.GetString())) == L"true")
            return std::nullopt;
    }
    if (root.HasKey(L"header")) {
        auto headerValue = root.GetNamedValue(L"header");
        auto header = headerValue.ValueType() == JsonValueType::String ? JsonObject::Parse(headerValue.GetString())
                                                                       : headerValue.GetObject();
        auto headerText =
            headerValue.ValueType() == JsonValueType::String
                ? std::wstring(headerValue.GetString())
                : payload.substr(members.at(L"header").begin, members.at(L"header").end - members.at(L"header").begin);
        comment_fields::Members(headerText);
        if (!user.empty()) {
            if (header.GetNamedString(L"MUSIC_U", L"") != user ||
                (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A", L"").empty()))
                return std::nullopt;
            if (!csrf.empty() && header.HasKey(L"__csrf")) {
                auto supplied = header.GetNamedString(L"__csrf", L"");
                if (!supplied.empty() && supplied != csrf) return std::nullopt;
            }
        } else if (!header.GetNamedString(L"MUSIC_U", L"").empty()) {
            return std::nullopt;
        }
    } else if (!user.empty()) {
        return std::nullopt;
    }
    if (!csrf.empty() && root.HasKey(L"csrf_token")) {
        auto supplied = root.GetNamedString(L"csrf_token", L"");
        if (!supplied.empty() && supplied != csrf) return std::nullopt;
    }
    std::wstring out = L"{";
    bool first = true;
    for (auto const& [key, span] : members) {
        if (key == L"header" || key == L"e_r" || key == L"csrf_token") continue;
        if (!first) out += L',';
        first = false;
        out += std::wstring(JsonValue::CreateStringValue(hstring(key)).Stringify());
        out += L':';
        out.append(payload, span.begin, span.end - span.begin);
    }
    if (!first) out += L',';
    out += L"\"csrf_token\":";
    out += std::wstring(JsonValue::CreateStringValue(hstring(csrf)).Stringify());
    out += L'}';
    (void)JsonObject::Parse(hstring(out));
    return out;
}
std::optional<std::wstring> BuildSongWriteWebJson(std::wstring const& form, std::wstring const& path,
                                                  std::wstring const& user, std::wstring const& csrf) {
    const bool isSongLike = path == L"/api/song/like";
    const bool isRadioLike = path == L"/api/v1/radio/like";
    const bool isPlaylistTracks = path == L"/api/playlist/manipulate/tracks";
    if ((!isSongLike && !isRadioLike && !isPlaylistTracks) || user.empty() || !form.starts_with(L"params=") ||
        form.size() > 128 * 1024 || form.find_first_not_of(L"0123456789ABCDEFabcdef", 7) != form.npos)
        return std::nullopt;
    auto payload = ReadEapiPayload(form, path);
    auto root = JsonObject::Parse(hstring(payload));
    auto members = comment_fields::Members(payload);
    if (root.HasKey(L"e_r")) {
        auto er = root.GetNamedValue(L"e_r");
        if (er.ValueType() == JsonValueType::Boolean && er.GetBoolean()) return std::nullopt;
        if (er.ValueType() == JsonValueType::String) {
            auto lower = Lower(std::wstring(er.GetString()));
            if (lower == L"true" || lower == L"1") return std::nullopt;
        }
        if (er.ValueType() == JsonValueType::Number && er.GetNumber() != 0) return std::nullopt;
    }
    if (!root.HasKey(L"header")) return std::nullopt;
    auto headerValue = root.GetNamedValue(L"header");
    auto header = headerValue.ValueType() == JsonValueType::String ? JsonObject::Parse(headerValue.GetString())
                                                                   : headerValue.GetObject();
    auto headerText =
        headerValue.ValueType() == JsonValueType::String
            ? std::wstring(headerValue.GetString())
            : payload.substr(members.at(L"header").begin, members.at(L"header").end - members.at(L"header").begin);
    comment_fields::Members(headerText); // Reject ambiguous duplicate identity fields.
    if (header.GetNamedString(L"MUSIC_U", L"") != user ||
        (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A", L"").empty()))
        return std::nullopt;
    for (auto const& pair : {std::pair{header, L"__csrf"}, std::pair{root, L"csrf_token"}}) {
        if (!pair.first.HasKey(pair.second)) continue;
        auto supplied = pair.first.GetNamedString(pair.second, L"");
        if (!supplied.empty() && supplied != csrf) return std::nullopt;
    }
    if (isSongLike || isRadioLike) {
        if (!members.contains(L"trackId") || !members.contains(L"like")) return std::nullopt;
        auto idVal = root.GetNamedValue(L"trackId");
        std::wstring exactId = idVal.ValueType() == JsonValueType::String
                                   ? std::wstring(idVal.GetString())
                                   : payload.substr(members.at(L"trackId").begin,
                                                    members.at(L"trackId").end - members.at(L"trackId").begin);
        if (exactId.empty() || exactId.size() > 20 || exactId.find_first_not_of(L"0123456789") != exactId.npos ||
            exactId.find_first_not_of(L'0') == exactId.npos)
            return std::nullopt;
    } else if (isPlaylistTracks) {
        if (!members.contains(L"op") || !members.contains(L"pid") || !members.contains(L"trackIds"))
            return std::nullopt;
    }
    std::wstring out = L"{";
    bool first = true;
    for (auto const& [key, span] : members) {
        if (key == L"header" || key == L"e_r" || key == L"csrf_token") continue;
        if (!first) out += L',';
        first = false;
        out += std::wstring(JsonValue::CreateStringValue(hstring(key)).Stringify());
        out += L':';
        out.append(payload, span.begin, span.end - span.begin);
    }
    if (!first) out += L',';
    out += L"\"csrf_token\":";
    out += std::wstring(JsonValue::CreateStringValue(hstring(csrf)).Stringify());
    out += L'}';
    (void)JsonObject::Parse(hstring(out));
    return out;
}
JsonObject CommentWebFields(std::wstring const& form, std::wstring const& path, std::wstring const& user,
                            std::wstring const& csrf) {
    if (!IsCommentWriteInternalPath(path) || user.empty() || !form.starts_with(L"params=") ||
        form.size() > 128 * 1024 || form.find_first_not_of(L"0123456789ABCDEFabcdef", 7) != form.npos)
        throw hresult_invalid_argument();
    auto payload = ReadEapiPayload(form, path);
    auto root = JsonObject::Parse(hstring(payload));
    auto members = comment_fields::Members(payload);
    if (root.HasKey(L"e_r")) {
        auto er = root.GetNamedValue(L"e_r");
        if (er.ValueType() == JsonValueType::Boolean && er.GetBoolean()) throw hresult_invalid_argument();
        if (er.ValueType() == JsonValueType::String) {
            auto lower = Lower(std::wstring(er.GetString()));
            if (lower == L"true" || lower == L"1") throw hresult_invalid_argument();
        }
        if (er.ValueType() == JsonValueType::Number && er.GetNumber() != 0) throw hresult_invalid_argument();
    }
    auto headerValue = root.GetNamedValue(L"header");
    auto header = headerValue.ValueType() == JsonValueType::String ? JsonObject::Parse(headerValue.GetString())
                                                                   : headerValue.GetObject();
    auto headerText =
        headerValue.ValueType() == JsonValueType::String
            ? std::wstring(headerValue.GetString())
            : payload.substr(members.at(L"header").begin, members.at(L"header").end - members.at(L"header").begin);
    comment_fields::Members(headerText); // Reject ambiguous duplicate identity fields.
    if (header.GetNamedString(L"MUSIC_U", L"") != user ||
        (header.HasKey(L"MUSIC_A") && !header.GetNamedString(L"MUSIC_A", L"").empty()))
        throw hresult_invalid_argument();
    for (auto const& pair : {std::pair{header, L"__csrf"}, std::pair{root, L"csrf_token"}}) {
        if (!pair.first.HasKey(pair.second)) continue;
        auto suppliedVal = pair.first.GetNamedValue(pair.second);
        if (suppliedVal.ValueType() == JsonValueType::Null) continue;
        if (suppliedVal.ValueType() != JsonValueType::String) throw hresult_invalid_argument();
        auto supplied = std::wstring(suppliedVal.GetString());
        if (!supplied.empty() && supplied != csrf) throw hresult_invalid_argument();
    }
    auto requireTextField = [&](wchar_t const* key, std::size_t maxLen) -> std::wstring {
        if (!root.HasKey(key)) throw hresult_invalid_argument();
        auto v = root.GetNamedValue(key);
        if (v.ValueType() != JsonValueType::String) throw hresult_invalid_argument();
        std::wstring s(v.GetString());
        if (s.empty() || s.size() > maxLen) throw hresult_invalid_argument();
        return s;
    };
    JsonObject fields;
    if (path == L"/api/v1/comment/like" || path == L"/api/v1/comment/unlike") {
        auto thread = ResolveCommentThreadId(root, members, payload);
        auto exactId = ExtractExactPositiveId(root, members, payload, L"commentId");
        fields.SetNamedValue(L"threadId", JsonValue::CreateStringValue(hstring(thread)));
        fields.SetNamedValue(L"commentId", JsonValue::CreateStringValue(hstring(exactId)));
    } else if (path == L"/api/v1/resource/comments/add") {
        auto thread = ResolveCommentThreadId(root, members, payload);
        auto content = requireTextField(L"content", 4096);
        fields.SetNamedValue(L"threadId", JsonValue::CreateStringValue(hstring(thread)));
        fields.SetNamedValue(L"content", JsonValue::CreateStringValue(hstring(content)));
    } else if (path == L"/api/v1/resource/comments/reply") {
        auto thread = ResolveCommentThreadId(root, members, payload);
        auto exactId = ExtractExactPositiveId(root, members, payload, L"commentId");
        auto content = requireTextField(L"content", 4096);
        fields.SetNamedValue(L"threadId", JsonValue::CreateStringValue(hstring(thread)));
        fields.SetNamedValue(L"commentId", JsonValue::CreateStringValue(hstring(exactId)));
        fields.SetNamedValue(L"content", JsonValue::CreateStringValue(hstring(content)));
    } else if (path == L"/api/resource/comments/delete") {
        auto thread = ResolveCommentThreadId(root, members, payload);
        auto exactId = ExtractExactPositiveId(root, members, payload, L"commentId");
        fields.SetNamedValue(L"threadId", JsonValue::CreateStringValue(hstring(thread)));
        fields.SetNamedValue(L"commentId", JsonValue::CreateStringValue(hstring(exactId)));
    } else if (path == L"/api/user/comments/reply") {
        auto combindId = requireTextField(L"combindId", 256);
        auto content = requireTextField(L"content", 4096);
        fields.SetNamedValue(L"combindId", JsonValue::CreateStringValue(hstring(combindId)));
        fields.SetNamedValue(L"content", JsonValue::CreateStringValue(hstring(content)));
    } else if (path == L"/api/user/comments/delete") {
        auto combindId = requireTextField(L"combindId", 256);
        fields.SetNamedValue(L"combindId", JsonValue::CreateStringValue(hstring(combindId)));
    } else {
        throw hresult_invalid_argument();
    }
    fields.SetNamedValue(L"csrf_token", JsonValue::CreateStringValue(hstring(csrf)));
    return fields;
}
std::wstring DecodeEapiFormPayload(std::wstring const& form, std::wstring const& internalPath) {
    return ReadEapiPayload(form, internalPath);
}
std::wstring ExtractEapiCookieHeader(std::wstring const& form, std::wstring const& internalPath) {
    auto data = JsonObject::Parse(hstring(ReadEapiPayload(form, internalPath)));
    auto value = data.GetNamedValue(L"header");
    auto header = value.ValueType() == JsonValueType::String ? JsonObject::Parse(value.GetString()) : value.GetObject();
    CookiePairs pairs;
    for (auto const& entry : header) {
        auto content = entry.Value();
        auto text = content.ValueType() == JsonValueType::String ? content.GetString() : content.Stringify();
        auto name = std::wstring(entry.Key()), cookieValue = std::wstring(text);
        if (!Name(name) || cookieValue.find_first_of(L";\r\n") != cookieValue.npos)
            throw hresult_invalid_argument(L"Invalid EAPI cookie identity");
        pairs.insert_or_assign(std::move(name), std::move(cookieValue));
    }
    return Join(pairs);
}
std::optional<bool> EapiFormWantsEncryptedResponse(std::wstring const& form, std::wstring const& internalPath) {
    try {
        auto data = JsonObject::Parse(hstring(ReadEapiPayload(form, internalPath)));
        if (!data.HasKey(L"e_r")) return std::nullopt;
        auto er = data.GetNamedValue(L"e_r");
        if (er.ValueType() == JsonValueType::Boolean) return er.GetBoolean();
        if (er.ValueType() == JsonValueType::String) {
            auto lower = Lower(std::wstring(er.GetString()));
            if (lower == L"true" || lower == L"1") return true;
            if (lower == L"false" || lower == L"0") return false;
        }
        if (er.ValueType() == JsonValueType::Number) return er.GetNumber() != 0;
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}
CookiePairs ParseCookieHeader(std::wstring const& input) {
    ValidateHeader(input);
    CookiePairs result;
    for (auto const& part : Parts(input)) {
        if (part.empty()) continue;
        auto [name, value] = Pair(part);
        if (!Name(name) || part.find(L'=') == part.npos) throw hresult_invalid_argument(L"Invalid Cookie header");
        result.insert_or_assign(name, value);
    }
    return result;
}
std::vector<std::wstring> SplitSetCookieHeader(std::wstring const& input) {
    ValidateHeader(input);
    std::vector<std::wstring> result;
    std::size_t start{};
    bool quoted = false;
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == L'"') quoted = !quoted;
        if (input[i] != L',' || quoted) continue;
        auto next = i + 1;
        while (next < input.size() && (input[next] == L' ' || input[next] == L'\t'))
            ++next;
        auto end = next;
        while (end < input.size() && Token(input[end]))
            ++end;
        if (end > next && end < input.size() && input[end] == L'=') {
            result.push_back(Trim(std::wstring_view(input).substr(start, i - start)));
            start = next;
        }
    }
    if (quoted) throw hresult_invalid_argument(L"Unterminated Set-Cookie quote");
    auto last = Trim(std::wstring_view(input).substr(start));
    if (!last.empty()) result.push_back(last);
    return result;
}
std::wstring MergeSetCookies(std::wstring const& request, std::vector<std::wstring> const& updates) {
    auto pairs = ParseCookieHeader(request);
    pairs.erase(L"MUSIC_R_U");
    // Simulate replacement per (name, effective domain) within the batch, matching
    // SelectRefreshCookies: NetEase frequently pairs a live .music.163.com cookie
    // with a trailing .163.com Max-Age=0 deletion in the same response.
    std::map<std::wstring, std::map<DomainScope, ParsedSetCookie>> byName;
    for (auto const& line : updates) {
        auto parsed = ParseSetCookie(line);
        if (!parsed.accepted || parsed.name == L"MUSIC_R_U") continue;
        auto storageDomain = parsed.domain == DomainScope::HostOnly ? DomainScope::Music : parsed.domain;
        byName[parsed.name].insert_or_assign(storageDomain, std::move(parsed));
    }
    for (auto const& [name, domains] : byName) {
        ParsedSetCookie const* chosen = nullptr;
        for (auto const& [scope, record] : domains) {
            if (!record.erase && !record.value.empty()) {
                chosen = &record;
                break; // DomainScope::Music precedes DomainScope::Parent (narrower wins).
            }
        }
        if (chosen)
            pairs.insert_or_assign(name, chosen->value);
        else
            pairs.erase(name);
    }
    return Join(pairs);
}

std::wstring RefreshRequestCookieHeader(std::wstring const& regularHeader, std::wstring const& refreshOnlyCookie) {
    auto regular = ParseCookieHeader(regularHeader);
    regular.erase(L"MUSIC_R_U"); // Flat settings have no proof of this cookie's path.
    if (!refreshOnlyCookie.empty()) {
        const auto only = ParseCookieHeader(refreshOnlyCookie);
        if (only.size() != 1 || !only.contains(L"MUSIC_R_U") || only.at(L"MUSIC_R_U").empty() ||
            refreshOnlyCookie.find(L';') != std::wstring::npos)
            throw hresult_invalid_argument(L"Expected one endpoint-scoped refresh cookie");
        regular.insert_or_assign(L"MUSIC_R_U", only.at(L"MUSIC_R_U"));
    }
    return Join(regular);
}

std::wstring BuildEapiRefreshCookies(std::wstring const& regularCookie, RefreshEapiProfile profile,
                                     std::wstring const& deviceId) {
    return Join(ModernHeaderPairs(regularCookie, profile, deviceId));
}

std::wstring FormatEapiWireCookieHeader(std::wstring const& regularCookie, std::wstring const& refreshOnlyCookie,
                                        RefreshEapiProfile profile) {
    if (profile == RefreshEapiProfile::LegacyUwp) return RefreshRequestCookieHeader(regularCookie, refreshOnlyCookie);
    // Validate refreshOnlyCookie with the same strict path-scoped rule.
    std::wstring validatedGrant;
    if (!refreshOnlyCookie.empty()) {
        auto checked = ParseCookieHeader(RefreshRequestCookieHeader(L"", refreshOnlyCookie));
        validatedGrant = checked.at(L"MUSIC_R_U");
    }
    auto pairs = ModernHeaderPairs(regularCookie, profile);
    std::wstring result;
    auto appendEncoded = [&](std::wstring const& name, std::wstring const& value) {
        if (!result.empty()) result += L"; ";
        result += std::wstring(Uri::EscapeComponent(hstring(name))) + L"=" +
                  std::wstring(Uri::EscapeComponent(hstring(value)));
    };
    for (auto const& [name, value] : pairs)
        appendEncoded(name, value);
    if (!validatedGrant.empty()) appendEncoded(L"MUSIC_R_U", validatedGrant);
    return result;
}

RefreshTransport MakeRefreshHttpsTransport(std::wstring userAgent, std::wstring refreshOnlyCookie, RefreshRoute route,
                                           RefreshEapiProfile profile) {
    if (route != RefreshRoute::Eapi && route != RefreshRoute::Api)
        throw hresult_invalid_argument(L"Invalid refresh route");
    HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    HttpClient client(filter);
    return [client, userAgent = std::move(userAgent), refreshOnlyCookie = std::move(refreshOnlyCookie), route,
            profile](std::wstring const& cookie) {
        const auto effectiveProfile = route == RefreshRoute::Eapi ? profile : RefreshEapiProfile::LegacyUwp;
        const bool isSubdomain = route == RefreshRoute::Eapi && effectiveProfile != RefreshEapiProfile::LegacyUwp;
        const wchar_t* address = L"https://music.163.com/api/login/token/refresh";
        std::wstring effectiveUa = userAgent;
        if (route == RefreshRoute::Eapi) {
            if (effectiveProfile == RefreshEapiProfile::ModernIphone) {
                address = L"https://interface.music.163.com/eapi/login/token/refresh";
                effectiveUa = L"NeteaseMusic 9.6.20/7636 (iPhone; iOS 27.0; zh_CN)";
            } else if (effectiveProfile == RefreshEapiProfile::ModernPc) {
                address = L"https://interfacepc.music.163.com/eapi/login/token/refresh";
                effectiveUa = L"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) "
                              L"Safari/537.36 Chrome/91.0.4472.164 NeteaseMusicDesktop/3.1.29.205117";
            } else {
                address = L"https://music.163.com/eapi/login/token/refresh";
            }
        }
        auto normalizedForProfile = effectiveProfile == RefreshEapiProfile::LegacyUwp
                                        ? RefreshRequestCookieHeader(cookie, L"")
                                        : BuildEapiRefreshCookies(cookie, effectiveProfile);
        auto requestCookies = FormatEapiWireCookieHeader(normalizedForProfile, refreshOnlyCookie, effectiveProfile);
        HttpRequestMessage request(HttpMethod::Post(), Uri(address));
        auto fields = single_threaded_map<hstring, hstring>();
        if (route == RefreshRoute::Eapi)
            fields.Insert(L"params", Eapi(normalizedForProfile, effectiveProfile));
        else
            fields.Insert(L"e_r", L"false");
        request.Content(HttpFormUrlEncodedContent(fields));
        request.Headers().TryAppendWithoutValidation(L"Accept-Encoding", L"gzip, deflate");
        if (!effectiveUa.empty()) {
            ValidateHeader(effectiveUa);
            if (!request.Headers().TryAppendWithoutValidation(L"User-Agent", hstring(effectiveUa)))
                throw hresult_invalid_argument(L"Original User-Agent could not be attached");
        }
        if (!requestCookies.empty() &&
            !request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(requestCookies)))
            throw hresult_invalid_argument(L"Cookie header rejected");
        auto operation = client.SendRequestAsync(request, HttpCompletionOption::ResponseContentRead);
        if (operation.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
            operation.Cancel();
            throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
        }
        auto response = operation.get();
        response.EnsureSuccessStatusCode();
        auto status = static_cast<int>(response.StatusCode());
        if (status >= 300) throw hresult_error(E_FAIL, L"Refresh redirect refused");
        auto read = response.Content().ReadAsBufferAsync();
        if (read.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
            read.Cancel();
            throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
        }
        auto body = DecodeRefreshBody(read.get());
        std::vector<std::wstring> setCookies;
        if (response.Headers().HasKey(L"Set-Cookie"))
            setCookies = SplitSetCookieHeader(std::wstring(response.Headers().Lookup(L"Set-Cookie")));
        return RefreshResponse{status, body, std::move(setCookies), route, !refreshOnlyCookie.empty(), isSubdomain};
    };
}

std::wstring RefreshLogin(std::wstring const& cookie, RefreshTransport const& transport) {
    auto original = ParseCookieHeader(cookie);
    original.erase(L"MUSIC_R_U");
    const auto regularCookie = Join(original);
    JsonObject result;
    std::uint64_t identityFlags = 0;
    unsigned flagIndex = 0;
    for (auto key :
         {L"MUSIC_U", L"MUSIC_A", L"__csrf", L"os", L"appver", L"deviceId", L"osver", L"requestId", L"channel"}) {
        auto found = original.find(key);
        if (found != original.end() && !found->second.empty()) identityFlags |= 1ULL << flagIndex;
        ++flagIndex;
    }
    result.Insert(L"identityFlags", JsonValue::CreateNumberValue(static_cast<double>(identityFlags)));
    result.Insert(L"receivedSetCookieCount", JsonValue::CreateNumberValue(0));
    result.Insert(L"innerBizCode", JsonValue::CreateNumberValue(-1));
    result.Insert(L"unacceptedSetCookieCount", JsonValue::CreateNumberValue(0));
    result.Insert(L"responseBodyFlags", JsonValue::CreateNumberValue(0));
    result.Insert(L"attempted", JsonValue::CreateBooleanValue(false));
    result.Insert(L"renewed", JsonValue::CreateBooleanValue(false));
    result.Insert(L"requiresLogin", JsonValue::CreateBooleanValue(false));
    result.Insert(L"setCookie", JsonArray{});
    result.Insert(L"cookieHeader", JsonValue::CreateStringValue(hstring(regularCookie)));
    auto user = original.find(L"MUSIC_U");
    if (user == original.end() || user->second.empty()) {
        result.Insert(L"code", JsonValue::CreateNumberValue(301));
        result.Insert(L"requiresLogin", JsonValue::CreateBooleanValue(true));
        return std::wstring(result.Stringify());
    }
    auto response = transport(regularCookie);
    auto code = response.body.GetNamedNumber(L"code", 0);
    auto innerCode = InnerCode(response.body);
    result.SetNamedValue(L"innerBizCode", JsonValue::CreateNumberValue(innerCode));
    result.Insert(L"receivedSetCookieCount",
                  JsonValue::CreateNumberValue(static_cast<double>(response.setCookies.size())));
    result.Insert(L"unacceptedSetCookieCount",
                  JsonValue::CreateNumberValue(static_cast<double>(response.setCookies.size())));
    std::uint64_t bodyFlags = 0;
    unsigned bodyFlagIndex = 0;
    for (auto name : {L"MUSIC_U", L"cookie", L"token", L"data", L"account", L"profile"}) {
        if (response.body.HasKey(name)) bodyFlags |= 1ULL << bodyFlagIndex;
        ++bodyFlagIndex;
    }
    result.Insert(L"responseBodyFlags", JsonValue::CreateNumberValue(static_cast<double>(bodyFlags)));
    result.Insert(L"attempted", JsonValue::CreateBooleanValue(true));
    result.Insert(L"httpStatus", JsonValue::CreateNumberValue(response.httpStatus));
    result.Insert(L"code", JsonValue::CreateNumberValue(code));
    result.Insert(L"requiresLogin", JsonValue::CreateBooleanValue(code == 301 || code == 302));
    JsonArray accepted;
    std::array<std::uint32_t, 16> counts{};
    JsonArray refreshOnlyUpdates;
    std::array<std::uint32_t, 8> refreshOnlyCounts{};
    if (response.sentRefreshOnlyCookie && response.route != RefreshRoute::Web)
        ++refreshOnlyCounts[response.route == RefreshRoute::Eapi ? 0 : 1];
    std::uint32_t webRefreshOnlyReceived{};
    unsigned userDomainFlags{}, userPathFlags{};
    auto selected =
        SelectRefreshCookies(response.setCookies, counts, userDomainFlags, userPathFlags, refreshOnlyUpdates,
                             refreshOnlyCounts, webRefreshOnlyReceived, response.issuerSubdomain);
    JsonArray refreshOnlyStats;
    for (auto count : refreshOnlyCounts)
        refreshOnlyStats.Append(JsonValue::CreateNumberValue(count));
    result.Insert(L"refreshOnlyCounts", refreshOnlyStats);
    result.Insert(L"refreshRoute", JsonValue::CreateNumberValue(static_cast<unsigned>(response.route)));
    result.Insert(
        L"webRefreshOnlySent",
        JsonValue::CreateNumberValue(response.route == RefreshRoute::Web && response.sentRefreshOnlyCookie ? 1 : 0));
    result.Insert(L"webRefreshOnlyReceived", JsonValue::CreateNumberValue(webRefreshOnlyReceived));
    // Error-shaped inner results must not install credentials just because the
    // outer transport returned 200. Emit scope diagnostics for either result.
    const bool processUpdates = code == 200 && (innerCode == -1 || (innerCode >= 0 && innerCode < 400));
    result.Insert(L"refreshCookieUpdates", processUpdates ? refreshOnlyUpdates : JsonArray{});
    JsonArray scopeCounts;
    for (auto count : counts)
        scopeCounts.Append(JsonValue::CreateNumberValue(count));
    result.Insert(L"cookieScopeCounts", scopeCounts);
    result.Insert(L"musicUDomainFlags", JsonValue::CreateNumberValue(userDomainFlags));
    result.Insert(L"musicUPathFlags", JsonValue::CreateNumberValue(userPathFlags));
    if (!processUpdates) return std::wstring(result.Stringify());
    bool renewed = false;
    std::vector<std::wstring> updates;
    for (auto const& record : selected) {
        auto const& parsed = record.cookie;
        auto const& value = record.original;
        accepted.Append(JsonValue::CreateStringValue(hstring(value)));
        updates.push_back(value);
        if (parsed.name == L"MUSIC_U") renewed = !parsed.erase && !parsed.value.empty();
    }
    auto merged = MergeSetCookies(regularCookie, updates);
    auto now = ParseCookieHeader(merged);
    auto current = now.find(L"MUSIC_U");
    bool usable = current != now.end() && !current->second.empty();
    result.Insert(L"setCookie", accepted);
    result.Insert(L"unacceptedSetCookieCount",
                  JsonValue::CreateNumberValue(static_cast<double>(response.setCookies.size() - updates.size())));
    result.Insert(L"cookieHeader", JsonValue::CreateStringValue(hstring(merged)));
    result.Insert(L"renewed", JsonValue::CreateBooleanValue(renewed && usable));
    result.Insert(L"requiresLogin", JsonValue::CreateBooleanValue(!usable));
    return std::wstring(result.Stringify());
}
} // namespace ncm

extern "C" __declspec(dllexport) HRESULT __stdcall NcmRefreshLogin(HSTRING cookieHeader, HSTRING* resultJson) noexcept {
    if (!resultJson) return E_POINTER;
    *resultJson = nullptr;
    try {
        UINT32 length{};
        auto cookie = WindowsGetStringRawBuffer(cookieHeader, &length);
        auto result = ncm::RefreshLogin(std::wstring(cookie, length), ncm::MakeRefreshHttpsTransport());
        return WindowsCreateString(result.data(), static_cast<UINT32>(result.size()), resultJson);
    } catch (...) {
        return to_hresult();
    }
}
