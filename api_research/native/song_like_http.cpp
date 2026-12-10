#include "song_like_http.h"
#include "expired_request.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include "web_refresh.h"
#include <algorithm>
#include <cmath>
#include <cwctype>
#include <optional>
#include <string>
#include <string_view>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Web::Http;

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteResults[15]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteErrorDetails[18]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteSessionFlags[3]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWritePrepResult[3]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteWireProtocol[3]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmSongWriteUaFlags[3]{};

namespace {
enum class Reason : unsigned {
    None,
    Unspecified,
    Verification,
    RateLimit,
    StateConflict,
    Login,
    Unavailable,
    EnvRisk,
    Other
};

enum SessionFlag : std::uint64_t {
    SignedObserved = 1,
    SignedUser = 2,
    SignedGuest = 4,
    SignedCsrf = 8,
    ExplicitCookie = 1u << 4,
    ExplicitParsed = 1u << 5,
    ExplicitUser = 1u << 6,
    ExplicitGuest = 1u << 7,
    ExplicitCsrf = 1u << 8,
    EqualUser = 1u << 9,
    EqualCsrf = 1u << 10,
    HeadersObserved = 1u << 11
};

std::wstring Lower(std::wstring text) {
    for (auto& ch : text)
        ch = static_cast<wchar_t>(std::towlower(ch));
    return text;
}

std::wstring_view TrimView(std::wstring_view s) {
    auto first = s.find_first_not_of(L" \t");
    if (first == s.npos) return {};
    auto last = s.find_last_not_of(L" \t");
    return s.substr(first, last - first + 1);
}

void ObserveExplicitCookies(HttpRequestMessage const& request, ncm::CookiePairs& selected, std::uint64_t& flags) {
    auto headers = request.Headers();
    auto hasCookie = headers.HasKey(L"Cookie");
    flags |= HeadersObserved;
    if (!hasCookie) return;
    flags |= ExplicitCookie;
    auto raw = headers.Lookup(L"Cookie");
    std::wstring_view remaining(raw);
    if (remaining.size() > 16 * 1024 || remaining.find_first_of(L"\"\r\n,") != remaining.npos) return;
    while (!remaining.empty()) {
        auto separator = remaining.find(L';');
        auto piece = remaining.substr(0, separator);
        auto one = ncm::ParseCookieHeader(std::wstring(piece));
        for (auto const& [name, value] : one) {
            if (name != L"MUSIC_U" && name != L"MUSIC_A" && name != L"__csrf") continue;
            if (!std::all_of(value.begin(), value.end(), [](wchar_t c) { return c > 32 && c < 127 && c != L'\\'; }))
                return;
            if (!selected.emplace(name, value).second) return;
        }
        if (separator == remaining.npos) break;
        remaining.remove_prefix(separator + 1);
    }
    flags |= ExplicitParsed;
    for (auto const& [name, bit] : {std::pair{L"MUSIC_U", ExplicitUser}, std::pair{L"MUSIC_A", ExplicitGuest},
                                    std::pair{L"__csrf", ExplicitCsrf}}) {
        auto value = selected.find(name);
        if (value != selected.end() && !value->second.empty()) flags |= bit;
    }
}

std::uint64_t SessionFlags(HttpRequestMessage const& request, ncm::SongWriteOperation operation,
                           HttpRequestMessage const& sourceRequest) noexcept {
    std::uint64_t flags{};
    ncm::CookiePairs outer;
    try {
        if (ncm::IdentifySongWriteRequest(request) != operation) return 0;
        auto uri = request.RequestUri();
        if (!uri.Query().empty() || !uri.Fragment().empty()) return 0;
        try {
            ObserveExplicitCookies(request, outer, flags);
        } catch (...) {}
    } catch (...) {
        return 0;
    }
    try {
        auto source = sourceRequest ? sourceRequest : request;
        auto content = source.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return flags;
        std::uint64_t length{};
        if (!content.TryComputeLength(length) || length > 128 * 1024) return flags;
        auto read = content.ReadAsStringAsync();
        if (read.Status() != Windows::Foundation::AsyncStatus::Completed) return flags;
        auto path = std::wstring(source.RequestUri().Path());
        if (!path.starts_with(L"/eapi/")) return flags;
        auto fields = ncm::ParseCookieHeader(
            ncm::ExtractEapiCookieHeader(std::wstring(read.GetResults()), L"/api/" + path.substr(6)));
        flags |= SignedObserved;
        for (auto const& [name, bit] : {std::pair{L"MUSIC_U", SignedUser}, std::pair{L"MUSIC_A", SignedGuest},
                                        std::pair{L"__csrf", SignedCsrf}}) {
            auto field = fields.find(name);
            if (field != fields.end() && !field->second.empty()) flags |= bit;
        }
        if ((flags & SignedUser) && (flags & ExplicitUser) && fields.at(L"MUSIC_U") == outer.at(L"MUSIC_U")) {
            flags |= EqualUser;
            if (!(flags & (SignedGuest | ExplicitGuest)) && (flags & SignedCsrf) && (flags & ExplicitCsrf) &&
                fields.at(L"__csrf") == outer.at(L"__csrf"))
                flags |= EqualCsrf;
        }
    } catch (...) {}
    return flags;
}

bool IsUwpClientMetadataCookie(std::wstring const& lower) {
    return lower == L"os" || lower == L"osver" || lower == L"appver" || lower == L"deviceid" || lower == L"requestid" ||
           lower == L"channel" || lower == L"buildver" || lower == L"resolution" || lower == L"mobilename" ||
           lower == L"versioncode" || lower == L"clientsign" || lower == L"brand" || lower == L"mode";
}

std::optional<std::wstring> StripUwpMetadataCookies(std::wstring_view raw) {
    if (raw.size() > 16 * 1024 || raw.find_first_of(L"\"\r\n,") != raw.npos) return std::nullopt;
    std::wstring out;
    std::wstring_view remaining = raw;
    while (!remaining.empty()) {
        auto sep = remaining.find(L';');
        auto piece = TrimView(remaining.substr(0, sep));
        if (!piece.empty()) {
            auto eq = piece.find(L'=');
            if (eq == piece.npos) return std::nullopt;
            auto name = TrimView(piece.substr(0, eq));
            auto value = TrimView(piece.substr(eq + 1));
            if (name.empty()) return std::nullopt;
            if (!IsUwpClientMetadataCookie(Lower(std::wstring(name)))) {
                if (!out.empty()) out += L"; ";
                out += std::wstring(name) + L"=" + std::wstring(value);
            }
        }
        if (sep == remaining.npos) break;
        remaining.remove_prefix(sep + 1);
    }
    return out;
}

bool CopyWebHeaders(HttpRequestMessage const& source, HttpRequestMessage const& prepared,
                    std::wstring const& sourceAgent, wchar_t const* fallbackAgent) {
    auto sourceHeaders = source.Headers();
    auto target = prepared.Headers();
    std::optional<std::wstring> cookieOut;
    if (sourceHeaders.HasKey(L"Cookie")) {
        cookieOut = StripUwpMetadataCookies(sourceHeaders.Lookup(L"Cookie"));
        if (!cookieOut) return false;
    }
    for (auto const& header : sourceHeaders) {
        auto lower = Lower(std::wstring(header.Key()));
        if (lower == L"cookie") continue;
        if (sourceAgent.empty() && lower == L"user-agent") continue;
        if (!target.TryAppendWithoutValidation(header.Key(), header.Value())) return false;
    }
    if (cookieOut && !cookieOut->empty()) {
        if (!target.TryAppendWithoutValidation(L"Cookie", hstring(*cookieOut))) return false;
    }
    if (sourceAgent.empty()) {
        if (!target.TryAppendWithoutValidation(L"User-Agent", hstring(fallbackAgent))) return false;
    }
    if (!target.HasKey(L"Referer")) target.Referer(Windows::Foundation::Uri(L"https://music.163.com/"));
    if (!target.HasKey(L"Origin") && !target.TryAppendWithoutValidation(L"Origin", L"https://music.163.com"))
        return false;
    for (auto const& property : source.Properties())
        prepared.Properties().Insert(property.Key(), property.Value());
    return true;
}

std::wstring DisplayText(JsonObject const& body, wchar_t const* key) {
    auto field = body.GetNamedValue(key, nullptr);
    if (!field || field.ValueType() != JsonValueType::String) return {};
    auto source = field.GetString();
    std::wstring clean;
    bool space = false;
    auto s = std::wstring_view(source);
    for (std::size_t i = 0; i < s.size() && clean.size() < 256; ++i) {
        if (s.substr(i, 7) == L"http://" || s.substr(i, 8) == L"https://") {
            while (i < s.size() && !std::iswspace(s[i]))
                ++i;
            space = true;
            continue;
        }
        auto c = s[i];
        if (c < 32 || c == 127 || std::iswspace(c)) {
            space = true;
            continue;
        }
        if ((c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)) continue;
        if (space && !clean.empty()) clean += L' ';
        clean += c;
        space = false;
    }
    if (!clean.empty() && clean.back() >= 0xD800 && clean.back() <= 0xDBFF) clean.pop_back();
    return clean;
}

bool Placeholder(std::wstring const& text) {
    auto normalized = Lower(text);
    auto end = normalized.find_last_not_of(L" .!。！…");
    if (end == normalized.npos) return false;
    normalized.resize(end + 1);
    for (auto p : {L"未知错误", L"未知异常", L"发生未知错误", L"unknown error", L"unknown", L"undefined", L"null",
                   L"error", L"请求失败", L"操作失败", L"失败"}) {
        if (normalized == p) return true;
    }
    return false;
}

bool ContainsAny(std::wstring const& text, std::initializer_list<wchar_t const*> phrases) {
    for (auto phrase : phrases)
        if (text.find(phrase) != text.npos) return true;
    return false;
}

Reason Classify(std::wstring const& source) {
    if (source.empty()) return Reason::Unspecified;
    auto text = Lower(source);
    if (ContainsAny(text, {L"安全验证", L"行为验证", L"验证码", L"security verification", L"captcha"}))
        return Reason::Verification;
    if (ContainsAny(text, {L"环境异常", L"环境存在风险", L"设备风险", L"安全风险", L"cheating"}))
        return Reason::EnvRisk;
    if (ContainsAny(text, {L"过于频繁", L"太过频繁", L"操作频繁", L"操作太快", L"频率过高", L"rate limit",
                           L"too many requests"}))
        return Reason::RateLimit;
    if (ContainsAny(text, {L"已喜欢", L"已经喜欢", L"重复", L"already"})) return Reason::StateConflict;
    if (ContainsAny(text, {L"未登录", L"请登录", L"请先登录", L"重新登录", L"登录失效", L"登录已过期", L"not logged in",
                           L"login required"}))
        return Reason::Login;
    if (ContainsAny(text, {L"不存在", L"已删除", L"下架", L"无版权", L"not found"})) return Reason::Unavailable;
    return Reason::Other;
}

std::optional<int> Code(JsonObject const& body) {
    auto v = body.GetNamedValue(L"code", nullptr);
    if (!v) return {};
    if (v.ValueType() == JsonValueType::Number) {
        auto n = v.GetNumber();
        if (!std::isfinite(n) || n != std::floor(n) || n < INT32_MIN || n > INT32_MAX) return {};
        return static_cast<int>(n);
    }
    if (v.ValueType() != JsonValueType::String) return {};
    auto text = std::wstring(v.GetString());
    std::size_t used{};
    try {
        auto n = std::stoi(text, &used);
        if (used == text.size()) return n;
    } catch (std::exception const&) {}
    return {};
}

void ReplaceBody(HttpResponseMessage const& response, JsonObject const& body, bool encrypted) {
    auto replacement = HttpBufferContent(ncm::EncodeEapiResponse(body, encrypted));
    auto headers = replacement.Headers();
    headers.Clear();
    for (auto const& item : response.Content().Headers()) {
        auto name = Lower(std::wstring(item.Key()));
        if (name == L"content-length" || name == L"content-encoding" || name == L"content-md5" ||
            name == L"content-range" || name == L"digest" || name == L"content-digest" || name == L"repr-digest")
            continue;
        if (!headers.TryAppendWithoutValidation(item.Key(), item.Value())) throw hresult_error(E_FAIL);
    }
    response.Content(replacement);
}
} // namespace

namespace ncm {
SongWriteOperation IdentifySongWriteRequest(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return SongWriteOperation::None;
        auto uri = request.RequestUri();
        if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Port() != 443 ||
            !uri.UserName().empty() || !uri.Password().empty())
            return SongWriteOperation::None;
        const auto pathText = uri.Path();
        const std::wstring_view path = pathText;
        if (path == L"/eapi/song/like" || path == L"/weapi/song/like") return SongWriteOperation::SongLike;
        if (path == L"/eapi/v1/radio/like" || path == L"/weapi/v1/radio/like") return SongWriteOperation::RadioLike;
        if (path == L"/eapi/playlist/manipulate/tracks" || path == L"/weapi/playlist/manipulate/tracks")
            return SongWriteOperation::PlaylistTracks;
    } catch (...) {}
    return SongWriteOperation::None;
}

HttpRequestMessage PrepareSongWriteRequest(HttpRequestMessage const& request) noexcept {
    auto operation = IdentifySongWriteRequest(request);
    if (operation == SongWriteOperation::None) return nullptr;
    const auto index = static_cast<unsigned>(operation) - 1;
    struct Result {
        unsigned index;
        SongWritePrepStatus status = SongWritePrepStatus::UnsupportedHttp;
        std::uint64_t uaFlags{};
        ~Result() {
            NcmSongWritePrepResult[index].store(static_cast<std::uint64_t>(status));
            NcmSongWriteUaFlags[index].store(uaFlags);
        }
    } result{index};
    try {
        auto uri = request.RequestUri();
        if (uri.Host() != L"music.163.com" || !std::wstring_view(uri.Path()).starts_with(L"/eapi/") ||
            !uri.Query().empty() || !uri.Fragment().empty())
            return nullptr;
        auto headers = request.Headers();
        std::wstring userAgent;
        if (headers.HasKey(L"User-Agent")) {
            result.uaFlags |= 1;
            userAgent = headers.Lookup(L"User-Agent");
            if (!userAgent.empty()) result.uaFlags |= 2;
            try {
                if (headers.UserAgent().Size()) result.uaFlags |= 4;
            } catch (...) {}
        }
        if (headers.HasKey(L"Host")) {
            auto host = Lower(std::wstring(headers.Lookup(L"Host")));
            if (host != L"music.163.com" && host != L"music.163.com:443") return nullptr;
        }
        for (auto key : {L"Authorization", L"Signature", L"Signature-Input", L"Digest", L"Content-Digest",
                         L"Repr-Digest", L"Content-MD5", L"Content-Encoding", L"Content-Length", L"Content-Range"})
            if (headers.HasKey(key)) return nullptr;
        result.status = SongWritePrepStatus::NoExplicitSession;
        CookiePairs outer;
        std::uint64_t flags{};
        ObserveExplicitCookies(request, outer, flags);
        constexpr auto required = ExplicitParsed | ExplicitUser;
        if ((flags & required) != required || (flags & ExplicitGuest)) return nullptr;
        const std::wstring csrf = (flags & ExplicitCsrf) ? outer.at(L"__csrf") : std::wstring{};

        result.status = SongWritePrepStatus::UnsupportedContent;
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return nullptr;
        std::uint64_t length{};
        if (!content.TryComputeLength(length) || !length || length > 128 * 1024) return nullptr;
        auto contentHeaders = content.Headers();
        auto type = contentHeaders.ContentType();
        if (type && Lower(std::wstring(type.MediaType())) != L"application/x-www-form-urlencoded") return nullptr;
        for (auto key :
             {L"Content-Encoding", L"Content-MD5", L"Content-Range", L"Digest", L"Content-Digest", L"Repr-Digest"})
            if (contentHeaders.HasKey(key)) return nullptr;
        auto read = content.ReadAsStringAsync();
        if (read.Status() != Windows::Foundation::AsyncStatus::Completed) return nullptr;
        auto form = std::wstring(read.GetResults());
        if (form.size() != length) return nullptr;

        auto pathStr = std::wstring(uri.Path());
        auto internalPath = L"/api/" + pathStr.substr(6);
        result.status = SongWritePrepStatus::FormUnchanged;
        auto webJson = BuildSongWriteWebJson(form, internalPath, outer.at(L"MUSIC_U"), csrf);
        if (!webJson) return nullptr;

        result.status = SongWritePrepStatus::CommitFailed;
        HttpRequestMessage prepared(HttpMethod::Post(),
                                    Windows::Foundation::Uri(L"https://music.163.com/weapi/" + pathStr.substr(6)));
        if (!CopyWebHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/3.1.0")) return nullptr;
        prepared.Content(MakeCommentWebContentFromJson(*webJson));

        if (userAgent.empty()) result.uaFlags |= 32;
        auto outgoingAgent = prepared.Headers().Lookup(L"User-Agent");
        result.uaFlags |= 256;
        if (headers.HasKey(L"User-Agent") && outgoingAgent == userAgent) result.uaFlags |= 8;
        if (!outgoingAgent.empty()) result.uaFlags |= 64;
        try {
            if (prepared.Headers().UserAgent().Size()) result.uaFlags |= 128;
        } catch (...) {}
        result.uaFlags |= 16;
        result.status = SongWritePrepStatus::Converted;
        return prepared;
    } catch (...) {
        return nullptr;
    }
}

void ObserveSongWriteResponse(SongWriteOperation operation, HttpResponseMessage const& response,
                              SongWriteRefusalObserver const& onRefusal,
                              HttpRequestMessage const& sourceRequest) noexcept {
    auto number = static_cast<unsigned>(operation);
    if (number < 1 || number > 3 || !response) return;
    auto base = (number - 1) * 5;
    auto detail = (number - 1) * 6;
    ++NcmSongWriteResults[base];
    try {
        auto request = response.RequestMessage();
        NcmSongWriteSessionFlags[number - 1] = request ? SessionFlags(request, operation, sourceRequest) : 0;
        NcmSongWriteWireProtocol[number - 1] = 0;
        if (request && request.RequestUri()) {
            auto path = request.RequestUri().Path();
            if (std::wstring_view(path).starts_with(L"/weapi/"))
                NcmSongWriteWireProtocol[number - 1] = 2;
            else if (std::wstring_view(path).starts_with(L"/eapi/"))
                NcmSongWriteWireProtocol[number - 1] = 1;
        }
        for (unsigned i = 0; i < 4; ++i)
            NcmSongWriteErrorDetails[detail + i] = 0;
        NcmSongWriteResults[base + 1] = static_cast<unsigned>(response.StatusCode());
        NcmSongWriteResults[base + 2] = UINT32_MAX;
        NcmSongWriteResults[base + 3] = 0;
        auto bytes = ReadBoundedBody(response, 128 * 1024);
        if (!bytes || !bytes->Length()) return;
        bool encrypted{};
        auto body = DecodeEapiResponse(*bytes, encrypted);
        NcmSongWriteErrorDetails[detail + 2] = encrypted ? 2 : 1;
        auto parsed = Code(body);
        if (!parsed) return;
        const auto code = *parsed;
        NcmSongWriteResults[base + 2] = static_cast<std::uint32_t>(code);
        auto msg = DisplayText(body, L"msg");
        auto message = DisplayText(body, L"message");
        NcmSongWriteResults[base + 3] = !msg.empty() || !message.empty();
        NcmSongWriteErrorDetails[detail] = (body.HasKey(L"msg") ? 1u : 0u) | (body.HasKey(L"message") ? 2u : 0u) |
                                           (!msg.empty() ? 4u : 0u) | (!message.empty() ? 8u : 0u);
        const auto msgPlaceholder = Placeholder(msg), messagePlaceholder = Placeholder(message);
        NcmSongWriteErrorDetails[detail + 1] = (msgPlaceholder ? 1u : 0u) | (messagePlaceholder ? 2u : 0u);
        const bool is2xx = static_cast<unsigned>(response.StatusCode()) / 100 == 2;
        const bool alreadyLikedOk =
            (operation == SongWriteOperation::SongLike || operation == SongWriteOperation::RadioLike) && code == 502;
        if ((code == 200 || alreadyLikedOk) && is2xx) return;
        ++NcmSongWriteResults[base + 4];
        if (code == 200 || alreadyLikedOk) return;
        if (onRefusal) {
            try {
                onRefusal(body);
            } catch (...) {}
        }
        auto reason = !message.empty() && !messagePlaceholder ? message : (!msgPlaceholder ? msg : L"");
        NcmSongWriteErrorDetails[detail + 3] = static_cast<unsigned>(Classify(reason));
        if (reason.empty()) {
            switch (operation) {
            case SongWriteOperation::SongLike: reason = L"喜欢歌曲未完成"; break;
            case SongWriteOperation::RadioLike: reason = L"私人FM喜欢未完成"; break;
            case SongWriteOperation::PlaylistTracks: reason = L"歌单操作未完成"; break;
            default: return;
            }
        }
        const auto suffix = L"（服务端代码 " + std::to_wstring(code) + L"）";
        if (!reason.ends_with(suffix)) reason += suffix;
        body.SetNamedValue(L"msg", JsonValue::CreateStringValue(hstring(reason)));
        body.SetNamedValue(L"message", JsonValue::CreateStringValue(hstring(reason)));
        ReplaceBody(response, body, encrypted);
        ++NcmSongWriteErrorDetails[detail + 4];
    } catch (...) {
        ++NcmSongWriteErrorDetails[detail + 5];
    }
}
} // namespace ncm
