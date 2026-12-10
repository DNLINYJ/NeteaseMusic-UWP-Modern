#include "comment_http.h"
#include "expired_request.h"
#include "privilege_content.h"
#include "web_refresh.h"
#include <algorithm>
#include <cmath>
#include <cwctype>
#include <optional>
#include <string>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Web::Http;

#ifndef NCM_COMMENT_PROFILE
#define NCM_COMMENT_PROFILE 1
#endif
static_assert(NCM_COMMENT_PROFILE >= 1 && NCM_COMMENT_PROFILE <= 3, "Unsupported NCM_COMMENT_PROFILE");

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentResults[40]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentErrorDetails[48]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentSessionFlags[8]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentCsrfResult[2]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentWebResult[7]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentWireProtocol[8]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentUaFlags[7]{};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentProfile{NCM_COMMENT_PROFILE};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentListResult{};

namespace {
enum class Reason : unsigned { None, Unspecified, Verification, RateLimit, LikeState, Login, Unavailable, Other };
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

// Inspect only headers exposed on this exact comment operation. Windows may
// attach cookies at transport time which are invisible on HttpRequestMessage.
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

std::uint64_t SessionFlags(HttpRequestMessage const& request, ncm::CommentOperation operation,
                           HttpRequestMessage const& sourceRequest) noexcept {
    std::uint64_t flags{};
    ncm::CookiePairs outer;
    try {
        if (ncm::IdentifyCommentRequest(request) != operation) return 0;
        if (operation != ncm::CommentOperation::None && operation != ncm::CommentOperation::List) {
            auto uri = request.RequestUri();
            if (!uri.Query().empty() || !uri.Fragment().empty()) return 0;
            try {
                ObserveExplicitCookies(request, outer, flags);
            } catch (...) {}
        }
    } catch (...) {
        return 0;
    }
    try {
        // The original EAPI object is held directly by the send coroutine.
        // It is never recovered from externally writable request properties.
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

std::wstring Lower(std::wstring text) {
    for (auto& ch : text)
        ch = static_cast<wchar_t>(std::towlower(ch));
    return text;
}

// Server error messages are displayed in the original plain-text UI. Keep one
// line, bounded, and omit URL details (which may be one-time verification data).
std::wstring DisplayText(JsonObject const& body, wchar_t const* key) {
    auto field = body.GetNamedValue(key, nullptr);
    if (!field || field.ValueType() != JsonValueType::String) return {};
    auto source = field.GetString();
    std::wstring clean;
    bool space = false;
    auto s = std::wstring_view(source);
    for (std::size_t i = 0; i < s.size() && clean.size() < 256; i++) {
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
    if (ContainsAny(text, {L"安全验证", L"安全风险", L"行为验证", L"验证码", L"security verification", L"captcha"}))
        return Reason::Verification;
    if (ContainsAny(text, {L"过于频繁", L"太过频繁", L"操作频繁", L"操作太快", L"频率过高", L"rate limit",
                           L"too many requests"}))
        return Reason::RateLimit;
    if (ContainsAny(text, {L"已经点赞", L"已点赞", L"已经赞过", L"已赞过", L"重复点赞", L"未点赞", L"没有点赞",
                           L"already liked", L"already unliked"}))
        return Reason::LikeState;
    if (ContainsAny(text, {L"未登录", L"请登录", L"请先登录", L"重新登录", L"登录失效", L"登录已过期", L"not logged in",
                           L"login required"}))
        return Reason::Login;
    if (ContainsAny(
            text, {L"评论不存在", L"评论已删除", L"评论已被删除", L"资源不存在", L"评论被删除", L"comment not found"}))
        return Reason::Unavailable;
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

bool IsThreadPath(std::wstring_view suffix) {
    for (std::wstring_view prefix : {L"R_SO_4_", L"A_PL_0_", L"R_PL_0_", L"R_MV_5_", L"R_AL_3_", L"A_DJ_1_", L"A_EV_2_",
                                     L"R_VI_62_", L"A_DR_14_"}) {
        if (!suffix.starts_with(prefix)) continue;
        auto id = suffix.substr(prefix.size());
        return !id.empty() && id.size() <= 128 && std::all_of(id.begin(), id.end(), [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || c == L'_' ||
                   c == L'-';
        });
    }
    return false;
}

std::wstring_view TrimView(std::wstring_view s) {
    auto first = s.find_first_not_of(L" \t");
    if (first == s.npos) return {};
    auto last = s.find_last_not_of(L" \t");
    return s.substr(first, last - first + 1);
}

enum class CookieMode { Keep, StripUwpMetadata, RewriteAppver141 };

std::optional<std::wstring> TransformCookieHeader(std::wstring_view raw, CookieMode mode) {
    if (raw.size() > 16 * 1024 || raw.find_first_of(L"\"\r\n,") != raw.npos) return std::nullopt;
    if (mode == CookieMode::Keep) return std::wstring(raw);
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
            auto lower = Lower(std::wstring(name));
            bool skip = false;
            std::wstring entry;
            if (mode == CookieMode::StripUwpMetadata) {
                if (lower == L"os" || lower == L"osver" || lower == L"appver" || lower == L"deviceid" ||
                    lower == L"requestid" || lower == L"channel" || lower == L"buildver" || lower == L"resolution" ||
                    lower == L"mobilename" || lower == L"versioncode" || lower == L"clientsign" || lower == L"brand" ||
                    lower == L"mode")
                    skip = true;
                else
                    entry = std::wstring(name) + L"=" + std::wstring(value);
            } else if (mode == CookieMode::RewriteAppver141) {
                if (lower == L"appver")
                    entry = std::wstring(name) + L"=1.4.1";
                else
                    entry = std::wstring(name) + L"=" + std::wstring(value);
            }
            if (!skip) {
                if (!out.empty()) out += L"; ";
                out += entry;
            }
        }
        if (sep == remaining.npos) break;
        remaining.remove_prefix(sep + 1);
    }
    return out;
}

HttpBufferContent MakeEapiBufferContent(std::wstring const& form,
                                        Headers::HttpContentHeaderCollection const& sourceHeaders) {
    using namespace Windows::Security::Cryptography;
    HttpBufferContent replacement(
        CryptographicBuffer::ConvertStringToBinary(hstring(form), BinaryStringEncoding::Utf8));
    auto updated = replacement.Headers();
    for (auto const& field : sourceHeaders) {
        if (Lower(std::wstring(field.Key())) == L"content-length") continue;
        if (!updated.TryAppendWithoutValidation(field.Key(), field.Value())) throw hresult_error(E_FAIL);
    }
    return replacement;
}

bool CopyPreparedHeaders(HttpRequestMessage const& source, HttpRequestMessage const& prepared,
                         std::wstring const& sourceAgent, wchar_t const* fallbackAgent, CookieMode cookieMode,
                         bool dropHost, bool addWebHeaders) {
    auto sourceHeaders = source.Headers();
    auto target = prepared.Headers();
    std::optional<std::wstring> cookieOut;
    if (sourceHeaders.HasKey(L"Cookie")) {
        cookieOut = TransformCookieHeader(sourceHeaders.Lookup(L"Cookie"), cookieMode);
        if (!cookieOut) return false;
    }
    for (auto const& header : sourceHeaders) {
        auto lower = Lower(std::wstring(header.Key()));
        if (lower == L"cookie") continue;
        if (dropHost && lower == L"host") continue;
        if (sourceAgent.empty() && lower == L"user-agent") continue;
        if (!target.TryAppendWithoutValidation(header.Key(), header.Value())) return false;
    }
    if (cookieOut && !cookieOut->empty()) {
        if (!target.TryAppendWithoutValidation(L"Cookie", hstring(*cookieOut))) return false;
    }
    if (sourceAgent.empty()) {
        if (!target.TryAppendWithoutValidation(L"User-Agent", hstring(fallbackAgent))) return false;
    }
    if (addWebHeaders) {
        if (!target.HasKey(L"Referer")) target.Referer(Windows::Foundation::Uri(L"https://music.163.com/"));
        if (!target.HasKey(L"Origin") && !target.TryAppendWithoutValidation(L"Origin", L"https://music.163.com"))
            return false;
    }
    for (auto const& property : source.Properties())
        prepared.Properties().Insert(property.Key(), property.Value());
    return true;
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
CommentOperation IdentifyCommentRequest(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return CommentOperation::None;
        auto uri = request.RequestUri();
        auto host = uri.Host();
        if (uri.SchemeName() != L"https" || (host != L"music.163.com" && host != L"interfacepc.music.163.com") ||
            uri.Port() != 443 || !uri.UserName().empty() || !uri.Password().empty())
            return CommentOperation::None;
        const auto pathText = uri.Path();
        const std::wstring_view path = pathText;
        if (path == L"/eapi/v1/comment/like" || path == L"/weapi/v1/comment/like") return CommentOperation::Like;
        if (path == L"/eapi/v1/comment/unlike" || path == L"/weapi/v1/comment/unlike") return CommentOperation::Unlike;
        if (path == L"/eapi/v1/resource/comments/add" || path == L"/weapi/resource/comments/add" ||
            path == L"/weapi/v1/resource/comments/add")
            return CommentOperation::Add;
        if (path == L"/eapi/v1/resource/comments/reply" || path == L"/weapi/v1/resource/comments/reply" ||
            path == L"/weapi/resource/comments/reply")
            return CommentOperation::Reply;
        if (path == L"/eapi/resource/comments/delete" || path == L"/weapi/resource/comments/delete")
            return CommentOperation::Delete;
        if (path == L"/eapi/user/comments/reply" || path == L"/weapi/user/comments/reply")
            return CommentOperation::UserReply;
        if (path == L"/eapi/user/comments/delete" || path == L"/weapi/user/comments/delete")
            return CommentOperation::UserDelete;
        for (std::wstring_view prefix : {L"/eapi/v1/resource/comments", L"/weapi/v1/resource/comments"}) {
            if (path == prefix || path == std::wstring(prefix) + L"/get") return CommentOperation::List;
            if (path.starts_with(prefix) && path.size() > prefix.size() && path[prefix.size()] == L'/' &&
                IsThreadPath(path.substr(prefix.size() + 1)))
                return CommentOperation::List;
        }
    } catch (...) {}
    return CommentOperation::None;
}

HttpRequestMessage PrepareCommentRequest(HttpRequestMessage const& request) noexcept {
    auto operation = IdentifyCommentRequest(request);
    if (operation == CommentOperation::None) return nullptr;
    if (operation == CommentOperation::List) {
        struct ListResult {
            CommentCsrfResult status = CommentCsrfResult::UnsupportedHttp;
            ~ListResult() { NcmCommentListResult.store(static_cast<std::uint64_t>(status)); }
        } result;
        try {
            auto uri = request.RequestUri();
            if (uri.Host() != L"music.163.com" || !std::wstring_view(uri.Path()).starts_with(L"/eapi/") ||
                !uri.Query().empty() || !uri.Fragment().empty())
                return nullptr;
            auto headers = request.Headers();
            std::wstring userAgent;
            if (headers.HasKey(L"User-Agent")) userAgent = headers.Lookup(L"User-Agent");
            if (headers.HasKey(L"Host")) {
                auto host = Lower(std::wstring(headers.Lookup(L"Host")));
                if (host != L"music.163.com" && host != L"music.163.com:443") return nullptr;
            }
            for (auto key : {L"Authorization", L"Signature", L"Signature-Input", L"Digest", L"Content-Digest",
                             L"Repr-Digest", L"Content-MD5", L"Content-Encoding", L"Content-Length", L"Content-Range"})
                if (headers.HasKey(key)) return nullptr;
            result.status = CommentCsrfResult::NoExplicitSession;
            CookiePairs outer;
            std::uint64_t flags{};
            ObserveExplicitCookies(request, outer, flags);
            if ((flags & ExplicitCookie) && !(flags & ExplicitParsed)) return nullptr;
            if ((flags & ExplicitUser) && (flags & ExplicitGuest)) return nullptr;
            std::wstring user, csrf;
            if ((flags & ExplicitUser) && !(flags & ExplicitGuest)) {
                user = outer.at(L"MUSIC_U");
                if (flags & ExplicitCsrf) csrf = outer.at(L"__csrf");
            }
            result.status = CommentCsrfResult::UnsupportedContent;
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
            auto path = std::wstring(uri.Path());
            auto internalPath = L"/api/" + path.substr(6);
            result.status = CommentCsrfResult::FormUnchanged;
#if NCM_COMMENT_PROFILE == 1
            std::optional<std::wstring> amended;
            if (!user.empty() && !csrf.empty()) {
                amended = AmendCommentEapiForm(form, internalPath, user, csrf, L"");
            }
            if (!amended && !userAgent.empty()) return nullptr;
            result.status = CommentCsrfResult::CommitFailed;
            HttpRequestMessage prepared(HttpMethod::Post(), uri);
            if (!CopyPreparedHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/3.1.0", CookieMode::Keep,
                                     false, false))
                return nullptr;
            prepared.Content(MakeEapiBufferContent(amended ? *amended : form, contentHeaders));
            result.status = CommentCsrfResult::Bound;
            return prepared;
#elif NCM_COMMENT_PROFILE == 2
            auto webJson = CommentListWebJson(form, internalPath, user, csrf);
            if (!webJson) return nullptr;
            result.status = CommentCsrfResult::CommitFailed;
            HttpRequestMessage prepared(HttpMethod::Post(),
                                        Windows::Foundation::Uri(L"https://music.163.com/weapi/" + path.substr(6)));
            if (!CopyPreparedHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/3.1.0",
                                     CookieMode::StripUwpMetadata, false, true))
                return nullptr;
            prepared.Content(MakeCommentWebContentFromJson(*webJson));
            result.status = CommentCsrfResult::Bound;
            return prepared;
#elif NCM_COMMENT_PROFILE == 3
            auto amended = AmendCommentEapiForm(form, internalPath, user, csrf, L"1.4.1");
            result.status = CommentCsrfResult::CommitFailed;
            HttpRequestMessage prepared(HttpMethod::Post(),
                                        Windows::Foundation::Uri(L"https://interfacepc.music.163.com" + path));
            if (!CopyPreparedHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/1.4.1",
                                     CookieMode::RewriteAppver141, true, false))
                return nullptr;
            prepared.Content(MakeEapiBufferContent(amended ? *amended : form, contentHeaders));
            result.status = CommentCsrfResult::Bound;
            return prepared;
#endif
        } catch (...) {
            return nullptr;
        }
    }

    const auto opNum = static_cast<unsigned>(operation);
    if (opNum < 2 || opNum > 8) return nullptr;
    const unsigned index = opNum - 2;
    struct Result {
        unsigned index;
        CommentCsrfResult status = CommentCsrfResult::UnsupportedHttp;
        std::uint64_t uaFlags{};
        ~Result() {
            NcmCommentWebResult[index].store(static_cast<std::uint64_t>(status));
            NcmCommentUaFlags[index].store(uaFlags);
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
        result.status = CommentCsrfResult::NoExplicitSession;
        CookiePairs outer;
        std::uint64_t flags{};
        ObserveExplicitCookies(request, outer, flags);
        constexpr auto required = ExplicitParsed | ExplicitUser;
        if ((flags & required) != required || (flags & ExplicitGuest)) return nullptr;
        const std::wstring csrf = (flags & ExplicitCsrf) ? outer.at(L"__csrf") : std::wstring{};

        result.status = CommentCsrfResult::UnsupportedContent;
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
        result.status = CommentCsrfResult::FormUnchanged;
#if NCM_COMMENT_PROFILE == 3
        auto amended = AmendCommentEapiForm(form, internalPath, outer.at(L"MUSIC_U"), csrf, L"1.4.1");
        result.status = CommentCsrfResult::CommitFailed;
        HttpRequestMessage prepared(HttpMethod::Post(),
                                    Windows::Foundation::Uri(L"https://interfacepc.music.163.com" + pathStr));
        if (!CopyPreparedHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/1.4.1",
                                 CookieMode::RewriteAppver141, true, false))
            return nullptr;
        prepared.Content(MakeEapiBufferContent(amended ? *amended : form, contentHeaders));
#else
        auto fields = CommentWebFields(form, internalPath, outer.at(L"MUSIC_U"), csrf);
        result.status = CommentCsrfResult::CommitFailed;
        wchar_t const* weapiUri = nullptr;
        switch (operation) {
        case CommentOperation::Like: weapiUri = L"https://music.163.com/weapi/v1/comment/like"; break;
        case CommentOperation::Unlike: weapiUri = L"https://music.163.com/weapi/v1/comment/unlike"; break;
        case CommentOperation::Add: weapiUri = L"https://music.163.com/weapi/resource/comments/add"; break;
        case CommentOperation::Reply: weapiUri = L"https://music.163.com/weapi/v1/resource/comments/reply"; break;
        case CommentOperation::Delete: weapiUri = L"https://music.163.com/weapi/resource/comments/delete"; break;
        case CommentOperation::UserReply: weapiUri = L"https://music.163.com/weapi/user/comments/reply"; break;
        case CommentOperation::UserDelete: weapiUri = L"https://music.163.com/weapi/user/comments/delete"; break;
        default: return nullptr;
        }
        HttpRequestMessage prepared(HttpMethod::Post(), Windows::Foundation::Uri(weapiUri));
        if (!CopyPreparedHeaders(request, prepared, userAgent, L"NeteaseMusicUWPRebuild/3.1.0",
                                 CookieMode::StripUwpMetadata, false, true))
            return nullptr;
        prepared.Content(MakeCommentWebContent(fields));
#endif
        if (userAgent.empty()) result.uaFlags |= 32;
        auto outgoingAgent = prepared.Headers().Lookup(L"User-Agent");
        result.uaFlags |= 256;
        if (headers.HasKey(L"User-Agent") && outgoingAgent == userAgent) result.uaFlags |= 8;
        if (!outgoingAgent.empty()) result.uaFlags |= 64;
        try {
            if (prepared.Headers().UserAgent().Size()) result.uaFlags |= 128;
        } catch (...) {}
        result.uaFlags |= 16;
        result.status = CommentCsrfResult::Bound;
        return prepared;
    } catch (...) {
        return nullptr;
    }
}

HttpRequestMessage PrepareCommentWebRequest(HttpRequestMessage const& request) noexcept {
    return PrepareCommentRequest(request);
}

bool BindCommentCsrf(HttpRequestMessage const& request) noexcept {
    auto op = IdentifyCommentRequest(request);
    if (op != CommentOperation::Like && op != CommentOperation::Unlike) return false;
    struct LastResult {
        std::atomic<std::uint64_t>& slot;
        CommentCsrfResult code = CommentCsrfResult::UnsupportedHttp;
        ~LastResult() { slot.store(static_cast<std::uint64_t>(code), std::memory_order_relaxed); }
    } result{NcmCommentCsrfResult[op == CommentOperation::Like ? 0 : 1]};
    try {
        auto uri = request.RequestUri();
        if (!uri.Query().empty() || !uri.Fragment().empty()) return false;
        auto headers = request.Headers();
        if (headers.HasKey(L"Host")) {
            auto host = Lower(std::wstring(headers.Lookup(L"Host")));
            if (host != L"music.163.com" && host != L"music.163.com:443") return false;
        }
        for (auto key : {L"Authorization", L"Signature", L"Signature-Input", L"Digest", L"Content-Digest",
                         L"Repr-Digest", L"Content-MD5", L"Content-Encoding", L"Content-Length", L"Content-Range"})
            if (headers.HasKey(key)) return false;
        result.code = CommentCsrfResult::NoExplicitSession;
        CookiePairs outer;
        std::uint64_t flags{};
        ObserveExplicitCookies(request, outer, flags);
        constexpr auto required = ExplicitParsed | ExplicitUser | ExplicitCsrf;
        if ((flags & required) != required || (flags & ExplicitGuest)) return false;

        result.code = CommentCsrfResult::UnsupportedContent;
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") return false;
        std::uint64_t length{};
        if (!content.TryComputeLength(length) || !length || length > 128 * 1024) return false;
        auto fields = content.Headers();
        auto type = fields.ContentType();
        if (type && Lower(std::wstring(type.MediaType())) != L"application/x-www-form-urlencoded") return false;
        for (auto key :
             {L"Content-Encoding", L"Content-MD5", L"Content-Range", L"Digest", L"Content-Digest", L"Repr-Digest"})
            if (fields.HasKey(key)) return false;
        auto read = content.ReadAsStringAsync();
        if (read.Status() != Windows::Foundation::AsyncStatus::Completed) return false;
        auto form = std::wstring(read.GetResults());
        if (form.size() != length) return false;
        result.code = CommentCsrfResult::FormUnchanged;
        auto amended = BindCommentFormCsrf(form, L"/api/" + std::wstring(uri.Path()).substr(6), outer.at(L"MUSIC_U"),
                                           outer.at(L"__csrf"));
        if (!amended) return false;

        result.code = CommentCsrfResult::CommitFailed;
        using namespace Windows::Security::Cryptography;
        HttpBufferContent replacement(
            CryptographicBuffer::ConvertStringToBinary(hstring(*amended), BinaryStringEncoding::Utf8));
        auto updated = replacement.Headers();
        for (auto const& field : fields) {
            if (Lower(std::wstring(field.Key())) == L"content-length") continue;
            if (!updated.TryAppendWithoutValidation(field.Key(), field.Value())) return false;
        }
        request.Content(replacement);
        result.code = CommentCsrfResult::Bound;
        return true;
    } catch (...) {
        return false;
    }
}

void ObserveCommentResponse(CommentOperation operation, HttpResponseMessage const& response,
                            CommentRefusalObserver const& onRefusal, HttpRequestMessage const& sourceRequest) noexcept {
    auto number = static_cast<unsigned>(operation);
    if (number < 1 || number > 8 || !response) return;
    auto base = (number - 1) * 5;
    auto detail = (number - 1) * 6;
    ++NcmCommentResults[base];
    try {
        auto request = response.RequestMessage();
        NcmCommentSessionFlags[number - 1] = request ? SessionFlags(request, operation, sourceRequest) : 0;
        NcmCommentWireProtocol[number - 1] = 0;
        if (request && request.RequestUri()) {
            auto uri = request.RequestUri();
            auto path = uri.Path();
            if (std::wstring_view(path).starts_with(L"/weapi/"))
                NcmCommentWireProtocol[number - 1] = 2;
            else if (std::wstring_view(path).starts_with(L"/eapi/"))
                NcmCommentWireProtocol[number - 1] = (uri.Host() == L"interfacepc.music.163.com") ? 3 : 1;
        }
        for (unsigned i = 0; i < 4; i++)
            NcmCommentErrorDetails[detail + i] = 0;
        NcmCommentResults[base + 1] = static_cast<unsigned>(response.StatusCode());
        NcmCommentResults[base + 2] = UINT32_MAX;
        NcmCommentResults[base + 3] = 0;
        auto bytes = ReadBoundedBody(response, operation == CommentOperation::List ? 2 * 1024 * 1024 : 128 * 1024);
        if (!bytes || !bytes->Length()) return;
        bool encrypted{};
        auto body = DecodeEapiResponse(*bytes, encrypted);
        NcmCommentErrorDetails[detail + 2] = encrypted ? 2 : 1;
        auto parsed = Code(body);
        if (!parsed) return;
        const auto code = *parsed;
        NcmCommentResults[base + 2] = static_cast<std::uint32_t>(code);
        auto msg = DisplayText(body, L"msg");
        auto message = DisplayText(body, L"message");
        NcmCommentResults[base + 3] = !msg.empty() || !message.empty();
        NcmCommentErrorDetails[detail] = (body.HasKey(L"msg") ? 1u : 0u) | (body.HasKey(L"message") ? 2u : 0u) |
                                         (!msg.empty() ? 4u : 0u) | (!message.empty() ? 8u : 0u);
        const auto msgPlaceholder = Placeholder(msg), messagePlaceholder = Placeholder(message);
        NcmCommentErrorDetails[detail + 1] = (msgPlaceholder ? 1u : 0u) | (messagePlaceholder ? 2u : 0u);
        if (code == 200 && static_cast<unsigned>(response.StatusCode()) / 100 == 2) return;
        ++NcmCommentResults[base + 4];
        if (code == 200) return; // preserve inconsistent HTTP errors for normal transport handling
        if (operation != CommentOperation::List && onRefusal) {
            try {
                onRefusal(body);
            } catch (...) {} // A UI failure must preserve the original error.
        }
        auto reason = !msg.empty() && !msgPlaceholder ? msg : (!messagePlaceholder ? message : L"");
        NcmCommentErrorDetails[detail + 3] = static_cast<unsigned>(Classify(reason));
        if (reason.empty()) {
            switch (operation) {
            case CommentOperation::List: reason = L"评论刷新未完成"; break;
            case CommentOperation::Like: reason = L"评论点赞未完成"; break;
            case CommentOperation::Unlike: reason = L"取消评论点赞未完成"; break;
            case CommentOperation::Add: reason = L"发表评论未完成"; break;
            case CommentOperation::Reply:
            case CommentOperation::UserReply: reason = L"回复评论未完成"; break;
            case CommentOperation::Delete:
            case CommentOperation::UserDelete: reason = L"删除评论未完成"; break;
            default: return;
            }
        }
        const auto suffix = L"（服务端代码 " + std::to_wstring(code) + L"）";
        if (!reason.ends_with(suffix)) reason += suffix;
        body.SetNamedValue(L"msg", JsonValue::CreateStringValue(hstring(reason)));
        body.SetNamedValue(L"message", JsonValue::CreateStringValue(hstring(reason)));
        ReplaceBody(response, body, encrypted);
        ++NcmCommentErrorDetails[detail + 4];
    } catch (...) {
        ++NcmCommentErrorDetails[detail + 5];
    }
}
} // namespace ncm
