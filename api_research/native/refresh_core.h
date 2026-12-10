#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winstring.h>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <winrt/Windows.Data.Json.h>

namespace ncm {
using CookiePairs = std::map<std::wstring, std::wstring>;
enum class RefreshRoute { Eapi, Api, Web };
enum class RefreshEapiProfile { LegacyUwp, ModernIphone, ModernPc };
struct RefreshResponse {
    int httpStatus{};
    winrt::Windows::Data::Json::JsonObject body;
    std::vector<std::wstring> setCookies;
    RefreshRoute route{RefreshRoute::Eapi};
    bool sentRefreshOnlyCookie{};
    bool issuerSubdomain{};
};
using RefreshTransport = std::function<RefreshResponse(std::wstring const&)>;
CookiePairs ParseCookieHeader(std::wstring const& value);
std::vector<std::wstring> SplitSetCookieHeader(std::wstring const& value);
std::wstring MergeSetCookies(std::wstring const& requestCookie, std::vector<std::wstring> const& setCookies);
// Decode the original outgoing EAPI form, verifying signed path and digest, and
// extract the exact header identity. All returned credentials remain in memory.
std::wstring DecodeEapiFormPayload(std::wstring const& form, std::wstring const& internalPath);
std::wstring ExtractEapiCookieHeader(std::wstring const& form, std::wstring const& internalPath);
// Inspect the outgoing EAPI form's e_r flag (true if encrypted response requested).
std::optional<bool> EapiFormWantsEncryptedResponse(std::wstring const& form, std::wstring const& internalPath);
std::optional<std::wstring> BindCommentFormCsrf(std::wstring const& form, std::wstring const& path,
                                                std::wstring const& user, std::wstring const& csrf);
std::optional<std::wstring> AmendCommentEapiForm(std::wstring const& form, std::wstring const& path,
                                                 std::wstring const& user, std::wstring const& csrf,
                                                 std::wstring const& newAppver = {});
// Converts the original comment write target (like, unlike, add, reply, delete,
// user/comments/reply, user/comments/delete) into the web contract after checking
// its signed identity against the cookies of this same request.
winrt::Windows::Data::Json::JsonObject CommentWebFields(std::wstring const& form, std::wstring const& path,
                                                        std::wstring const& user, std::wstring const& csrf);
// Converts an unencrypted-response comment list EAPI payload into raw WEAPI JSON,
// preserving exact 64-bit numeric fields and validating session consistency.
std::optional<std::wstring> CommentListWebJson(std::wstring const& form, std::wstring const& path,
                                               std::wstring const& user, std::wstring const& csrf);
// Converts an unencrypted-response song/radio/playlist write EAPI payload into
// raw WEAPI JSON, preserving exact 64-bit numeric fields, binding csrf_token,
// and verifying session consistency against explicit cookies.
std::optional<std::wstring> BuildSongWriteWebJson(std::wstring const& form, std::wstring const& path,
                                                  std::wstring const& user, std::wstring const& csrf);
bool ContainsSetCookieUpdates(std::wstring const& persisted, std::vector<std::wstring> const& updates);
// QQ login persists a flat Cookie header; ordinary responses may persist full
// Set-Cookie records. Normalize either form, dropping cookie attributes.
std::wstring NormalizeStoredCookieHeader(std::wstring const& persisted);
// refreshOnlyCookie is one MUSIC_R_U=name/value pair obtained for exactly the
// selected HTTPS URI. It is added only to that request, never to app-wide state.
RefreshTransport MakeRefreshHttpsTransport(std::wstring userAgent = {}, std::wstring refreshOnlyCookie = {},
                                           RefreshRoute route = RefreshRoute::Eapi,
                                           RefreshEapiProfile profile = RefreshEapiProfile::LegacyUwp);
// Exposed for offline wire tests and modern EAPI profile preparation.
std::wstring BuildEapiRefreshCookies(std::wstring const& regularCookie, RefreshEapiProfile profile,
                                     std::wstring const& deviceId = {});
std::wstring FormatEapiWireCookieHeader(std::wstring const& regularCookie, std::wstring const& refreshOnlyCookie,
                                        RefreshEapiProfile profile);
// Exposed for offline wire tests. Caller must supply only a path-matched cookie.
std::wstring RefreshRequestCookieHeader(std::wstring const& regularHeader, std::wstring const& refreshOnlyCookie);
// Returns a JSON object containing credentials. Keep in memory; do not log it.
// For code=200, feed setCookie entries to the ORIGINAL UWP CookieService.SetCookies
// so static EAPI tokens, WebView cookies, and persistence all remain synchronized.
std::wstring RefreshLogin(std::wstring const& explicitCookieHeader, RefreshTransport const&);
} // namespace ncm

extern "C" __declspec(dllexport) HRESULT __stdcall NcmRefreshLogin(HSTRING cookieHeader, HSTRING* resultJson) noexcept;
