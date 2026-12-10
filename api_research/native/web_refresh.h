#pragma once
#include "refresh_core.h"
#include <winrt/Windows.Web.Http.h>

namespace ncm {
winrt::Windows::Web::Http::HttpFormUrlEncodedContent
MakeCommentWebContent(winrt::Windows::Data::Json::JsonObject const& fields);
winrt::Windows::Web::Http::HttpFormUrlEncodedContent MakeCommentWebContentFromJson(std::wstring_view json);
// The caller supplies a grant selected by the cookie jar for exactly
// https://music.163.com/weapi/login/token/refresh. An empty grant is valid.
std::wstring WebRefreshCookieHeader(std::wstring const& regularCookies, std::wstring const& refreshOnlyCookie);
RefreshTransport MakeWebRefreshTransport(std::wstring userAgent, std::wstring refreshOnlyCookie);
winrt::Windows::Data::Json::JsonObject PostCommentVerification(std::wstring const& internalPath,
                                                               winrt::Windows::Data::Json::JsonObject const& data,
                                                               std::wstring const& cookieHeader,
                                                               std::wstring const& userAgent);
// Read-only WEAPI helper strictly allowlisted for historical daily recommend endpoints.
std::wstring PostDailyHistoryWeapi(std::wstring const& internalPath, winrt::Windows::Data::Json::JsonObject const& data,
                                   std::wstring const& cookieHeader, std::wstring const& userAgent = {});
} // namespace ncm
