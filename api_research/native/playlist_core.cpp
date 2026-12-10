#include "playlist_core.h"
#include "json_int64.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <map>
#include <set>
#include <vector>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;

namespace {
[[noreturn]] void Invalid(std::wstring_view message) {
    throw hresult_invalid_argument(hstring(message));
}
[[noreturn]] void Failed(std::wstring_view message) {
    throw hresult_error(E_FAIL, hstring(message));
}
std::int64_t Id(JsonObject const& item) {
    auto value = item.GetNamedNumber(L"id");
    if (!std::isfinite(value) || value <= 0 || value > 9007199254740991.0 || std::floor(value) != value)
        Invalid(L"Invalid song ID in playlist response");
    return static_cast<std::int64_t>(value);
}
void CheckSuccess(JsonObject const& result) {
    if (result.GetNamedNumber(L"code", 0) != 200)
        Failed(L"Upstream API rejected the request (no partial playlist returned)");
}
void Merge(std::map<std::int64_t, JsonObject>& target, JsonArray const& rows) {
    for (auto const& value : rows) {
        auto row = value.GetObject();
        target.insert_or_assign(Id(row), row);
    }
}
JsonObject Row(std::int64_t id) {
    JsonObject result;
    result.Insert(L"id", JsonValue::CreateNumberValue(static_cast<double>(id)));
    return result;
}
} // namespace

namespace ncm {
CompletionResult CompletePlaylist(std::wstring_view sourceJson, Transport const& transport, std::uint32_t batchSize) {
    if (!batchSize || batchSize > 1000) Invalid(L"Batch size must be between 1 and 1000");
    auto root = ParseJsonPreservingInt64(sourceJson);
    CheckSuccess(root);
    auto playlist = root.GetNamedObject(L"playlist");
    auto ids = playlist.GetNamedArray(L"trackIds");
    auto expectedNumber = playlist.GetNamedNumber(L"trackCount", ids.Size());
    if (!std::isfinite(expectedNumber) || expectedNumber < 0 || expectedNumber > 1000000 ||
        std::floor(expectedNumber) != expectedNumber)
        Invalid(L"Invalid trackCount");
    auto expected = static_cast<std::uint32_t>(expectedNumber);
    if (ids.Size() != expected) Failed(L"Server returned incomplete trackIds");

    std::vector<std::int64_t> order;
    order.reserve(ids.Size());
    for (auto const& value : ids)
        order.push_back(Id(value.GetObject()));
    std::map<std::int64_t, JsonObject> songs, privileges;
    Merge(songs, playlist.GetNamedArray(L"tracks", JsonArray{}));
    Merge(privileges, root.GetNamedArray(L"privileges", JsonArray{}));
    std::set<std::int64_t> queued;
    std::vector<std::int64_t> missing;
    for (auto id : order)
        if (!songs.contains(id) && queued.insert(id).second) missing.push_back(id);

    std::uint32_t requests = 0;
    for (std::size_t offset = 0; offset < missing.size(); offset += batchSize) {
        JsonArray batch;
        auto end = std::min(missing.size(), offset + batchSize);
        for (auto i = offset; i < end; ++i)
            batch.Append(Row(missing[i]));
        JsonObject request;
        request.Insert(L"c", JsonValue::CreateStringValue(batch.Stringify()));
        auto response = transport(L"/api/v3/song/detail", request);
        ++requests;
        CheckSuccess(response);
        Merge(songs, response.GetNamedArray(L"songs"));
        Merge(privileges, response.GetNamedArray(L"privileges", JsonArray{}));
    }
    JsonArray tracks, orderedPrivileges;
    for (auto id : order) {
        auto song = songs.find(id);
        if (song == songs.end()) Failed(L"Server omitted song details; playlist remains incomplete");
        tracks.Append(song->second);
        if (auto privilege = privileges.find(id); privilege != privileges.end())
            orderedPrivileges.Append(privilege->second);
    }
    playlist.Insert(L"tracks", tracks);
    root.Insert(L"privileges", orderedPrivileges);
    RepairRoundedPicIdsInJsonObject(root);
    return {StringifyJsonPreservingInt64(root), expected, tracks.Size(), requests};
}

Transport MakeHttpsTransport(std::wstring cookieHeader) {
    HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    HttpClient client(filter);
    return [client, cookie = std::move(cookieHeader)](std::wstring const& endpoint, JsonObject const& data) {
        if (endpoint != L"/api/v3/playlist/detail" && endpoint != L"/api/v3/song/detail")
            Invalid(L"Unexpected endpoint in playlist transport");
        auto fields = single_threaded_map<hstring, hstring>();
        for (auto const& field : data) {
            auto value = field.Value();
            fields.Insert(field.Key(),
                          value.ValueType() == JsonValueType::String ? value.GetString() : value.Stringify());
        }
        HttpRequestMessage request(HttpMethod::Post(), Uri(hstring(L"https://music.163.com" + endpoint)));
        request.Content(HttpFormUrlEncodedContent(fields));
        request.Headers().TryAppendWithoutValidation(L"Accept-Encoding", L"gzip, deflate");
        if (!cookie.empty() && !request.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie)))
            Invalid(L"Cookie header could not be attached");
        auto op = client.SendRequestAsync(request, HttpCompletionOption::ResponseContentRead);
        if (op.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
            op.Cancel();
            throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT), L"Playlist request timed out");
        }
        auto response = op.get();
        response.EnsureSuccessStatusCode();
        auto status = static_cast<int>(response.StatusCode());
        if (status >= 300) Failed(L"Playlist request redirected or failed");
        auto read = response.Content().ReadAsStringAsync();
        if (read.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
            read.Cancel();
            throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT), L"Playlist body timed out");
        }
        auto body = ParseJsonPreservingInt64(std::wstring_view(read.get()));
        CheckSuccess(body);
        return body;
    };
}

std::wstring FetchPlaylist(std::int64_t playlistId, Transport const& transport) {
    if (playlistId <= 0 || playlistId > 9007199254740991LL) Invalid(L"Invalid playlist ID");
    auto request = Row(playlistId);
    request.Insert(L"n", JsonValue::CreateNumberValue(100000));
    request.Insert(L"s", JsonValue::CreateNumberValue(8));
    auto result = transport(L"/api/v3/playlist/detail", request);
    CheckSuccess(result);
    return StringifyJsonPreservingInt64(result);
}
} // namespace ncm

extern "C" __declspec(dllexport) HRESULT __stdcall NcmCompletePlaylistJson(HSTRING originalJson, HSTRING cookieHeader,
                                                                           HSTRING* completedJson) noexcept {
    if (!completedJson) return E_POINTER;
    *completedJson = nullptr;
    if (!originalJson) return E_INVALIDARG;
    try {
        UINT32 sourceLength{}, cookieLength{};
        auto source = WindowsGetStringRawBuffer(originalJson, &sourceLength);
        auto cookies = WindowsGetStringRawBuffer(cookieHeader, &cookieLength);
        auto result = ncm::CompletePlaylist(std::wstring_view(source, sourceLength),
                                            ncm::MakeHttpsTransport(std::wstring(cookies, cookieLength)));
        return WindowsCreateString(result.json.data(), static_cast<UINT32>(result.json.size()), completedJson);
    } catch (...) {
        return to_hresult();
    }
}
