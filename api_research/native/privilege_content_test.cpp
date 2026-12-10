#include "privilege_content.h"
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using namespace Windows::Storage::Streams;
using namespace Windows::Security::Cryptography;
std::atomic<std::uint64_t> epoch{1};
std::atomic<bool> loginBlocked{false};
extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return epoch.load();
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return !loginBlocked.load();
}
constexpr wchar_t fixture[] =
    L"params="
    L"8ED7AE6E9A7647D5A97D9C76ED7F3FC12F0596695227E001F6172D3975A3EC3DE69A5096C6A1399F5BB58D20AD26FACB917BDAFAA8893D0BC"
    L"88B08C4C1E4C56D4425C953E66CFFB50879BF1D3296C91E53682656B2E4124D0B00576F51BE38055E6B5A40D1CBEA19A3FB70137DEE88287B"
    L"4FEF0F7BC84E6B8766D124F8AACE8AEAD2E3AC2B473B8633B785E0AB7E4301A26BED23E8BC97F218F92F292CD80641764B3D107F6BDB666AB"
    L"E83D153B9F5F7";
void Require(bool ok) {
    if (!ok) throw std::runtime_error("privilege proxy test failed");
}
JsonObject Parse(std::wstring_view value) {
    return JsonObject::Parse(hstring(value));
}
JsonObject Row(int id, bool original = false) {
    auto row = Parse(L"{\"id\":" + std::to_wstring(id) + L"}");
    row.Insert(L"pl", JsonValue::CreateNumberValue((original ? id % 2 : id % 3) == 0 ? 0 : 320000));
    row.Insert(L"fee", JsonValue::CreateNumberValue(1));
    row.Insert(L"st", JsonValue::CreateNumberValue(original ? -200 : 0));
    return row;
}
HttpBufferContent RequestContent() {
    return HttpBufferContent(CryptographicBuffer::ConvertStringToBinary(fixture, BinaryStringEncoding::Utf8));
}
JsonObject Original() {
    auto envelope = Parse(LR"({"code":200,"visible":false,"mvInfoEnabled":true,"marker":"preserve","data":[]})");
    auto data = envelope.GetNamedArray(L"data");
    for (int i = 1; i <= 1000; ++i)
        data.Append(Row(i, true));
    return envelope;
}
ncm::PrivilegeTransportFactory Fake(std::atomic<int>& calls, bool omitLastPrivilege = false) {
    return [&calls, omitLastPrivilege](auto const&) {
        return [&calls, omitLastPrivilege](std::wstring const& path, JsonObject const& data) {
            ++calls;
            if (path == L"/api/v3/playlist/detail") {
                auto result =
                    Parse(LR"({"code":200,"playlist":{"trackCount":2507,"trackIds":[],"tracks":[]},"privileges":[]})");
                auto playlist = result.GetNamedObject(L"playlist");
                for (int i = 1; i <= 2507; ++i)
                    playlist.GetNamedArray(L"trackIds").Append(Row(i));
                return result;
            }
            Require(path == L"/api/v3/song/detail");
            auto batch = JsonArray::Parse(data.GetNamedString(L"c"));
            Require(batch.Size() <= 400);
            auto result = Parse(LR"({"code":200,"songs":[],"privileges":[]})");
            for (int i = static_cast<int>(batch.Size()) - 1; i >= 0; --i) {
                auto id = static_cast<int>(batch.GetAt(i).GetObject().GetNamedNumber(L"id"));
                result.GetNamedArray(L"songs").Append(Row(id));
                if (!omitLastPrivilege || id != 2507) result.GetNamedArray(L"privileges").Append(Row(id));
            }
            return result;
        };
    };
}
void SelfTest() {
    auto decoded = ncm::DecodePrivilegeRequest(fixture);
    Require(decoded.playlistId == 5027615630LL);
    std::atomic<int> calls{};
    auto wrapped = ncm::MakePrivilegeContent(HttpBufferContent(ncm::EncodeEapiResponse(Original(), true)),
                                             RequestContent(), 1, Fake(calls));
    auto read = wrapped.ReadAsBufferAsync();
    auto buffering = wrapped.BufferAllAsync();
    auto bytes = read.get();
    buffering.get();
    Require(calls == 5); // one metadata + four missing-permission batches despite concurrent readers
    bool encrypted{};
    auto complete = ncm::DecodeEapiResponse(bytes, encrypted);
    Require(encrypted && complete.GetNamedString(L"marker") == L"preserve" && !complete.GetNamedBoolean(L"visible"));
    auto data = complete.GetNamedArray(L"data");
    Require(data.Size() == 2507);
    for (unsigned i = 0; i < data.Size(); ++i) {
        auto row = data.GetAt(i).GetObject();
        Require(row.GetNamedNumber(L"id") == i + 1);
        auto expected = Row(static_cast<int>(i + 1), i < 1000);
        Require(row.GetNamedNumber(L"pl") == expected.GetNamedNumber(L"pl"));
        Require(row.GetNamedNumber(L"st") == expected.GetNamedNumber(L"st"));
    }
    auto input = wrapped.ReadAsInputStreamAsync().get();
    auto streamBuffer = input.ReadAsync(Buffer(bytes.Length()), bytes.Length(), InputStreamOptions::None).get();
    Require(streamBuffer.Length() == bytes.Length());
    InMemoryRandomAccessStream output;
    Require(wrapped.WriteToStreamAsync(output).get() == bytes.Length() && output.Size() == bytes.Length());
    Require(calls == 5);
    std::uint64_t length = 999;
    Require(!wrapped.TryComputeLength(length) && length == 0);
    auto plain = ncm::MakePrivilegeContent(HttpStringContent(Original().Stringify()), RequestContent(), 1, Fake(calls));
    Require(JsonObject::Parse(plain.ReadAsStringAsync().get()).GetNamedArray(L"data").Size() == 2507);
    auto before = calls.load();
    auto failedOriginal =
        ncm::MakePrivilegeContent(HttpStringContent(L"{\"code\":301}"), RequestContent(), 1, Fake(calls));
    Require(JsonObject::Parse(failedOriginal.ReadAsStringAsync().get()).GetNamedNumber(L"code") == 301 &&
            calls == before);
    auto missing =
        ncm::MakePrivilegeContent(HttpStringContent(Original().Stringify()), RequestContent(), 1, Fake(calls, true));
    bool failed = false;
    try {
        missing.ReadAsBufferAsync().get();
    } catch (hresult_error const&) {
        failed = true;
    }
    Require(failed); // never return a partly completed permission list
    auto cancelled =
        ncm::MakePrivilegeContent(HttpStringContent(Original().Stringify()), RequestContent(), 1, Fake(calls));
    epoch = 2;
    failed = false;
    try {
        cancelled.ReadAsBufferAsync().get();
    } catch (hresult_error const&) {
        failed = true;
    }
    Require(failed);
    epoch = 1;
    auto duringLogin =
        ncm::MakePrivilegeContent(HttpStringContent(Original().Stringify()), RequestContent(), 1, Fake(calls));
    loginBlocked = true;
    failed = false;
    try {
        duringLogin.ReadAsBufferAsync().get();
    } catch (hresult_error const&) {
        failed = true;
    }
    Require(failed);
    loginBlocked = false;

    HttpResponseMessage response;
    auto request = HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/playlist/privilege"));
    request.Content(RequestContent());
    response.RequestMessage(request);
    response.Content(HttpStringContent(L"{\"code\":301}"));
    auto self = get_abi(response);
    auto original = reinterpret_cast<NcmPrivilegeComCall2>((*reinterpret_cast<void***>(self))[6]);
    void* first{};
    void* second{};
    bool handled{};
    Require(SUCCEEDED(NcmDispatchPrivilegeContent(self, &first, original, 6, &handled)) && handled && first);
    Require(SUCCEEDED(NcmDispatchPrivilegeContent(self, &second, original, 6, &handled)) && handled && second == first);
    static_cast<::IUnknown*>(first)->Release();
    static_cast<::IUnknown*>(second)->Release();
    auto other = response.as<IClosable>();
    handled = true;
    Require(SUCCEEDED(NcmDispatchPrivilegeContent(get_abi(other), &first, original, 6, &handled)) && !handled);
    InMemoryRandomAccessStream sentStream;
    request.Content(HttpStreamContent(sentStream));
    handled = true;
    Require(SUCCEEDED(NcmDispatchPrivilegeContent(self, &first, original, 6, &handled)) && !handled);
    std::cout << "PASS: 2507 full permissions, original rights preserved, encrypted/plain envelopes, concurrent/single "
                 "materialization, Buffer/String/InputStream/WriteToStream, missing-data failure, auth epoch, exact "
                 "slot/QI, stream request untouched\n";
}
void LiveTest() {
    HttpBaseProtocolFilter filter;
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.AllowAutoRedirect(false);
    HttpClient client(filter);
    auto request = HttpRequestMessage(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/playlist/privilege"));
    request.Content(RequestContent());
    request.Content().Headers().TryAppendWithoutValidation(L"Content-Type", L"application/x-www-form-urlencoded");
    auto response = client.SendRequestAsync(request).get();
    response.EnsureSuccessStatusCode();
    auto self = get_abi(response);
    auto original = reinterpret_cast<NcmPrivilegeComCall2>((*reinterpret_cast<void***>(self))[6]);
    void* raw{};
    bool handled{};
    check_hresult(NcmDispatchPrivilegeContent(self, &raw, original, 6, &handled));
    Require(handled && raw);
    IHttpContent wrapped{raw, take_ownership_from_abi};
    bool encrypted{};
    auto body = ncm::DecodeEapiResponse(wrapped.ReadAsBufferAsync().get(), encrypted);
    auto data = body.GetNamedArray(L"data");
    unsigned unavailable = 0;
    for (auto const& value : data)
        if (value.GetObject().GetNamedNumber(L"pl", 0) == 0) ++unavailable;
    Require(data.Size() == 3006);
    std::ofstream file("native_privilege_3006.json", std::ios::binary);
    file << to_string(body.Stringify());
    if (!file) throw std::runtime_error("Cannot write public fixture");
    std::cout << "original=" << NcmPrivilegeCounters[7].load() << " complete=" << data.Size()
              << " unavailable=" << unavailable << " encrypted=" << encrypted << "\n";
}
int wmain(int argc, wchar_t** argv) {
    init_apartment(apartment_type::multi_threaded);
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--live-public")
            LiveTest();
        else
            SelfTest();
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
