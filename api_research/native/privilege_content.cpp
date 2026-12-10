#include "privilege_content.h"
#include "json_int64.h"
#include "refresh_core.h"
#include <exception>
#include <cmath>
#include <cwctype>
#include <optional>
#include <appmodel.h>
#include <map>
#include <set>
#include <mutex>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Storage::Streams;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
bool NcmRefreshTokenAllowed(std::wstring const& token) noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmPrivilegeCounters[12]{};

namespace {
std::mutex cacheGate;
CryptographicKey EapiKey() {
    return SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7())
        .CreateSymmetricKey(
            CryptographicBuffer::ConvertStringToBinary(L"e82ckenh8dichen8", BinaryStringEncoding::Utf8));
}
std::int64_t IdValue(IJsonValue const& value) {
    if (value.ValueType() == JsonValueType::String) {
        auto text = std::wstring(value.GetString());
        std::size_t consumed{};
        auto id = std::stoll(text, &consumed);
        if (consumed != text.size() || id <= 0) throw hresult_invalid_argument(L"Invalid playlist ID");
        return id;
    }
    auto n = value.GetNumber();
    if (!(n > 0 && n <= 9007199254740991.0) || std::floor(n) != n) throw hresult_invalid_argument(L"Invalid ID");
    return static_cast<std::int64_t>(n);
}
std::int64_t Id(JsonObject const& row) {
    return IdValue(row.GetNamedValue(L"id"));
}
void ThrowCancelled() {
    throw hresult_canceled();
}
std::optional<std::wstring> CurrentPackagedToken() {
    UINT32 length{};
    auto package = GetCurrentPackageFullName(&length, nullptr);
    if (package == APPMODEL_ERROR_NO_PACKAGE) return std::nullopt; // standalone public test host
    if (package != ERROR_INSUFFICIENT_BUFFER) throw hresult_error(HRESULT_FROM_WIN32(package));
    auto containers = Windows::Storage::ApplicationData::Current().LocalSettings().Containers();
    if (!containers.HasKey(L"usersettings")) return std::wstring{};
    auto values = containers.Lookup(L"usersettings").Values();
    if (!values.HasKey(L"cookies")) return std::wstring{};
    auto stored = std::wstring(unbox_value<hstring>(values.Lookup(L"cookies")));
    auto pairs = ncm::ParseCookieHeader(ncm::NormalizeStoredCookieHeader(stored));
    auto current = pairs.find(L"MUSIC_U");
    return current == pairs.end() ? std::wstring{} : current->second;
}
} // namespace

namespace ncm {
PrivilegeRequest DecodePrivilegeRequest(std::wstring const& form) {
    constexpr wchar_t route[] = L"/api/playlist/privilege";
    auto position = form.find(L"params=");
    if (position == form.npos || (position && form[position - 1] != L'&'))
        throw hresult_invalid_argument(L"Missing EAPI params");
    position += 7;
    auto end = form.find(L'&', position);
    auto encoded = Uri::UnescapeComponent(hstring(form.substr(position, end == form.npos ? end : end - position)));
    auto decrypted =
        CryptographicEngine::Decrypt(EapiKey(), CryptographicBuffer::DecodeFromHexString(encoded), nullptr);
    std::wstring plain(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, decrypted));
    std::wstring separator = L"-36cd479b6b5-";
    auto first = plain.find(separator), last = plain.rfind(separator);
    if (first == plain.npos || first == last || plain.substr(0, first) != route)
        throw hresult_invalid_argument(L"Wrong signed privilege route");
    auto text = plain.substr(first + separator.size(), last - first - separator.size());
    auto hash = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(hash.HashData(CryptographicBuffer::ConvertStringToBinary(
        hstring(std::wstring(L"nobody") + route + L"use" + text + L"md5forencrypt"), BinaryStringEncoding::Utf8)));
    if (plain.substr(last + separator.size()) != std::wstring(digest))
        throw hresult_invalid_argument(L"EAPI checksum mismatch");
    auto data = JsonObject::Parse(hstring(text));
    auto value = data.GetNamedValue(L"header");
    auto header = value.ValueType() == JsonValueType::String ? JsonObject::Parse(value.GetString()) : value.GetObject();
    std::wstring cookie;
    for (auto const& field : header) {
        if (field.Value().ValueType() == JsonValueType::Null) continue;
        auto raw =
            field.Value().ValueType() == JsonValueType::String ? field.Value().GetString() : field.Value().Stringify();
        if (raw.empty()) continue;
        if (!cookie.empty()) cookie += L"; ";
        cookie += std::wstring(field.Key()) + L"=" + std::wstring(raw);
    }
    (void)ParseCookieHeader(cookie); // reject malformed names/header injection
    return {IdValue(data.GetNamedValue(L"id")), cookie};
}

IBuffer EncodeEapiResponseRaw(std::wstring_view json, bool encrypted) {
    auto plain = CryptographicBuffer::ConvertStringToBinary(hstring(json), BinaryStringEncoding::Utf8);
    return encrypted ? CryptographicEngine::Encrypt(EapiKey(), plain, nullptr) : plain;
}
IBuffer EncodeEapiResponse(JsonObject const& body, bool encrypted) {
    return EncodeEapiResponseRaw(StringifyJsonPreservingInt64(body), encrypted);
}
std::wstring DecodeEapiResponseRaw(IBuffer const& body, bool& encrypted) {
    try {
        auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, body));
        (void)ParseJsonPreservingInt64(text);
        encrypted = false;
        return text;
    } catch (hresult_error const&) {
        auto plain = CryptographicEngine::Decrypt(EapiKey(), body, nullptr);
        auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, plain));
        (void)ParseJsonPreservingInt64(text);
        encrypted = true;
        return text;
    }
}
JsonObject DecodeEapiResponse(IBuffer const& body, bool& encrypted) {
    try {
        auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, body));
        auto value = ParseJsonPreservingInt64(text);
        encrypted = false;
        return value;
    } catch (hresult_error const&) {
        auto plain = CryptographicEngine::Decrypt(EapiKey(), body, nullptr);
        auto text = std::wstring(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, plain));
        auto value = ParseJsonPreservingInt64(text);
        encrypted = true;
        return value;
    }
}

class PrivilegeContent : public implements<PrivilegeContent, IHttpContent, IClosable> {
    IHttpContent original_, request_, resolved_{nullptr};
    HttpBufferContent headerOwner_{Buffer(1u)};
    std::uint64_t epoch_{};
    PrivilegeTransportFactory factory_;
    std::once_flag once_;
    std::exception_ptr failure_;
    std::atomic<bool> closed_{false};
    std::wstring expectedToken_;
    bool identityKnown_{};
    void CheckActive() const {
        if (closed_.load() || NcmAuthEpoch() != epoch_) ThrowCancelled();
        if (identityKnown_ && !NcmRefreshTokenAllowed(expectedToken_)) ThrowCancelled();
        if (identityKnown_ && !factory_) {
            auto current = CurrentPackagedToken();
            if (current && *current != expectedToken_) ThrowCancelled();
        }
    }

    IHttpContent Materialize() {
        CheckActive();
        ++NcmPrivilegeCounters[3];
        // Eligibility guarantees a byte-backed request. Never inspect/read a sent
        // HttpStreamContent; an unsupported type is left to the original app.
        auto form = request_.ReadAsStringAsync().get();
        auto request = DecodePrivilegeRequest(std::wstring(form));
        auto pairs = ParseCookieHeader(request.cookieHeader);
        auto user = pairs.find(L"MUSIC_U");
        expectedToken_ = user == pairs.end() ? L"" : user->second;
        identityKnown_ = true;
        CheckActive();
        original_.BufferAllAsync().get();
        auto originalBytes = original_.ReadAsBufferAsync().get();
        bool encrypted{};
        auto envelope = DecodeEapiResponse(originalBytes, encrypted);
        auto code = static_cast<int>(envelope.GetNamedNumber(L"code", 0));
        NcmPrivilegeCounters[10] = static_cast<std::uint64_t>(code);
        if (code != 200) {
            ++NcmPrivilegeCounters[6];
            return original_;
        }
        auto initial = envelope.GetNamedArray(L"data");
        NcmPrivilegeCounters[7] = initial.Size();
        std::map<std::int64_t, JsonObject> privileges;
        for (auto const& value : initial) {
            auto row = value.GetObject();
            privileges.insert_or_assign(Id(row), row);
        }
        auto inner = factory_ ? factory_(request.cookieHeader) : MakeHttpsTransport(request.cookieHeader);
        Transport transport = [this, inner](std::wstring const& path, JsonObject const& fields) {
            CheckActive();
            auto result = inner(path, fields);
            CheckActive();
            return result;
        };
        auto playlist = FetchPlaylist(request.playlistId, transport);
        auto base = ParseJsonPreservingInt64(playlist);
        auto order = base.GetNamedObject(L"playlist").GetNamedArray(L"trackIds");
        auto expected = base.GetNamedObject(L"playlist").GetNamedNumber(L"trackCount", order.Size());
        if (expected != order.Size()) throw hresult_error(E_FAIL, L"Incomplete playlist IDs for permissions");
        NcmPrivilegeCounters[9] = order.Size();
        std::vector<std::int64_t> missing;
        std::set<std::int64_t> queued;
        for (auto const& value : order) {
            auto id = Id(value.GetObject());
            if (!privileges.contains(id) && queued.insert(id).second) missing.push_back(id);
        }
        // Permission completeness is independent of whether song metadata was
        // already returned; query every missing permission, including cached songs.
        for (std::size_t offset = 0; offset < missing.size(); offset += 400) {
            JsonArray batch;
            for (auto i = offset; i < std::min(missing.size(), offset + 400); ++i) {
                JsonObject id;
                id.Insert(L"id", JsonValue::CreateNumberValue(static_cast<double>(missing[i])));
                batch.Append(id);
            }
            JsonObject fields;
            fields.Insert(L"c", JsonValue::CreateStringValue(batch.Stringify()));
            auto full = transport(L"/api/v3/song/detail", fields);
            if (full.GetNamedNumber(L"code", 0) != 200)
                throw hresult_error(E_FAIL, L"Permission detail request rejected");
            for (auto const& value : full.GetNamedArray(L"privileges")) {
                auto row = value.GetObject();
                privileges.try_emplace(Id(row), row); // preserve original playlist-specific permissions
            }
        }
        JsonArray all;
        for (auto const& value : order) {
            auto entry = privileges.find(Id(value.GetObject()));
            if (entry == privileges.end()) throw hresult_error(E_FAIL, L"Server omitted a required song permission");
            all.Append(entry->second);
        }
        CheckActive();
        envelope.Insert(L"data", all);
        auto output = HttpBufferContent(EncodeEapiResponse(envelope, encrypted));
        NcmPrivilegeCounters[8] = all.Size();
        ++NcmPrivilegeCounters[4];
        return output;
    }
    IHttpContent Resolve() {
        std::call_once(once_, [this] {
            try {
                resolved_ = Materialize();
            } catch (...) {
                failure_ = std::current_exception();
                ++NcmPrivilegeCounters[5];
                NcmPrivilegeCounters[11] = static_cast<std::uint32_t>(to_hresult());
            }
        });
        if (failure_) std::rethrow_exception(failure_);
        CheckActive();
        return resolved_;
    }

  public:
    PrivilegeContent(IHttpContent original, IHttpContent request, std::uint64_t epoch,
                     PrivilegeTransportFactory factory)
        : original_(std::move(original)), request_(std::move(request)), epoch_(epoch), factory_(std::move(factory)) {
        auto headers = headerOwner_.Headers();
        headers.Clear();
        for (auto const& field : original_.Headers()) {
            auto name = std::wstring(field.Key());
            std::transform(name.begin(), name.end(), name.begin(),
                           [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
            if (name == L"content-length" || name == L"content-encoding" || name == L"content-md5" ||
                name == L"content-range")
                continue;
            headers.TryAppendWithoutValidation(field.Key(), field.Value());
        }
    }
    Windows::Web::Http::Headers::HttpContentHeaderCollection Headers() const { return headerOwner_.Headers(); }
    bool TryComputeLength(std::uint64_t& length) {
        length = 0;
        return false;
    }
    void Close() { closed_ = true; }
    IAsyncOperationWithProgress<std::uint64_t, std::uint64_t> BufferAllAsync() {
        auto lifetime = get_strong();
        co_await resume_background();
        auto value = co_await Resolve().BufferAllAsync();
        CheckActive();
        co_return value;
    }
    IAsyncOperationWithProgress<IBuffer, std::uint64_t> ReadAsBufferAsync() {
        auto lifetime = get_strong();
        co_await resume_background();
        auto value = co_await Resolve().ReadAsBufferAsync();
        CheckActive();
        co_return value;
    }
    IAsyncOperationWithProgress<IInputStream, std::uint64_t> ReadAsInputStreamAsync() {
        auto lifetime = get_strong();
        co_await resume_background();
        auto value = co_await Resolve().ReadAsInputStreamAsync();
        CheckActive();
        co_return value;
    }
    IAsyncOperationWithProgress<hstring, std::uint64_t> ReadAsStringAsync() {
        auto lifetime = get_strong();
        co_await resume_background();
        auto value = co_await Resolve().ReadAsStringAsync();
        CheckActive();
        co_return value;
    }
    IAsyncOperationWithProgress<std::uint64_t, std::uint64_t> WriteToStreamAsync(IOutputStream const& output) {
        auto lifetime = get_strong();
        auto stream = output;
        co_await resume_background();
        auto value = co_await Resolve().WriteToStreamAsync(stream);
        CheckActive();
        co_return value;
    }
};

IHttpContent MakePrivilegeContent(IHttpContent const& originalResponse, IHttpContent const& originalRequest,
                                  std::uint64_t authEpoch, PrivilegeTransportFactory factory) {
    return make<PrivilegeContent>(originalResponse, originalRequest, authEpoch, std::move(factory));
}
} // namespace ncm

HRESULT NcmDispatchPrivilegeContent(void* self, void* output, NcmPrivilegeComCall2 original, unsigned slot,
                                    bool* handled) noexcept {
    if (!handled) return E_POINTER;
    *handled = false;
    if (slot != 6 || !self || !original || !output) return S_OK;
    try {
        com_ptr<::IUnknown> input;
        input.copy_from(static_cast<::IUnknown*>(self));
        auto response = input.try_as<HttpResponseMessage>();
        if (!response || get_abi(response) != self) return S_OK;
        auto request = response.RequestMessage();
        if (!request || !request.RequestUri()) return S_OK;
        auto uri = request.RequestUri();
        if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Path() != L"/eapi/playlist/privilege")
            return S_OK;
        ++NcmPrivilegeCounters[0];
        auto content = request.Content();
        if (!content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent") {
            ++NcmPrivilegeCounters[2];
            return S_OK;
        }
        *handled = true;
        auto result = original(self, output);
        if (FAILED(result)) return result;
        auto raw = static_cast<void**>(output);
        if (!*raw) return result;
        IHttpContent originalContent{nullptr};
        copy_from_abi(originalContent, *raw);
        IHttpContent wrapper{nullptr};
        {
            std::lock_guard lock(cacheGate);
            auto properties = request.Properties();
            constexpr wchar_t key[] = L"Ncm.PrivilegeContent";
            if (properties.HasKey(key))
                wrapper = properties.Lookup(key).as<IHttpContent>();
            else {
                wrapper = ncm::MakePrivilegeContent(originalContent, content, NcmAuthEpoch());
                properties.Insert(key, wrapper);
                ++NcmPrivilegeCounters[1];
            }
        }
        static_cast<::IUnknown*>(*raw)->Release();
        *raw = detach_abi(wrapper);
        return result;
    } catch (...) {
        auto failure = to_hresult();
        ++NcmPrivilegeCounters[5];
        NcmPrivilegeCounters[11] = static_cast<std::uint32_t>(failure);
        if (*handled) {
            auto raw = static_cast<void**>(output);
            if (*raw) static_cast<::IUnknown*>(*raw)->Release();
            *raw = nullptr;
            return failure; // fail through the original async/error path, never claim a partial list is complete
        }
        return S_OK;
    }
}
