#include "banner_http.h"
#include <algorithm>
#include <cwctype>
#include <string_view>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmBannerCounters[4]{};

namespace {
constexpr std::uint64_t MaxBannerFormBytes = 128 * 1024;
constexpr wchar_t EapiSeparator[] = L"-36cd479b6b5-";
constexpr wchar_t BannerApiPath[] = L"/api/v2/banner/get";
constexpr wchar_t BatchApiPath[] = L"/api/batch";

std::wstring Lower(std::wstring text) {
    for (auto& ch : text)
        ch = static_cast<wchar_t>(std::towlower(ch));
    return text;
}

auto Utf8(std::wstring_view text) {
    return CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
}

CryptographicKey EapiKey() {
    return SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7())
        .CreateSymmetricKey(Utf8(L"e82ckenh8dichen8"));
}

std::wstring EapiDigest(std::wstring const& path, std::wstring const& serialized) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto signedText = L"nobody" + path + L"use" + serialized + L"md5forencrypt";
    return Lower(std::wstring(CryptographicBuffer::EncodeToHexString(md5.HashData(Utf8(signedText)))));
}

bool RewriteClientTypeObject(JsonObject const& obj) {
    auto field = obj.GetNamedValue(L"clientType", nullptr);
    if (!field || field.ValueType() != JsonValueType::String) return false;
    if (Lower(std::wstring(field.GetString())) != L"uwp") return false;
    obj.SetNamedValue(L"clientType", JsonValue::CreateStringValue(L"ipad"));
    return true;
}

bool IsAllowedBannerHost(std::wstring const& host) {
    return host == L"music.163.com" || host == L"interface.music.163.com" || host == L"interfacepc.music.163.com";
}
} // namespace

namespace ncm {
std::optional<std::wstring> RewriteBannerEapiForm(std::wstring const& form, std::wstring const& internalPath) {
    try {
        const bool isBatch = (internalPath == BatchApiPath);
        const bool isDirect = (internalPath == BannerApiPath);
        if (!isBatch && !isDirect) return std::nullopt;
        if (form.size() > MaxBannerFormBytes || !form.starts_with(L"params=") || form.find(L'&') != form.npos)
            return std::nullopt;
        auto encoded = Uri::UnescapeComponent(hstring(std::wstring_view(form).substr(7)));
        if (encoded.empty() || (encoded.size() & 1u) != 0) return std::nullopt;
        auto binary = CryptographicBuffer::DecodeFromHexString(encoded);
        if (!binary.Length() || (binary.Length() % 16u) != 0) return std::nullopt;
        auto decrypted = CryptographicEngine::Decrypt(EapiKey(), binary, nullptr);
        std::wstring plain(CryptographicBuffer::ConvertBinaryToString(BinaryStringEncoding::Utf8, decrypted));

        const std::wstring sep(EapiSeparator);
        const auto first = plain.find(sep);
        const auto last = plain.rfind(sep);
        if (first == plain.npos || first == last || plain.substr(0, first) != internalPath) return std::nullopt;
        auto payload = plain.substr(first + sep.size(), last - first - sep.size());
        auto checksum = Lower(plain.substr(last + sep.size()));
        if (checksum != EapiDigest(internalPath, payload)) return std::nullopt;

        auto data = JsonObject::Parse(hstring(payload));
        bool changed = false;
        if (isDirect) {
            changed = RewriteClientTypeObject(data);
        } else {
            auto sub = data.GetNamedValue(BannerApiPath, nullptr);
            if (!sub) return std::nullopt;
            if (sub.ValueType() == JsonValueType::String) {
                auto parsed = JsonObject::Parse(sub.GetString());
                if (RewriteClientTypeObject(parsed)) {
                    data.SetNamedValue(BannerApiPath, JsonValue::CreateStringValue(parsed.Stringify()));
                    changed = true;
                }
            } else if (sub.ValueType() == JsonValueType::Object) {
                changed = RewriteClientTypeObject(sub.GetObject());
            }
        }
        if (!changed) return std::nullopt;

        auto serialized = std::wstring(data.Stringify());
        auto signedPlain = internalPath + sep + serialized + sep + EapiDigest(internalPath, serialized);
        auto encrypted = CryptographicEngine::Encrypt(EapiKey(), Utf8(signedPlain), nullptr);
        auto hex = std::wstring(CryptographicBuffer::EncodeToHexString(encrypted));
        return L"params=" + hex;
    } catch (...) {
        return std::nullopt;
    }
}

bool RewriteBannerClientType(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return false;
        auto uri = request.RequestUri();
        if (Lower(std::wstring(uri.SchemeName())) != L"https" || uri.Port() != 443 || !uri.Query().empty() ||
            !uri.Fragment().empty())
            return false;
        if (!IsAllowedBannerHost(Lower(std::wstring(uri.Host())))) return false;
        auto path = std::wstring(uri.Path());
        const bool isBatch = (path == L"/eapi/batch");
        const bool isDirect = (path == L"/eapi/v2/banner/get");
        if (!isBatch && !isDirect) return false;

        ++NcmBannerCounters[0];
        auto content = request.Content();
        if (!content) return false;
        auto className = get_class_name(content);
        if (className != L"Windows.Web.Http.HttpBufferContent" && className != L"Windows.Web.Http.HttpStringContent")
            return false;
        std::uint64_t length{};
        if (!content.TryComputeLength(length) || !length || length > MaxBannerFormBytes) return false;
        auto fields = content.Headers();
        auto type = fields.ContentType();
        if (type && Lower(std::wstring(type.MediaType())) != L"application/x-www-form-urlencoded") return false;
        for (auto key :
             {L"Content-Encoding", L"Content-MD5", L"Content-Range", L"Digest", L"Content-Digest", L"Repr-Digest"})
            if (fields.HasKey(key)) return false;

        auto read = content.ReadAsStringAsync();
        if (read.Status() != AsyncStatus::Completed) return false;
        auto form = std::wstring(read.GetResults());
        if (form.size() != length) return false;

        auto internalPath = isBatch ? std::wstring(BatchApiPath) : std::wstring(BannerApiPath);
        auto rewritten = RewriteBannerEapiForm(form, internalPath);
        if (!rewritten) return false;

        HttpBufferContent replacement(Utf8(*rewritten));
        auto updated = replacement.Headers();
        for (auto const& field : fields) {
            if (Lower(std::wstring(field.Key())) == L"content-length") continue;
            if (!updated.TryAppendWithoutValidation(field.Key(), field.Value())) return false;
        }
        request.Content(replacement);
        ++NcmBannerCounters[isBatch ? 1 : 2];
        return true;
    } catch (...) {
        ++NcmBannerCounters[3];
        return false;
    }
}
} // namespace ncm
