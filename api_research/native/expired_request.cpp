#include "expired_request.h"
#include "privilege_content.h"
#include "refresh_writeback.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string_view>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Data::Json;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using namespace Windows::Storage::Streams;

namespace {
// These exact URIs exist in the original x64 DLL and are strictly read-only POST queries.
// Adjacent mutation endpoints (e.g. /song/like, /song/like/change, /sub, /unsub,
// /update, /delete, /add, /send, /follow) are deliberately excluded.
constexpr std::array<std::wstring_view, 27> ReadPaths{L"/eapi/song/like/get",
                                                      L"/eapi/user/playlist",
                                                      L"/eapi/v1/cloud/get",
                                                      L"/eapi/v1/discovery/recommend/songs",
                                                      L"/eapi/v1/discovery/recommend/resource",
                                                      L"/eapi/v1/radio/get",
                                                      L"/eapi/v3/playlist/detail",
                                                      L"/eapi/playlist/privilege",
                                                      L"/eapi/song/enhance/player/url",
                                                      L"/eapi/song/enhance/privilege",
                                                      L"/eapi/v3/song/detail",
                                                      L"/eapi/song/lyric",
                                                      L"/eapi/v1/user/detail",
                                                      L"/eapi/user/detail",
                                                      L"/eapi/user/setting",
                                                      L"/eapi/subcount/v1",
                                                      L"/eapi/subcount/all",
                                                      L"/eapi/pl/count",
                                                      L"/eapi/artist/sublist",
                                                      L"/eapi/album/sublist",
                                                      L"/eapi/djradio/subed/v1",
                                                      L"/eapi/mv/sublist",
                                                      L"/eapi/msg/notices",
                                                      L"/eapi/msg/private/users",
                                                      L"/eapi/v1/play/record",
                                                      L"/eapi/v2/event/get",
                                                      L"/eapi/v2/radio/trash/get"};
constexpr std::uint64_t MaxFormBytes = 512 * 1024;
constexpr std::uint64_t MaxErrorBytes = 64 * 1024;
constexpr std::uint64_t MaxRetryBytes = 16 * 1024 * 1024;
constexpr wchar_t TriedKey[] = L"Ncm.ExpiredReadAttempt";
constexpr wchar_t Separator[] = L"-36cd479b6b5-";
std::mutex claimMutex;

template <class Op> auto Wait(Op const& op) {
    if (op.wait_for(std::chrono::seconds(25)) == AsyncStatus::Started) {
        op.Cancel();
        throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    }
    return op.get();
}

void Event(ncm::ExpiryRecoveryCallbacks const& callbacks, ncm::ExpiryReadEvent kind) noexcept {
    try {
        if (callbacks.onEvent) callbacks.onEvent(kind);
    } catch (...) {}
}

bool Claim(HttpRequestMessage const& request) {
    std::lock_guard lock(claimMutex);
    auto properties = request.Properties();
    constexpr wchar_t checkedKey[] = L"Ncm.ExpiryReadInspected";
    if (properties.HasKey(TriedKey) || properties.HasKey(checkedKey)) return false;
    properties.Insert(checkedKey, box_value(true));
    return true;
}

std::optional<std::uint64_t> KnownLength(IHttpContent const& content) {
    if (auto declared = content.Headers().ContentLength()) return declared.Value();
    std::uint64_t computed{};
    if (content.TryComputeLength(computed)) return computed;
    return {};
}

void CopyContentHeaders(IHttpContent const& from, IHttpContent const& to) {
    auto headers = to.Headers();
    headers.Clear();
    for (auto const& item : from.Headers()) {
        if (!headers.TryAppendWithoutValidation(item.Key(), item.Value()))
            throw hresult_error(E_FAIL, L"Cannot retain HTTP content header");
    }
}

// An unknown-size HTTP stream may be either a small error envelope or a very
// large successful playlist. Keep the inspected bytes and the ORIGINAL tail.
// The owner keeps the original content and its transport alive.
class PeekStream : public implements<PeekStream, IInputStream, IClosable> {
    IHttpContent owner_;
    IInputStream tail_;
    IAsyncOperationWithProgress<IBuffer, std::uint32_t> pending_{nullptr};
    std::shared_ptr<handle> pendingDone_;
    std::vector<std::uint8_t> prefix_;
    std::size_t cursor_{};
    bool eof_{};
    std::atomic_bool reading_{}, closed_{};
    struct ExclusiveRead {
        std::atomic_bool& flag;
        explicit ExclusiveRead(std::atomic_bool& f) : flag(f) {
            if (flag.exchange(true)) throw hresult_illegal_method_call();
        }
        ~ExclusiveRead() { flag = false; }
    };

    void Remember(IBuffer const& bytes) {
        auto n = bytes.Length();
        if (!n)
            eof_ = true;
        else
            prefix_.insert(prefix_.end(), bytes.data(), bytes.data() + n);
        pending_ = nullptr;
        pendingDone_.reset();
    }

  public:
    PeekStream(IHttpContent owner, IInputStream tail) : owner_(std::move(owner)), tail_(std::move(tail)) {}
    // At most limit+1 bytes. On a deadline leave the in-flight read attached
    // so the caller can still receive its bytes or its original failure.
    std::optional<IBuffer> Inspect(std::uint32_t limit) {
        ExclusiveRead access(reading_);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
        while (!eof_ && prefix_.size() <= limit) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline || closed_.load()) return {};
            auto count = static_cast<std::uint32_t>(std::min<std::size_t>(8192, limit + 1ull - prefix_.size()));
            // Allocate before consuming, including space to replay a pending read.
            if (prefix_.capacity() < prefix_.size() + count)
                prefix_.reserve(
                    std::min<std::size_t>(limit + 1ull, std::max(prefix_.size() + count, prefix_.capacity() * 2)));
            pendingDone_ = std::make_shared<handle>(
                CreateEventExW(nullptr, nullptr, CREATE_EVENT_MANUAL_RESET, SYNCHRONIZE | EVENT_MODIFY_STATE));
            if (!*pendingDone_) throw_last_error();
            pending_ = tail_.ReadAsync(Buffer(count), count, InputStreamOptions::Partial);
            pending_.Completed([done = pendingDone_](auto const&, AsyncStatus) noexcept { SetEvent(done->get()); });
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            if (WaitForSingleObjectEx(pendingDone_->get(), static_cast<DWORD>(ms), FALSE) != WAIT_OBJECT_0) return {};
            Remember(pending_.GetResults());
        }
        if (!eof_) return {};
        return CryptographicBuffer::CreateFromByteArray(prefix_);
    }
    IAsyncOperationWithProgress<IBuffer, std::uint32_t> ReadAsync(IBuffer const& buffer, std::uint32_t count,
                                                                  InputStreamOptions options) {
        auto strong = get_strong();
        IBuffer output = buffer;
        if (!output || count > output.Capacity()) throw hresult_invalid_argument();
        ExclusiveRead access(reading_);
        if (closed_.load()) throw hresult_error(RO_E_CLOSED);
        output.Length(0);
        std::uint32_t written = 0;
        while (written < count) {
            if (cursor_ < prefix_.size()) {
                auto n = static_cast<std::uint32_t>(std::min<std::size_t>(count - written, prefix_.size() - cursor_));
                std::memcpy(output.data() + written, prefix_.data() + cursor_, n);
                written += n;
                cursor_ += n;
            }
            if (written == count || (written && options == InputStreamOptions::Partial)) break;
            if (pending_) {
                co_await resume_on_signal(pendingDone_->get());
                auto bytes = pending_.GetResults();
                Remember(bytes); // an unfinished inspection read, already reserved
                continue;
            }
            if (eof_) break;
            if (!written) co_return co_await tail_.ReadAsync(output, count, options);
            auto chunkSize = std::min<std::uint32_t>(64 * 1024, count - written);
            auto bytes = co_await tail_.ReadAsync(Buffer(chunkSize), chunkSize, options);
            auto n = bytes.Length();
            if (!n) {
                eof_ = true;
                break;
            }
            std::memcpy(output.data() + written, bytes.data(), n);
            written += n;
        }
        output.Length(written);
        co_return output;
    }
    void Close() {
        if (!closed_.exchange(true)) tail_.Close();
    }
};

std::optional<IBuffer> BoundedBody(HttpResponseMessage const& response, std::uint32_t limit) {
    auto content = response.Content();
    if (!content) return {};
    if (auto length = KnownLength(content)) {
        if (*length > limit || Wait(content.BufferAllAsync()) > limit) return {};
        auto buffer = Wait(content.ReadAsBufferAsync());
        return buffer.Length() <= limit ? std::optional<IBuffer>(buffer) : std::nullopt;
    }
    auto tail = Wait(content.ReadAsInputStreamAsync());
    auto peek = make_self<PeekStream>(content, tail);
    HttpStreamContent restored(peek.as<IInputStream>());
    CopyContentHeaders(content, restored);
    // Install a lossless reader before touching a nonseekable body. If
    // inspection fails midway the original response still exposes its prefix.
    response.Content(restored);
    auto bytes = peek->Inspect(limit);
    if (bytes) {
        HttpBufferContent cached(*bytes);
        CopyContentHeaders(content, cached);
        response.Content(cached);
    }
    return bytes;
}

std::optional<int> EnvelopeCode(HttpResponseMessage const& response, std::uint64_t limit) {
    auto bytes = BoundedBody(response, static_cast<std::uint32_t>(limit));
    if (!bytes) return {};
    if (!bytes->Length()) return 0;
    bool encrypted{};
    auto envelope = ncm::DecodeEapiResponse(*bytes, encrypted);
    if (!envelope.HasKey(L"code")) return {};
    auto value = envelope.GetNamedValue(L"code");
    if (value.ValueType() == JsonValueType::String) {
        auto code = value.GetString();
        if (code == L"200") return 200;
        if (code == L"301") return 301;
        if (code == L"401") return 401;
        return {};
    }
    if (value.ValueType() == JsonValueType::Number) {
        auto code = value.GetNumber();
        if (code == 200 || code == 301 || code == 401) return static_cast<int>(code);
    }
    return {};
}

bool IsExpired(HttpResponseMessage const& response) {
    auto http = static_cast<unsigned>(response.StatusCode());
    if (http == 401) {
        auto content = response.Content();
        if (!content) return true;
        auto length = KnownLength(content);
        if (length && !*length) return true;
        auto code = EnvelopeCode(response, MaxErrorBytes);
        return code == 0 || code == 301 || code == 401;
    }
    return http == 200 && EnvelopeCode(response, MaxErrorBytes) == 301;
}

auto Utf8(std::wstring_view text) {
    return CryptographicBuffer::ConvertStringToBinary(hstring(text), BinaryStringEncoding::Utf8);
}

CryptographicKey SigningKey() {
    return SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7())
        .CreateSymmetricKey(Utf8(L"e82ckenh8dichen8"));
}

std::wstring Digest(std::wstring const& path, std::wstring const& serialized) {
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto signedText = L"nobody" + path + L"use" + serialized + L"md5forencrypt";
    return std::wstring(CryptographicBuffer::EncodeToHexString(md5.HashData(Utf8(signedText))));
}

struct ReadRequest {
    JsonObject data;
    JsonObject header;
    std::wstring path, token;
    bool stringHeader{};
};

ReadRequest DecodeRequest(HttpRequestMessage const& request) {
    auto content = request.Content();
    auto length = content.Headers().ContentLength();
    if (length && length.Value() > MaxFormBytes) throw hresult_invalid_argument();
    auto form = std::wstring(Wait(content.ReadAsStringAsync()));
    // Original UWP uses one params=... field. An extension/signed session
    // whose other form fields we cannot preserve is left unchanged.
    if (form.size() > MaxFormBytes || !form.starts_with(L"params=") || form.find(L'&') != form.npos)
        throw hresult_invalid_argument();
    auto encoded = Uri::UnescapeComponent(hstring(std::wstring_view(form).substr(7)));
    auto binary = CryptographicBuffer::DecodeFromHexString(encoded);
    auto plain = std::wstring(CryptographicBuffer::ConvertBinaryToString(
        BinaryStringEncoding::Utf8, CryptographicEngine::Decrypt(SigningKey(), binary, nullptr)));
    const std::wstring separator(Separator);
    auto first = plain.find(separator), last = plain.rfind(separator);
    auto path = L"/api/" + std::wstring(request.RequestUri().Path()).substr(6);
    if (first == plain.npos || first == last || plain.substr(0, first) != path) throw hresult_invalid_argument();
    auto payload = plain.substr(first + separator.size(), last - first - separator.size());
    if (plain.substr(last + separator.size()) != Digest(path, payload)) throw hresult_invalid_argument();
    auto data = JsonObject::Parse(hstring(payload));
    auto field = data.GetNamedValue(L"header");
    bool stringHeader = field.ValueType() == JsonValueType::String;
    auto header = stringHeader ? JsonObject::Parse(field.GetString()) : field.GetObject();
    auto token = std::wstring(header.GetNamedString(L"MUSIC_U", L""));
    return {data, header, std::move(path), std::move(token), stringHeader};
}

bool ValidRenewal(ncm::ExpiredReadRenewal const& renewal, std::wstring const& oldToken, ncm::CookiePairs& authorized) {
    if (!renewal.committedSourceHash.empty() || !renewal.committedSuccessorHash.empty()) {
        if (renewal.committedSourceHash.empty() || renewal.committedSuccessorHash.empty() ||
            renewal.committedSourceHash == renewal.committedSuccessorHash)
            return false;
        auto digest = [](std::wstring const& value) {
            auto sha = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Sha256());
            return std::wstring(CryptographicBuffer::EncodeToHexString(sha.HashData(Utf8(value))));
        };
        authorized = ncm::ParseCookieHeader(renewal.newCookieHeader);
        auto user = authorized.find(L"MUSIC_U");
        return user != authorized.end() && !user->second.empty() && digest(oldToken) == renewal.committedSourceHash &&
               digest(user->second) == renewal.committedSuccessorHash;
    }
    const auto before = ncm::NormalizeStoredCookieHeader(renewal.storedBefore);
    const auto prior = ncm::ParseCookieHeader(before);
    auto old = prior.find(L"MUSIC_U");
    if (old == prior.end() || old->second != oldToken) return false;
    // Only an explicit server-issued, non-deleted MUSIC_U authorizes replay.
    // An outer code 200 or a copy of the persisted cookie is insufficient.
    const auto changes = ncm::ParseCookieHeader(ncm::MergeSetCookies(L"", renewal.acceptedSetCookies));
    auto supplied = changes.find(L"MUSIC_U");
    if (supplied == changes.end() || supplied->second.empty()) return false;
    authorized = ncm::ParseCookieHeader(ncm::MergeSetCookies(before, renewal.acceptedSetCookies));
    return authorized == ncm::ParseCookieHeader(renewal.newCookieHeader) &&
           authorized.at(L"MUSIC_U") == supplied->second;
}

HttpRequestMessage BuildReplay(HttpRequestMessage const& original, ReadRequest const& read,
                               ncm::CookiePairs const& cookies) {
    const auto user = cookies.at(L"MUSIC_U");
    read.header.SetNamedValue(L"MUSIC_U", JsonValue::CreateStringValue(hstring(user)));
    for (auto key : {L"MUSIC_R_U", L"MUSIC_A"})
        if (read.header.HasKey(key)) read.header.Remove(key);
    auto csrf = cookies.find(L"__csrf");
    if (csrf != cookies.end()) {
        read.header.SetNamedValue(L"__csrf", JsonValue::CreateStringValue(hstring(csrf->second)));
        if (read.data.HasKey(L"csrf_token"))
            read.data.SetNamedValue(L"csrf_token", JsonValue::CreateStringValue(hstring(csrf->second)));
    } else {
        if (read.header.HasKey(L"__csrf")) read.header.Remove(L"__csrf");
        if (read.data.HasKey(L"csrf_token")) read.data.Remove(L"csrf_token");
    }
    if (read.header.HasKey(L"requestId")) {
        auto guid = std::wstring(to_hstring(GuidHelper::CreateNewGuid()));
        if (guid.size() == 38 && guid.front() == L'{') guid = guid.substr(1, 36);
        read.header.SetNamedValue(L"requestId", JsonValue::CreateStringValue(hstring(guid)));
    }
    // Do not copy time-sensitive authentication fields with unknown semantics.
    // No such fields are required by the allowlisted legacy request contract.
    for (auto key : {L"timestamp", L"nonce", L"signature"})
        if (read.header.HasKey(key) || read.data.HasKey(key)) throw hresult_invalid_argument();
    if (read.stringHeader)
        read.data.SetNamedValue(L"header", JsonValue::CreateStringValue(read.header.Stringify()));
    else
        read.data.SetNamedValue(L"header", read.header);
    auto serialized = std::wstring(read.data.Stringify());
    auto plain = read.path + Separator + serialized + Separator + Digest(read.path, serialized);
    auto hex = CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(SigningKey(), Utf8(plain), nullptr));
    HttpRequestMessage retry(HttpMethod::Post(), original.RequestUri());
    // Match the original byte-backed form so other normal response consumers
    // (including the complete-playlist permission adapter) can still read it.
    HttpBufferContent content(Utf8(L"params=" + std::wstring(hex)));
    content.Headers().ContentType(Headers::HttpMediaTypeHeaderValue(L"application/x-www-form-urlencoded"));
    retry.Content(content);
    retry.Properties().Insert(TriedKey, box_value(true));
    // Restrict copied headers to non-credential request metadata.
    for (auto key : {L"Accept", L"Accept-Language", L"User-Agent"})
        if (original.Headers().HasKey(key))
            retry.Headers().TryAppendWithoutValidation(key, original.Headers().Lookup(key));
    std::wstring cookie;
    for (auto const& [name, value] : cookies) {
        if (name == L"MUSIC_A" || name == L"MUSIC_R_U") continue;
        if (value.find_first_of(L";\r\n") != value.npos) throw hresult_invalid_argument();
        if (!cookie.empty()) cookie += L"; ";
        cookie += name + L"=" + value;
    }
    if (!retry.Headers().TryAppendWithoutValidation(L"Cookie", hstring(cookie))) throw hresult_invalid_argument();
    return retry;
}

HttpResponseMessage SendReplay(HttpRequestMessage const& request) {
    if (!request || !request.RequestUri() || request.RequestUri().SchemeName() != L"https" ||
        request.RequestUri().Host() != L"music.163.com" || request.RequestUri().Port() != 443)
        throw hresult_invalid_argument();
    HttpBaseProtocolFilter filter;
    filter.AllowAutoRedirect(false);
    filter.CookieUsageBehavior(HttpCookieUsageBehavior::NoCookies);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    HttpClient client(filter);
    return Wait(client.SendRequestAsync(request, HttpCompletionOption::ResponseContentRead));
}
} // namespace

namespace ncm {
std::optional<IBuffer> ReadBoundedBody(HttpResponseMessage const& response, std::uint32_t limit) {
    return BoundedBody(response, limit);
}
bool IsRecoverableRead(HttpRequestMessage const& request) noexcept {
    try {
        if (!request || !request.RequestUri() || request.Method().Method() != L"POST") return false;
        auto uri = request.RequestUri();
        if (uri.SchemeName() != L"https" || uri.Host() != L"music.163.com" || uri.Port() != 443 ||
            !uri.UserName().empty() || !uri.Password().empty() || !uri.Query().empty() || !uri.Fragment().empty())
            return false;
        auto path = std::wstring(uri.Path());
        if (std::find(ReadPaths.begin(), ReadPaths.end(), std::wstring_view(path)) == ReadPaths.end()) return false;
        auto content = request.Content();
        return content && get_class_name(content) == L"Windows.Web.Http.HttpBufferContent";
    } catch (...) {
        return false;
    }
}

HttpResponseMessage TryRecoverExpiredRead(HttpResponseMessage const& original,
                                          ExpiryRecoveryCallbacks const& callbacks) noexcept {
    try {
        if (!original || !callbacks.isCurrent || !callbacks.renewWithGrant) return original;
        auto request = original.RequestMessage();
        if (!IsRecoverableRead(request)) return original;
        Event(callbacks, ExpiryReadEvent::EligibleRead);
        if (!Claim(request) || !IsExpired(original)) return original;
        request.Properties().Insert(TriedKey, box_value(true));
        Event(callbacks, ExpiryReadEvent::ExpiredResponse);
        auto read = DecodeRequest(request);
        if (read.token.empty() || !callbacks.isCurrent(read.token)) {
            Event(callbacks, ExpiryReadEvent::SessionMismatch);
            return original;
        }
        auto renewed = callbacks.renewWithGrant(read.token);
        ncm::CookiePairs authorized;
        if (!renewed || !ValidRenewal(*renewed, read.token, authorized)) {
            Event(callbacks, ExpiryReadEvent::RefreshUnavailable);
            return original;
        }
        if (!callbacks.isCurrent(read.token)) {
            Event(callbacks, ExpiryReadEvent::SessionMismatch);
            return original;
        }
        auto retry = BuildReplay(request, read, authorized);
        Event(callbacks, ExpiryReadEvent::ReplayAttempt);
        auto response = callbacks.replay ? callbacks.replay(retry) : SendReplay(retry);
        if (!callbacks.isCurrent(read.token)) {
            Event(callbacks, ExpiryReadEvent::SessionMismatch);
            return original;
        }
        if (!response || !response.RequestMessage() ||
            response.RequestMessage().RequestUri().AbsoluteUri() != request.RequestUri().AbsoluteUri() ||
            static_cast<unsigned>(response.StatusCode()) != 200 || EnvelopeCode(response, MaxRetryBytes) != 200) {
            Event(callbacks, ExpiryReadEvent::ReplayRejected);
            return original;
        }
        if (!callbacks.coordinatedDelivery && renewed->committedSourceHash.empty()) {
            auto headers = response.Headers();
            auto carrier = headers.HasKey(L"Set-Cookie") ? std::wstring(headers.Lookup(L"Set-Cookie")) : L"";
            auto snapshot = LegacyRefreshSnapshot(renewed->storedBefore, renewed->acceptedSetCookies, carrier);
            if (!snapshot.empty() && !headers.TryAppendWithoutValidation(L"Set-Cookie", hstring(snapshot)))
                return original;
        }
        if (!callbacks.isCurrent(read.token)) {
            Event(callbacks, ExpiryReadEvent::SessionMismatch);
            return original;
        }
        Event(callbacks, ExpiryReadEvent::Recovered);
        if (authorized.at(L"MUSIC_U") != read.token) Event(callbacks, ExpiryReadEvent::RecoveredWithRotatedToken);
        return response;
    } catch (...) {
        Event(callbacks, ExpiryReadEvent::InspectionFailure);
        return original;
    }
}
} // namespace ncm
