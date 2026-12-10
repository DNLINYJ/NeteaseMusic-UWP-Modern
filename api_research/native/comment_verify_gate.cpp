#include "comment_verify_gate.h"
#include "comment_verify_ui.h"
#include "expiry_dispatch.h"
#include "refresh_core.h"
#include <algorithm>
#include <chrono>
#include <mutex>
#include <string_view>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.Headers.h>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentChallengeCounts[6]{};

namespace {
bool ExtractAuthCookies(winrt::Windows::Web::Http::HttpRequestMessage const& req, ncm::CookiePairs& out) {
    auto headers = req.Headers();
    if (!headers.HasKey(L"Cookie")) return false;
    auto raw = headers.Lookup(L"Cookie");
    std::wstring_view remaining(raw);
    if (remaining.size() > 16 * 1024 || remaining.find_first_of(L"\"\r\n,") != remaining.npos) return false;
    while (!remaining.empty()) {
        auto sep = remaining.find(L';');
        auto piece = remaining.substr(0, sep);
        auto one = ncm::ParseCookieHeader(std::wstring(piece));
        for (auto const& [name, value] : one) {
            if (name != L"MUSIC_U" && name != L"MUSIC_A" && name != L"__csrf") continue;
            if (!std::all_of(value.begin(), value.end(), [](wchar_t c) { return c > 32 && c < 127 && c != L'\\'; }))
                return false;
            if (!out.emplace(name, value).second) return false;
        }
        if (sep == remaining.npos) break;
        remaining.remove_prefix(sep + 1);
    }
    return true;
}

bool SameAuthenticatedCookie(winrt::Windows::Web::Http::HttpRequestMessage const& prepared,
                             winrt::Windows::Web::Http::HttpRequestMessage const& source) {
    ncm::CookiePairs a, b;
    if (!ExtractAuthCookies(prepared, a) || !ExtractAuthCookies(source, b)) return false;
    auto ua = a.find(L"MUSIC_U"), ub = b.find(L"MUSIC_U");
    if (ua == a.end() || ub == b.end() || ua->second.empty() || ua->second != ub->second) return false;
    if (auto ga = a.find(L"MUSIC_A"); ga != a.end() && !ga->second.empty()) return false;
    if (auto gb = b.find(L"MUSIC_A"); gb != b.end() && !gb->second.empty()) return false;
    auto ca = a.find(L"__csrf"), cb = b.find(L"__csrf");
    const std::wstring csrfA = (ca != a.end()) ? ca->second : std::wstring{};
    const std::wstring csrfB = (cb != b.end()) ? cb->second : std::wstring{};
    if (csrfA != csrfB) return false;
    return true;
}
} // namespace

namespace {
void OfferVerificationIfVerifiedSession(winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                        winrt::Windows::Data::Json::JsonObject const& envelope, std::uint64_t epoch,
                                        winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest,
                                        bool isSongWrite) noexcept {
    using namespace winrt;
    using namespace Windows::Foundation;
    using namespace Windows::Data::Json;
    try {
        if (!response || !response.RequestMessage() || epoch != NcmAuthEpoch()) return;
        if (static_cast<unsigned>(response.StatusCode()) / 100 != 2) return;
        auto request = response.RequestMessage();
        ncm::CommentOperation commentOp = ncm::CommentOperation::None;
        ncm::SongWriteOperation songOp = ncm::SongWriteOperation::None;
        if (isSongWrite) {
            songOp = ncm::IdentifySongWriteRequest(request);
            if (songOp == ncm::SongWriteOperation::None) return;
        } else {
            commentOp = ncm::IdentifyCommentRequest(request);
            if (commentOp == ncm::CommentOperation::None || commentOp == ncm::CommentOperation::List) return;
        }
        auto uri = request.RequestUri();
        if (!uri.Query().empty() || !uri.Fragment().empty()) return;
        ++NcmCommentChallengeCounts[0];
        auto challenge = ncm::ParseCommentChallenge(envelope);
        if (!challenge) return;
        ++NcmCommentChallengeCounts[1];

        auto identity = ncm::CaptureExpirySession(epoch);
        auto source = sourceRequest ? sourceRequest : request;
        auto sourceUri = source.RequestUri();
        const bool sameOp = isSongWrite ? (ncm::IdentifySongWriteRequest(source) == songOp)
                                        : (ncm::IdentifyCommentRequest(source) == commentOp);
        if (!sameOp || !sourceUri || !std::wstring_view(sourceUri.Path()).starts_with(L"/eapi/") ||
            !sourceUri.Query().empty() || !sourceUri.Fragment().empty()) {
            ++NcmCommentChallengeCounts[3];
            return;
        }
        if (sourceRequest && !SameAuthenticatedCookie(request, source)) {
            ++NcmCommentChallengeCounts[3];
            return;
        }
        auto content = source.Content();
        std::uint64_t length{};
        if (identity.empty() || !content || get_class_name(content) != L"Windows.Web.Http.HttpBufferContent" ||
            !content.TryComputeLength(length) || length > 128 * 1024) {
            ++NcmCommentChallengeCounts[3];
            return;
        }
        auto read = content.ReadAsStringAsync();
        // This is the completed, memory-backed form the original client sent.
        if (read.Status() != AsyncStatus::Completed) {
            ++NcmCommentChallengeCounts[3];
            return;
        }
        auto signedPath = L"/api/" + std::wstring(sourceUri.Path()).substr(6);
        auto pairs = ncm::ParseCookieHeader(ncm::ExtractEapiCookieHeader(std::wstring(read.GetResults()), signedPath));
        auto user = pairs.find(L"MUSIC_U");
        if (user == pairs.end() || !ncm::SameExpirySession(identity, epoch, user->second)) {
            ++NcmCommentChallengeCounts[3];
            return;
        }
        std::wstring userAgent;
        auto headers = request.Headers();
        if (headers.HasKey(L"User-Agent")) userAgent = headers.Lookup(L"User-Agent");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(5);
        auto active = [identity, epoch, deadline]() noexcept {
            try {
                return epoch == NcmAuthEpoch() && std::chrono::steady_clock::now() < deadline &&
                       ncm::CaptureExpirySession(epoch) == identity;
            } catch (...) {
                return false;
            }
        };
        auto boundPost = [active, identity, epoch, userAgent = std::move(userAgent)](std::wstring const& path,
                                                                                     JsonObject const& fields) {
            if (!active()) throw hresult_canceled();
            if (path == L"/api/frontrisk/verify/getqrcode")
                ++NcmCommentChallengeCounts[4];
            else if (path == L"/api/frontrisk/verify/qrcodestatus")
                ++NcmCommentChallengeCounts[5];
            else
                throw hresult_invalid_argument();
            auto result = ncm::SendBoundCommentVerification(identity, epoch, path, fields, userAgent);
            if (!active()) throw hresult_canceled();
            return result;
        };
        {
            static std::mutex offerMutex;
            std::lock_guard lock(offerMutex);
            constexpr wchar_t offered[] = L"Ncm.CommentVerificationOffered";
            auto properties = request.Properties();
            if (!active() || properties.HasKey(offered)) return;
            properties.Insert(offered, box_value(true));
        }
        ++NcmCommentChallengeCounts[2];
        ncm::OfferCommentVerification(std::move(*challenge), std::move(active), std::move(boundPost));
    } catch (...) {
        ++NcmCommentChallengeCounts[3];
    }
}
} // namespace

namespace ncm {
// Unlike verification tokens and URLs, these counters are safe to report.
// 0 refusals inspected, 1 complete challenge, 2 same-session offer, 3 skipped,
// 4 user-requested QR creation, 5 user-requested status check.
void CheckCommentVerificationOffer(winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                   winrt::Windows::Data::Json::JsonObject const& envelope, std::uint64_t epoch,
                                   winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest) noexcept {
    OfferVerificationIfVerifiedSession(response, envelope, epoch, sourceRequest, false);
}

void CheckSongWriteVerificationOffer(winrt::Windows::Web::Http::HttpResponseMessage const& response,
                                     winrt::Windows::Data::Json::JsonObject const& envelope, std::uint64_t epoch,
                                     winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest) noexcept {
    OfferVerificationIfVerifiedSession(response, envelope, epoch, sourceRequest, true);
}
} // namespace ncm
