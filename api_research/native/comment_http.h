#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Web.Http.h>

namespace ncm {
enum class CommentOperation { None, List, Like, Unlike, Add, Reply, Delete, UserReply, UserDelete };
CommentOperation IdentifyCommentRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
bool BindCommentCsrf(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
winrt::Windows::Web::Http::HttpRequestMessage
PrepareCommentWebRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
winrt::Windows::Web::Http::HttpRequestMessage
PrepareCommentRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
enum class CommentCsrfResult : std::uint64_t {
    NotSeen,
    UnsupportedHttp,
    NoExplicitSession,
    UnsupportedContent,
    FormUnchanged,
    CommitFailed,
    Bound
};
using CommentRefusalObserver = std::function<void(winrt::Windows::Data::Json::JsonObject const&)>;
void ObserveCommentResponse(CommentOperation operation, winrt::Windows::Web::Http::HttpResponseMessage const& response,
                            CommentRefusalObserver const& onRefusal = {},
                            winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest = nullptr) noexcept;
} // namespace ncm
// Eight groups (List, Like, Unlike, Add, Reply, Delete, UserReply, UserDelete) of five:
// count, HTTP status, business code, readable error message, non-success responses.
// No user, resource, comment identifier or text is stored.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentResults[40];
// Eight groups of six: original field/string bits, placeholder bits,
// encoding (0 unknown / 1 JSON / 2 EAPI), reason class, adaptations, failures.
// No server text or identifiers are retained in these counters.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentErrorDetails[48];
// One mask per operation, reset on each response, without values or hashes.
// Bits 0..3: original signed EAPI header parsed, MUSIC_U, MUSIC_A, __csrf.
// After WEAPI conversion these describe the source request. The new web body
// carries csrf_token and authenticates with the copied HTTP Cookie header.
// Write operations: bit 11 = explicit Headers checked, 4 = Cookie visible,
// 5 = unambiguously parsed, 6..8 = explicit MUSIC_U, MUSIC_A, __csrf present.
// Bit 9 = both nonempty user credentials equal. Bit 10 = CSRF equal, compared
// only when users match, both CSRF values exist, and both guest fields are empty.
// A missing explicit header says nothing about cookies added by the transport.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentSessionFlags[8];
// Last pre-send result for legacy EAPI CSRF binding (like and unlike).
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentCsrfResult[2];
// Last preparation status for the 7 write operations (Like, Unlike, Add, Reply,
// Delete, UserReply, UserDelete) and last observed response protocol per operation.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentWebResult[7];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentWireProtocol[8];
// UA flags per write operation: 1 source header present, 2 source nonempty,
// 4 source parsed, 8 copied exactly, 16 WEAPI prepared, 32 supplied this client's
// own identity, 64 outgoing nonempty, 128 outgoing parsed, 256 outgoing inspected.
// No header values are exported.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentUaFlags[7];
// Build-time comment protocol profile (1=clean WEAPI write + fixed EAPI list,
// 2=clean WEAPI write + WEAPI list, 3=interfacepc EAPI + appver 1.4.1).
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentProfile;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmCommentListResult;
