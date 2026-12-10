#pragma once
#include <functional>
#include <optional>
#include <string>
#include <winrt/Windows.Data.Json.h>

namespace ncm {
// Values belong to one refusal in one signed-in session. Keep them in memory.
struct CommentChallenge {
    std::wstring verifyUrl;
    std::wstring verifyId, verifyType, verifyToken, paramsJson;
};
struct CommentVerificationQr {
    std::wstring qrCode, url;
};
enum class CommentVerifyStatus { Unknown, Waiting, Scanned, Verified, Expired, AccountMismatch };
using CommentVerificationPost = std::function<winrt::Windows::Data::Json::JsonObject(
    std::wstring const& path, winrt::Windows::Data::Json::JsonObject const& data)>;

std::optional<CommentChallenge> ParseCommentChallenge(winrt::Windows::Data::Json::JsonObject const& response);
// Call only on user action. The caller binds the transport to the refusing session.
// An official direct URL does not require a transport call.
CommentVerificationQr BeginCommentVerification(CommentChallenge const& challenge, CommentVerificationPost const& post);
CommentVerifyStatus CheckCommentVerification(CommentVerificationQr const& qr, CommentVerificationPost const& post);
} // namespace ncm
