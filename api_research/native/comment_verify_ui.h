#pragma once
#include "comment_verify.h"

namespace ncm {
// Called for one user-initiated comment action with a parsed, server-issued challenge.
// stillCurrent must be a cheap, thread-safe check. boundPost resolves the original
// session again on the worker thread immediately before each verification request.
void OfferCommentVerification(CommentChallenge challenge, std::function<bool()> stillCurrent,
                              CommentVerificationPost boundPost) noexcept;
} // namespace ncm
