#pragma once
#include "expired_request.h"
#include <atomic>
#include <cstdint>

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmExpiryCounters[16];

namespace ncm {
winrt::Windows::Data::Json::JsonObject
SendBoundCommentVerification(std::wstring const& identity, std::uint64_t epoch, std::wstring const& path,
                             winrt::Windows::Data::Json::JsonObject const& fields, std::wstring const& userAgent);
bool SameExpirySession(std::wstring const& digest, std::uint64_t epoch, std::wstring const& requestToken);
std::wstring CaptureExpirySession(std::uint64_t epoch);
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const& oldToken, std::uint64_t epoch,
                                                      std::wstring const& userAgent);
bool MarkExpiryDelivery(std::wstring const& digest, std::uint64_t epoch,
                        winrt::Windows::Web::Http::HttpResponseMessage const& replayed);
} // namespace ncm
