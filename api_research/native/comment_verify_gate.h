#pragma once
#include "comment_http.h"
#include "song_like_http.h"

namespace ncm {
void CheckCommentVerificationOffer(
    winrt::Windows::Web::Http::HttpResponseMessage const& response,
    winrt::Windows::Data::Json::JsonObject const& envelope, std::uint64_t epoch,
    winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest = nullptr) noexcept;
void CheckSongWriteVerificationOffer(
    winrt::Windows::Web::Http::HttpResponseMessage const& response,
    winrt::Windows::Data::Json::JsonObject const& envelope, std::uint64_t epoch,
    winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest = nullptr) noexcept;
} // namespace ncm
