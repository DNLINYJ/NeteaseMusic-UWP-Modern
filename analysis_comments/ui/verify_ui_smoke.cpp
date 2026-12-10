#include "../../api_research/native/comment_verify_ui.h"
#include "../../analysis_auth/qr_render.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>

using namespace winrt::Windows::Data::Json;

int main() {
    winrt::init_apartment();
    unsigned gateCalls = 0;
    unsigned posts = 0;
    auto response = JsonObject::Parse(LR"({
        "code":250,"verifyId":"test","verifyType":"test","verifyToken":"test",
        "params":{"event_id":"test","sign":"test"}
    })");
    auto challenge = ncm::ParseCommentChallenge(response);
    if (!challenge) return 1;
    ncm::CommentVerificationPost post = [&posts](std::wstring const& path, JsonObject const&) {
        ++posts;
        if (path != L"/api/frontrisk/verify/getqrcode") throw std::runtime_error("unexpected call");
        return JsonObject::Parse(LR"({"code":200,"data":{"qrCode":"offline-test"}})");
    };
    ncm::OfferCommentVerification(
        *challenge,
        [&gateCalls] {
            ++gateCalls;
            return false;
        },
        post);
    ncm::OfferCommentVerification(*challenge, {}, post);
    ncm::OfferCommentVerification(*challenge,
                                  [&gateCalls] {
                                      ++gateCalls;
                                      return true;
                                  },
                                  {});
    ncm::OfferCommentVerification(
        {},
        [&gateCalls] {
            ++gateCalls;
            return true;
        },
        post);
    if (gateCalls != 1 || posts) return 2;
    auto qr = ncm::BeginCommentVerification(*challenge, post);
    auto pixels = ncm::RenderQr(qr.url);
    if (posts != 1 || pixels.width < 150 || pixels.bgra.size() != pixels.width * pixels.width) return 3;
    if (pixels.bgra.front() != 0xffffffffu || !std::count(pixels.bgra.begin(), pixels.bgra.end(), 0xff000000u))
        return 4;
    std::cout << "Closed/missing session: zero posts. Synthetic challenge: one mock response, " << pixels.width << "x"
              << pixels.width << " local QR bitmap.\n";
}
