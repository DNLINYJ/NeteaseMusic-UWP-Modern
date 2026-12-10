#include "qr_protocol.h"
#include <winrt/base.h>
#include <chrono>
#include <thread>
#include <iostream>
int main(int argc, char** argv) {
    if (argc != 2 || std::string(argv[1]) != "--live-no-scan") return 2;
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    try {
        auto challenge = ncm::BeginQrLogin();
        bool keyCreated = !challenge.key.empty();
        bool officialHost = challenge.url.starts_with(L"https://music.163.com/login?codekey=");
        std::this_thread::sleep_for(std::chrono::seconds(3));
        auto result = ncm::CheckQrLogin(challenge);
        ncm::CancelQrLogin(challenge);
        std::cout << "{\"key_created\":" << (keyCreated ? "true" : "false")
                  << ",\"official_qr_url\":" << (officialHost ? "true" : "false") << ",\"poll_code\":" << result.code
                  << ",\"polled\":" << (result.polled ? "true" : "false")
                  << ",\"login_claimed\":" << (!result.legacyJson.empty() ? "true" : "false") << "}\n";
        return keyCreated && officialHost && result.polled && result.code == 801 && result.legacyJson.empty() ? 0 : 1;
    } catch (...) {
        std::cerr << "QR anonymous probe failed; no credentials logged\n";
        return 1;
    }
}
