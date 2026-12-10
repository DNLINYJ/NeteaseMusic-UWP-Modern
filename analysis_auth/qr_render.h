#pragma once
#include <string>
#include <cstdint>
#include <vector>
namespace ncm {
struct QrPixels {
    unsigned width{};
    std::vector<std::uint32_t> bgra;
};
QrPixels RenderQr(std::wstring const& url);
std::wstring LegacyCallbackHtml(std::wstring const& verifiedJson);
} // namespace ncm
