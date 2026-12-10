#pragma once
#include "qr_login.h"
#include <functional>
#include <string>
namespace ncm {
void ArmQrBridge(winrt::Windows::Foundation::Uri const& localUri, std::uint64_t epoch, std::function<bool()> valid);
void ForgetQrBridge(std::wstring const& localUri) noexcept;
} // namespace ncm
