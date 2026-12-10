#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include <cstdint>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
using NcmQrComCall2 = HRESULT(__stdcall*)(void*, void*);
void NcmRequestAutoQrLogin() noexcept;
bool NcmConsumeAutoQrLogin() noexcept;
void NcmOfferQrLogin(winrt::Windows::UI::Xaml::Controls::WebView const& view,
                     winrt::Windows::Foundation::Uri const& originalAuthorizeUri, bool autoStart = false) noexcept;
HRESULT NcmDispatchQrCompletedUri(void* self, void* output, NcmQrComCall2 original, unsigned slot,
                                  bool* handled) noexcept;
extern "C" __declspec(dllexport) std::uint64_t __stdcall NcmQrCounter(unsigned index) noexcept;
