#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include <atomic>
#include <cstdint>

// 0: scans, 1: microsoftButtonsHidden, 2: qrButtonsInserted, 3: qrButtonsClicked,
// 4: smsUiAttached, 5: smsModeToggled, 6: smsSendClicked, 7: errors
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmLoginUiCounters[8];

namespace ncm {
void TryEnsureLoginUiHooked() noexcept;
}
