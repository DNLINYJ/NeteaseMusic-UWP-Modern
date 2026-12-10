#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include "play_mode.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.h>
#include <atomic>

extern "C" __declspec(dllexport) std::atomic<std::uint32_t> NcmSinglePlayMode{1u};
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmPlayModeCounters[8]{};

namespace {
using namespace winrt;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Storage;

std::atomic<bool> g_playModeInitialized{false};
std::atomic<std::uint64_t> g_lastHandledSettingsGen{0};

std::optional<bool> ReadStoredDoubleClickSingleSetting() noexcept {
    try {
        auto local = ApplicationData::Current().LocalSettings();
        auto containers = local.Containers();
        if (!containers.HasKey(ncm::PlayModeSettingsContainer)) return std::nullopt;
        auto values = containers.Lookup(ncm::PlayModeSettingsContainer).Values();
        if (!values.HasKey(ncm::DoubleClickSingleKey)) return std::nullopt;
        auto prop = values.Lookup(ncm::DoubleClickSingleKey).try_as<IPropertyValue>();
        if (!prop) return std::nullopt;
        switch (prop.Type()) {
        case PropertyType::Boolean: return prop.GetBoolean();
        case PropertyType::Int32: return prop.GetInt32() != 0;
        case PropertyType::UInt32: return prop.GetUInt32() != 0;
        case PropertyType::Int64: return prop.GetInt64() != 0;
        default: return std::nullopt;
        }
    } catch (...) {
        return std::nullopt;
    }
}

void WriteStoredDoubleClickSingleSetting(bool enabled) noexcept {
    try {
        auto local = ApplicationData::Current().LocalSettings();
        auto container =
            local.CreateContainer(ncm::PlayModeSettingsContainer, ApplicationDataCreateDisposition::Always);
        container.Values().Insert(ncm::DoubleClickSingleKey, box_value(enabled));
    } catch (...) {
        ++NcmPlayModeCounters[7];
    }
}

} // namespace

namespace ncm {

bool ResolveDoubleClickSingleSetting(std::optional<bool> storedValue) noexcept {
    return storedValue.value_or(true);
}

std::uint32_t EncodeDoubleClickSingleMode(bool enabled) noexcept {
    return enabled ? 1u : 0u;
}

bool ShouldDispatchSettingsGeneration(std::uint64_t currentGen, std::uint64_t& lastHandledGen) noexcept {
    if (currentGen == 0 || currentGen == lastHandledGen) return false;
    lastHandledGen = currentGen;
    return true;
}

void EnsurePlayModeInitialized() noexcept {
    if (g_playModeInitialized.exchange(true, std::memory_order_acq_rel)) return;
    const bool enabled = ResolveDoubleClickSingleSetting(ReadStoredDoubleClickSingleSetting());
    NcmSinglePlayMode.store(EncodeDoubleClickSingleMode(enabled), std::memory_order_release);
}

bool IsDoubleClickSingleEnabled() noexcept {
    EnsurePlayModeInitialized();
    return NcmSinglePlayMode.load(std::memory_order_acquire) != 0u;
}

void SetDoubleClickSingleEnabled(bool enabled) noexcept {
    g_playModeInitialized.store(true, std::memory_order_release);
    NcmSinglePlayMode.store(EncodeDoubleClickSingleMode(enabled), std::memory_order_release);
    WriteStoredDoubleClickSingleSetting(enabled);
    NcmPlayModeCounters[5].fetch_add(1, std::memory_order_relaxed);
}

void NotifySettingsViewOpened(std::uint64_t generation) noexcept {
    if (generation == 0) return;
    auto prev = g_lastHandledSettingsGen.load(std::memory_order_relaxed);
    while (generation > prev) {
        if (g_lastHandledSettingsGen.compare_exchange_weak(prev, generation, std::memory_order_acq_rel,
                                                           std::memory_order_relaxed)) {
            EnsurePlayModeInitialized();
            SchedulePlayModeSettingsUi();
            return;
        }
    }
}

} // namespace ncm
