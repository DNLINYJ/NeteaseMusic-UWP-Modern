#include "play_mode.h"
#include <cassert>
#include <cstdio>

int main() {
    // 1. Default setting resolves to true (PC-style insert-next & play immediately).
    assert(ncm::ResolveDoubleClickSingleSetting(std::nullopt) == true);
    assert(ncm::ResolveDoubleClickSingleSetting(true) == true);
    assert(ncm::ResolveDoubleClickSingleSetting(false) == false);

    // 2. Mode encoding matches .ncmc scalar check (1 = enabled, 0 = disabled).
    assert(ncm::EncodeDoubleClickSingleMode(true) == 1u);
    assert(ncm::EncodeDoubleClickSingleMode(false) == 0u);
    assert(NcmSinglePlayMode.load() == 1u);
    assert(ncm::IsDoubleClickSingleEnabled() == true);

    // 3. Generation dispatch deduplication.
    std::uint64_t lastGen = 0;
    assert(!ncm::ShouldDispatchSettingsGeneration(0, lastGen));
    assert(ncm::ShouldDispatchSettingsGeneration(1, lastGen) && lastGen == 1);
    assert(!ncm::ShouldDispatchSettingsGeneration(1, lastGen));
    assert(ncm::ShouldDispatchSettingsGeneration(2, lastGen) && lastGen == 2);

    // 4. Runtime toggle state transitions update exported NcmSinglePlayMode immediately.
    const auto beforeChanges = NcmPlayModeCounters[5].load();
    ncm::SetDoubleClickSingleEnabled(false);
    assert(NcmSinglePlayMode.load() == 0u);
    assert(ncm::IsDoubleClickSingleEnabled() == false);
    assert(NcmPlayModeCounters[5].load() == beforeChanges + 1);

    ncm::SetDoubleClickSingleEnabled(true);
    assert(NcmSinglePlayMode.load() == 1u);
    assert(ncm::IsDoubleClickSingleEnabled() == true);
    assert(NcmPlayModeCounters[5].load() == beforeChanges + 2);

    // 5. NotifySettingsViewOpened handles monotonic generations safely (stubbed UI).
    ncm::NotifySettingsViewOpened(0);
    ncm::NotifySettingsViewOpened(1);
    ncm::NotifySettingsViewOpened(1);
    ncm::NotifySettingsViewOpened(3);

    std::puts("PASS: play_mode defaults, encoding, toggle transitions, generation dedup");
    return 0;
}
