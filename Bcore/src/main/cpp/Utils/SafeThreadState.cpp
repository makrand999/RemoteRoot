#include "Utils/SafeThreadState.h"
#include "Utils/RawSyscall.h"

#include <sys/syscall.h>

namespace {

constexpr size_t kTableCap = 1024;
constexpr size_t kProbeWindow = 32;

SafeThreadSlot g_slots[kTableCap]{};
std::atomic<uint32_t> g_overflow_count{0};

size_t slotIndexHash(uint32_t tid) {
    return (static_cast<uint64_t>(tid) * 2654435761ULL) & (kTableCap - 1);
}

int32_t fetchCurrentTid() {
    long tid = RawSyscall::syscall6(__NR_gettid);
    return tid > 0 ? static_cast<int32_t>(tid) : 1;
}

SafeThreadSlot *findExistingLocked(uint32_t tid, size_t start, size_t scanLen, int &firstFreeOut) {
    firstFreeOut = -1;
    for (size_t i = 0; i < scanLen; ++i) {
        size_t idx = (start + i) & (kTableCap - 1);
        uint64_t val = g_slots[idx].ownerAndRefs.load(std::memory_order_acquire);
        if (val == 0) {
            if (firstFreeOut < 0) {
                firstFreeOut = static_cast<int>(idx);
            }
            continue;
        }
        if (static_cast<uint32_t>(val >> 32) == tid) {
            return &g_slots[idx];
        }
    }
    return nullptr;
}

} // namespace

SafeThreadSlot *SafeThreadState::findCurrent() {
    uint32_t tid = static_cast<uint32_t>(fetchCurrentTid());
    size_t start = slotIndexHash(tid);
    size_t fastIdx = start;
    uint64_t fastVal = g_slots[fastIdx].ownerAndRefs.load(std::memory_order_acquire);
    if (static_cast<uint32_t>(fastVal >> 32) == tid) {
        return &g_slots[fastIdx];
    }
    size_t scanLen = g_overflow_count.load(std::memory_order_acquire) > 0 ? kTableCap : kProbeWindow;
    int unusedFree = -1;
    return findExistingLocked(tid, start, scanLen, unusedFree);
}

SafeThreadSlot *SafeThreadState::acquire() {
    uint32_t tid = static_cast<uint32_t>(fetchCurrentTid());
    size_t start = slotIndexHash(tid);

    uint64_t fastVal = g_slots[start].ownerAndRefs.load(std::memory_order_acquire);
    if (static_cast<uint32_t>(fastVal >> 32) == tid) {
        g_slots[start].ownerAndRefs.fetch_add(1, std::memory_order_acq_rel);
        return &g_slots[start];
    }

    bool hasOverflow = g_overflow_count.load(std::memory_order_acquire) > 0;
    size_t scanLen = hasOverflow ? kTableCap : kProbeWindow;
    int firstFree = -1;
    SafeThreadSlot *existing = findExistingLocked(tid, start, scanLen, firstFree);
    if (existing != nullptr) {
        existing->ownerAndRefs.fetch_add(1, std::memory_order_acq_rel);
        return existing;
    }

    uint64_t desired = (static_cast<uint64_t>(tid) << 32) | 1ULL;
    if (firstFree >= 0) {
        uint64_t expected = 0;
        if (g_slots[firstFree].ownerAndRefs.compare_exchange_strong(
                expected, desired, std::memory_order_acq_rel)) {
            return &g_slots[firstFree];
        }
    }

    // Fallback full scan if the local window was contended or newly filled.
    for (size_t i = 0; i < kTableCap; ++i) {
        size_t idx = (start + i) & (kTableCap - 1);
        uint64_t expected = 0;
        if (g_slots[idx].ownerAndRefs.compare_exchange_strong(
                expected, desired, std::memory_order_acq_rel)) {
            if (i >= kProbeWindow) {
                g_overflow_count.fetch_add(1, std::memory_order_release);
            }
            return &g_slots[idx];
        }
    }
    return nullptr;
}

void SafeThreadState::release(SafeThreadSlot *slot) {
    if (!slot) {
        return;
    }
    uint64_t cur = slot->ownerAndRefs.load(std::memory_order_acquire);
    uint32_t refs = static_cast<uint32_t>(cur & 0xFFFFFFFFULL);
    if (refs > 1) {
        slot->ownerAndRefs.fetch_sub(1, std::memory_order_acq_rel);
        return;
    }
    slot->flags = {};
    slot->ownerAndRefs.store(0, std::memory_order_release);
}
