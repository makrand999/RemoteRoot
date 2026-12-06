#ifndef BLACKBOX_SAFE_THREAD_STATE_H
#define BLACKBOX_SAFE_THREAD_STATE_H

#include <atomic>
#include <stdint.h>

struct SafeThreadFlags {
    uint32_t trustedGateDepth;
    uint8_t inSigsys;
    uint8_t inSegv;
    uint8_t inAudit;
    uint8_t inHook;
    uint8_t inLinkerRefresh;
    uint8_t inDlsym;
    uint8_t inLoaderHook;
    uint8_t inStackFilter;
    uint8_t inJsNativeCb;
};

struct SafeThreadSlot {
    std::atomic<uint64_t> ownerAndRefs{0};
    SafeThreadFlags flags{};
};

class SafeThreadState {
public:
    static SafeThreadSlot *acquire();
    static void release(SafeThreadSlot *slot);
    static SafeThreadSlot *findCurrent();

    class ScopedSlot {
    public:
        ScopedSlot() : slot_(SafeThreadState::acquire()) {}
        ~ScopedSlot() {
            SafeThreadState::release(slot_);
        }
        SafeThreadSlot *get() const { return slot_; }
    private:
        SafeThreadSlot *slot_;
    };
};

#endif
