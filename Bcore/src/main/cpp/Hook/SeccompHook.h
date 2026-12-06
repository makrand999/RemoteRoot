#ifndef BLACKBOX_SECCOMPHOOK_H
#define BLACKBOX_SECCOMPHOOK_H

#include "Hook/FaultTripwire.h"
#include "Utils/SfiAudit.h"
#include <stdint.h>

class SeccompHook {
public:
    class ScopedTrustedGate {
    public:
        ScopedTrustedGate();
        ~ScopedTrustedGate();
        ScopedTrustedGate(const ScopedTrustedGate &) = delete;
        ScopedTrustedGate &operator=(const ScopedTrustedGate &) = delete;
    };

    static bool isInTrustedGate();
    static bool isActive();

    static void registerPltHooks();
    static bool init();

    static FaultTripwire::SigactionFn getOrigSigaction();
    static FaultTripwire::Sigaction64Fn getOrigSigaction64();

    static long dispatchSyscall(
            long nr,
            long a0,
            long a1,
            long a2,
            long a3,
            long a4,
            long a5,
            uintptr_t callerPc,
            SfiLayer layer);
};

#endif
