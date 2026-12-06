#ifndef BLACKBOX_SFI_AUDIT_H
#define BLACKBOX_SFI_AUDIT_H

#include <stddef.h>
#include <stdint.h>
#include <string>

enum class SfiLayer : uint8_t {
    kJava = 0,
    kBinder,
    kPlt,
    kPltSyscall,
    kDlsym,
    kSeccompLibcBypass,
    kSeccompRawSvc,
    kSigsegvTripwire,
    kCount
};

enum class SfiCategory : uint8_t {
    kProcMaps = 0,
    kProcInfo,
    kProcMem,
    kProcEnum,
    kHostPathProbe,
    kMemProbeSyscall,
    kLinkerEnum,
    kStackTraceCheck,
    kSigsegvInstall,
    kRawMemoryScan,
    kRawScanFault,
    kHookBypass,
    kVmPrctlProbe,
    kPmQuery,
    kAmQuery,
    kBinderUid,
    kPropQuery,
    kSelinuxAttr,
    kProcessParent,
    kStatfsProbe,
    kCriticalHostLeak,
    kGuestMemoryFault,
    kCount
};

enum class SfiAction : uint8_t {
    kAllowed = 0,
    kSpoofed,
    kBlocked,
    kIntercepted,
    kChained,
    kTripwireHit,
    kGuestSegvProbe,
    kLeakDetected,
    kGuestFaultObserved,
    kCount
};

enum class SfiSeverity : uint8_t {
    kInfo = 0,
    kProbe,
    kBypass,
    kRawMemFault,
    kCritical,
    kCount
};

struct SfiModuleRange {
    uintptr_t start;
    uintptr_t end;
    bool isHost;
    bool isSystem;
    char name[96];
};

class SfiAudit {
public:
    static void configure(bool enabled, const char *tracePath);
    static bool isEnabled();
    static void reset();

    static void setTripwireInfo(uintptr_t primaryAddr, size_t count);
    static uintptr_t getPrimaryTripwireAddr();

    static void refreshModuleTable(const SfiModuleRange *ranges, size_t count);

    static bool resolveCaller(
            uintptr_t pc,
            char *modOut,
            size_t modCap,
            uintptr_t &offsetOut,
            bool &isHostOut,
            bool &isSystemOut);

    static bool isCallerHost(uintptr_t pc);
    static bool isCallerSystemOrHost(uintptr_t pc);
    static bool isAddressOutsideGuestMemory(uintptr_t addr, size_t len);
    static uintptr_t stripPac(uintptr_t ptr);

    static void recordEvent(
            SfiLayer layer,
            SfiCategory category,
            SfiAction action,
            SfiSeverity severity,
            uintptr_t callerPc,
            long syscallNr,
            uintptr_t targetAddr,
            size_t targetLen,
            const char *target,
            const char *detail);

    static void recordEventWithBacktrace(
            SfiLayer layer,
            SfiCategory category,
            SfiAction action,
            SfiSeverity severity,
            uintptr_t callerPc,
            long syscallNr,
            uintptr_t targetAddr,
            size_t targetLen,
            const char *target,
            const char *detail,
            const char *backtrace);

    static void recordCriticalHostLeak(
            SfiLayer layer,
            long syscallNr,
            uintptr_t pc,
            uintptr_t lr,
            uintptr_t fp,
            uintptr_t sp,
            const char *target,
            const char *detail);

    static size_t captureBacktrace(
            uintptr_t pc,
            uintptr_t lr,
            uintptr_t fp,
            uintptr_t sp,
            char *out,
            size_t cap);

    static void recordJavaEvent(
            const char *categoryStr,
            const char *layerStr,
            const char *target,
            const char *actionStr,
            const char *detail,
            uintptr_t callerPc = 0);

    static std::string dumpReportJson();

    static const char *layerName(SfiLayer layer);
    static const char *categoryName(SfiCategory category);
    static const char *actionName(SfiAction action);
    static const char *severityName(SfiSeverity severity);
};

#endif
