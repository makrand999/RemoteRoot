#include "LinkerHook.h"
#include "IO.h"
#include "Log.h"
#include "PltHook.h"
#include "ScriptNativeHook.h"
#include "SeccompHook.h"
#include "Utils/AntiDetection.h"
#include "Utils/SafeThreadState.h"
#include "Utils/SfiAudit.h"
#include "xdl.h"

#include <android/dlext.h>
#include <algorithm>
#include <cstring>
#include <dlfcn.h>
#include <link.h>
#include <mutex>
#include <string>
#include <unordered_set>

namespace {

int (*orig_dl_iterate_phdr)(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data) = nullptr;
int (*orig_dladdr)(const void *addr, Dl_info *info) = nullptr;
int (*orig_loader_dl_iterate_phdr)(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data) = nullptr;
int (*orig_loader_dladdr)(const void *addr, Dl_info *info) = nullptr;
void *(*orig_dlopen)(const char *filename, int flags) = nullptr;
void *(*orig_android_dlopen_ext)(const char *filename, int flags, const android_dlextinfo *extinfo) = nullptr;
void *(*orig_dlsym)(void *handle, const char *symbol) = nullptr;
void *(*loader_dlopen)(const char *filename, int flags, const void *caller_addr) = nullptr;
void *(*loader_android_dlopen_ext)(const char *filename, int flags, const android_dlextinfo *extinfo, const void *caller_addr) = nullptr;

struct IterateFilterContext {
    int (*user_cb)(struct dl_phdr_info *, size_t, void *);
    void *user_data;
    uintptr_t caller_pc;
    bool logged_hidden;
};

int filteredIterateCallback(struct dl_phdr_info *info, size_t size, void *arg) {
    auto *ctx = reinterpret_cast<IterateFilterContext *>(arg);
    if (!ctx || !ctx->user_cb) {
        return 0;
    }
    if (info != nullptr && info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') {
        if (IO::shouldHideLinkerPath(info->dlpi_name)) {
            if (!ctx->logged_hidden && SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(ctx->caller_pc)) {
                ctx->logged_hidden = true;
                SfiAudit::recordEvent(
                        SfiLayer::kPlt, SfiCategory::kLinkerEnum, SfiAction::kBlocked,
                        SfiSeverity::kProbe, ctx->caller_pc, -1, info->dlpi_addr, 0,
                        "dl_iterate_phdr", "hidden_host_module");
            }
            return 0;
        }
        std::string cleanName;
        if (IO::rewriteLinkerPath(info->dlpi_name, cleanName)) {
            struct dl_phdr_info copy{};
            memcpy(&copy, info, std::min(size, sizeof(copy)));
            copy.dlpi_name = cleanName.c_str();
            return ctx->user_cb(&copy, size, ctx->user_data);
        }
    }
    return ctx->user_cb(info, size, ctx->user_data);
}

const char *internCleanLinkerPath(const std::string &path) {
    static std::mutex sInternMutex;
    static std::unordered_set<std::string> sInternedPaths;
    std::lock_guard<std::mutex> lock(sInternMutex);
    auto res = sInternedPaths.insert(path);
    return res.first->c_str();
}

void refreshAfterDlopen(const char *loadedPath = nullptr) {
    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *slot = slotGuard.get();
    if (slot != nullptr && slot->flags.inLinkerRefresh != 0) {
        return;
    }
    if (slot) slot->flags.inLinkerRefresh = 1;
    PltHook::applyAll();
    IO::refreshHiddenRanges();
    ScriptNativeHook::applyPending();
    if (loadedPath != nullptr && loadedPath[0] != '\0') {
        ScriptNativeHook::notifyLibraryLoaded(loadedPath);
    }
    if (slot) slot->flags.inLinkerRefresh = 0;
}

int new_dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data) {
    auto *rawFn = orig_loader_dl_iterate_phdr ? orig_loader_dl_iterate_phdr : orig_dl_iterate_phdr;
    if (!rawFn) {
        return 0;
    }
    if (!callback) {
        return rawFn(callback, data);
    }
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    IterateFilterContext ctx{callback, data, callerPc, false};
    return rawFn(filteredIterateCallback, &ctx);
}

int new_dladdr(const void *addr, Dl_info *info) {
    auto *rawFn = orig_loader_dladdr ? orig_loader_dladdr : orig_dladdr;
    if (!rawFn) {
        return 0;
    }
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    int ret = rawFn(addr, info);
    if (ret != 0 && info != nullptr && info->dli_fname != nullptr) {
        if (IO::shouldHideLinkerPath(info->dli_fname)) {
            if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                SfiAudit::recordEvent(
                        SfiLayer::kPlt, SfiCategory::kLinkerEnum, SfiAction::kBlocked,
                        SfiSeverity::kProbe, callerPc, -1,
                        reinterpret_cast<uintptr_t>(addr), 0, "dladdr", "hidden_host_addr");
            }
            memset(info, 0, sizeof(*info));
            return 0;
        }
        std::string cleanName;
        if (IO::rewriteLinkerPath(info->dli_fname, cleanName)) {
            info->dli_fname = internCleanLinkerPath(cleanName);
        }
    }
    return ret;
}

int new_loader_dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data) {
    if (!orig_loader_dl_iterate_phdr) {
        return 0;
    }
    if (!callback) {
        return orig_loader_dl_iterate_phdr(callback, data);
    }
    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *slot = slotGuard.get();
    if (slot != nullptr && (slot->flags.inLoaderHook != 0 || slot->flags.inLinkerRefresh != 0)) {
        return orig_loader_dl_iterate_phdr(callback, data);
    }
    struct LoaderGuard {
        SafeThreadSlot *s;
        explicit LoaderGuard(SafeThreadSlot *sl) : s(sl) { if (s) s->flags.inLoaderHook = 1; }
        ~LoaderGuard() { if (s) s->flags.inLoaderHook = 0; }
    } guard(slot);
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isCallerHost(callerPc)) {
        return orig_loader_dl_iterate_phdr(callback, data);
    }
    IterateFilterContext ctx{callback, data, callerPc, false};
    return orig_loader_dl_iterate_phdr(filteredIterateCallback, &ctx);
}

int new_loader_dladdr(const void *addr, Dl_info *info) {
    if (!orig_loader_dladdr) {
        return 0;
    }
    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *slot = slotGuard.get();
    if (slot != nullptr && (slot->flags.inLoaderHook != 0 || slot->flags.inLinkerRefresh != 0)) {
        return orig_loader_dladdr(addr, info);
    }
    struct LoaderGuard {
        SafeThreadSlot *s;
        explicit LoaderGuard(SafeThreadSlot *sl) : s(sl) { if (s) s->flags.inLoaderHook = 1; }
        ~LoaderGuard() { if (s) s->flags.inLoaderHook = 0; }
    } guard(slot);
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isCallerHost(callerPc)) {
        return orig_loader_dladdr(addr, info);
    }
    int ret = orig_loader_dladdr(addr, info);
    if (ret != 0 && info != nullptr && info->dli_fname != nullptr) {
        if (IO::shouldHideLinkerPath(info->dli_fname)) {
            if (SfiAudit::isEnabled()) {
                SfiAudit::recordEvent(
                        SfiLayer::kPlt, SfiCategory::kLinkerEnum, SfiAction::kBlocked,
                        SfiSeverity::kProbe, callerPc, -1,
                        reinterpret_cast<uintptr_t>(addr), 0, "dladdr", "libdl_got_intercept");
            }
            memset(info, 0, sizeof(*info));
            return 0;
        }
        std::string cleanName;
        if (IO::rewriteLinkerPath(info->dli_fname, cleanName)) {
            info->dli_fname = internCleanLinkerPath(cleanName);
        }
    }
    return ret;
}

bool isSeccompCoveredLibcSymbol(const char *symbol) {
    // Tier B (kSingleGateSyscalls) in SeccompHook already traps these syscalls even
    // when invoked directly from libc.so. Returning the genuine libc.so symbol pointer
    // from dlsym() ensures dl_iterate_phdr / dladdr / /proc/self/maps integrity checks
    // see an address inside libc.so instead of hidden libblackbox.so, while Seccomp
    // still transparently intercepts every actual call.
    if (!symbol || !SeccompHook::isActive()) {
        return false;
    }
    static const char *const kCovered[] = {
            "open", "open64", "__open_2",
            "openat", "openat64", "__openat_2",
            "fopen", "fopen64", "freopen", "freopen64",
            "access", "faccessat",
            "stat", "stat64", "lstat", "lstat64", "fstatat", "fstatat64", "statx",
            "readlink", "__readlink_chk", "readlinkat", "__readlinkat_chk",
            "getcwd", "__getcwd_chk",
            "mincore", "msync", "mlock", "process_vm_readv",
            "prctl",
            "sigaction", "sigaction64",
    };
    for (const char *s : kCovered) {
        if (strcmp(symbol, s) == 0) {
            return true;
        }
    }
    return false;
}

void *new_dlsym(void *handle, const char *symbol) {
    if (!orig_dlsym) {
        return nullptr;
    }
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (symbol != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && !isSeccompCoveredLibcSymbol(symbol)) {
        SafeThreadState::ScopedSlot slotGuard;
        SafeThreadSlot *slot = slotGuard.get();
        if (slot == nullptr || slot->flags.inDlsym == 0) {
            if (slot) slot->flags.inDlsym = 1;
            void *rep = PltHook::findReplacement(symbol);
            if (slot) slot->flags.inDlsym = 0;
            if (rep != nullptr) {
                if (SfiAudit::isEnabled()) {
                    SfiAudit::recordEvent(
                            SfiLayer::kDlsym, SfiCategory::kHookBypass, SfiAction::kIntercepted,
                            SfiSeverity::kBypass, callerPc, -1, 0, 0, symbol, "dlsym_hook_bypass");
                }
                return rep;
            }
        }
    }
    return orig_dlsym(handle, symbol);
}

bool isDisallowedDlopenPath(const char *filename) {
    return filename != nullptr && filename[0] == '/'
            && (AntiDetection::isBlockedPath(filename) || IO::isDirectHostProbe(filename));
}

void *new_dlopen(const char *filename, int flags) {
    if (!orig_dlopen && !loader_dlopen) {
        return nullptr;
    }
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && filename != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && IO::containsHostLeakMarker(filename)) {
        uintptr_t fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
        SfiAudit::recordCriticalHostLeak(
                SfiLayer::kPlt, -1, callerPc, callerPc, fp, fp, filename, "dlopen_host_path_leak");
    }
    if (isDisallowedDlopenPath(filename)) {
        return nullptr;
    }
    const void *caller = __builtin_return_address(0);
    std::string scratch;
    const char *effective = (filename != nullptr && filename[0] == '/')
            ? IO::redirectPath(filename, scratch)
            : filename;
    void *handle = loader_dlopen
            ? loader_dlopen(effective, flags, caller)
            : orig_dlopen(effective, flags);
    if (handle != nullptr) {
        refreshAfterDlopen(effective != nullptr ? effective : filename);
    }
    return handle;
}

void *new_android_dlopen_ext(const char *filename, int flags, const android_dlextinfo *extinfo) {
    if (!orig_android_dlopen_ext && !loader_android_dlopen_ext) {
        return nullptr;
    }
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && filename != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && IO::containsHostLeakMarker(filename)) {
        uintptr_t fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
        SfiAudit::recordCriticalHostLeak(
                SfiLayer::kPlt, -1, callerPc, callerPc, fp, fp, filename, "dlopen_host_path_leak");
    }
    if (isDisallowedDlopenPath(filename)) {
        return nullptr;
    }
    const void *caller = __builtin_return_address(0);
    std::string scratch;
    const char *effective = (filename != nullptr && filename[0] == '/')
            ? IO::redirectPath(filename, scratch)
            : filename;
    void *handle = loader_android_dlopen_ext
            ? loader_android_dlopen_ext(effective, flags, extinfo, caller)
            : orig_android_dlopen_ext(effective, flags, extinfo);
    if (handle != nullptr) {
        refreshAfterDlopen(effective != nullptr ? effective : filename);
    }
    return handle;
}

void resolveLoaderFunctions() {
#if defined(__aarch64__)
    const char *const kLinkerNames[] = {"ld-android.so", "linker64"};
#else
    const char *const kLinkerNames[] = {"ld-android.so", "linker"};
#endif
    for (const char *linkerName : kLinkerNames) {
        void *linkerHandle = xdl_open(linkerName, XDL_DEFAULT);
        if (!linkerHandle) {
            continue;
        }
        // Only resolve from an ELF matching our own guest ABI (never host x86_64 linker64).
        if (!loader_dlopen) {
            loader_dlopen = reinterpret_cast<decltype(loader_dlopen)>(
                    xdl_sym(linkerHandle, "__loader_dlopen", nullptr));
            if (!loader_dlopen) {
                loader_dlopen = reinterpret_cast<decltype(loader_dlopen)>(
                        xdl_dsym(linkerHandle, "__loader_dlopen", nullptr));
            }
        }
        if (!loader_android_dlopen_ext) {
            loader_android_dlopen_ext = reinterpret_cast<decltype(loader_android_dlopen_ext)>(
                    xdl_sym(linkerHandle, "__loader_android_dlopen_ext", nullptr));
            if (!loader_android_dlopen_ext) {
                loader_android_dlopen_ext = reinterpret_cast<decltype(loader_android_dlopen_ext)>(
                        xdl_dsym(linkerHandle, "__loader_android_dlopen_ext", nullptr));
            }
        }
        xdl_close(linkerHandle);
        if (loader_dlopen && loader_android_dlopen_ext) {
            break;
        }
    }
    // Safety: on Houdini, ld-android.so lives in guest space (< 0x500000000000); reject host x86_64 pointers.
#if defined(__aarch64__)
    if (reinterpret_cast<uintptr_t>(loader_dlopen) >= 0x700000000000ULL) {
        loader_dlopen = nullptr;
    }
    if (reinterpret_cast<uintptr_t>(loader_android_dlopen_ext) >= 0x700000000000ULL) {
        loader_android_dlopen_ext = nullptr;
    }
#endif
}

void registerWithFallback(const char *symbol, void *replacement, void **origOut, int &count) {
    if (PltHook::registerHook("libdl.so", symbol, replacement, origOut)
            || PltHook::registerHook("libc.so", symbol, replacement, origOut)) {
        ++count;
    }
}

} // namespace

void LinkerHook::init() {
    resolveLoaderFunctions();
    int count = 0;
    registerWithFallback("dl_iterate_phdr", reinterpret_cast<void *>(new_dl_iterate_phdr),
                         reinterpret_cast<void **>(&orig_dl_iterate_phdr), count);
    registerWithFallback("dladdr", reinterpret_cast<void *>(new_dladdr),
                         reinterpret_cast<void **>(&orig_dladdr), count);
    registerWithFallback("dlopen", reinterpret_cast<void *>(new_dlopen),
                         reinterpret_cast<void **>(&orig_dlopen), count);
    registerWithFallback("android_dlopen_ext", reinterpret_cast<void *>(new_android_dlopen_ext),
                         reinterpret_cast<void **>(&orig_android_dlopen_ext), count);
    registerWithFallback("dlsym", reinterpret_cast<void *>(new_dlsym),
                         reinterpret_cast<void **>(&orig_dlsym), count);
    if (orig_dl_iterate_phdr != nullptr) {
        PltHook::setRawDlIteratePhdr(orig_dl_iterate_phdr);
    }
    size_t libdlPatched = 0;
    libdlPatched += PltHook::patchModuleSymbol(
            "libdl.so", "__loader_dl_iterate_phdr",
            reinterpret_cast<void *>(new_loader_dl_iterate_phdr),
            reinterpret_cast<void **>(&orig_loader_dl_iterate_phdr));
    libdlPatched += PltHook::patchModuleSymbol(
            "libdl.so", "__loader_dladdr",
            reinterpret_cast<void *>(new_loader_dladdr),
            reinterpret_cast<void **>(&orig_loader_dladdr));
    if (orig_loader_dl_iterate_phdr != nullptr) {
        PltHook::setRawDlIteratePhdr(orig_loader_dl_iterate_phdr);
    }
    ALOGD("LinkerHook: Registered %d dynamic linker PLT hooks (libdl slots=%zu)", count, libdlPatched);
}
