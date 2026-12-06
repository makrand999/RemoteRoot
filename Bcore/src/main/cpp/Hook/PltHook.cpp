#include "PltHook.h"
#include "Log.h"
#include "xdl.h"

#include <algorithm>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#if defined(__aarch64__)
#define EXPECTED_EM_MACHINE EM_AARCH64
#define EXPECTED_ELF_CLASS ELFCLASS64
#define ELF_R_SYM_FN ELF64_R_SYM
#define ELF_R_TYPE_FN ELF64_R_TYPE
#define IS_GOT_RELOC_TYPE(t) ((t) == R_AARCH64_JUMP_SLOT || (t) == R_AARCH64_GLOB_DAT || (t) == R_AARCH64_ABS64)
#elif defined(__arm__)
#define EXPECTED_EM_MACHINE EM_ARM
#define EXPECTED_ELF_CLASS ELFCLASS32
#define ELF_R_SYM_FN ELF32_R_SYM
#define ELF_R_TYPE_FN ELF32_R_TYPE
#define IS_GOT_RELOC_TYPE(t) ((t) == R_ARM_JUMP_SLOT || (t) == R_ARM_GLOB_DAT || (t) == R_ARM_ABS32)
#else
#define EXPECTED_EM_MACHINE EM_NONE
#define EXPECTED_ELF_CLASS ELFCLASSNONE
#define ELF_R_SYM_FN(i) 0
#define ELF_R_TYPE_FN(i) 0
#define IS_GOT_RELOC_TYPE(t) false
#endif

extern "C" __attribute__((weak)) int dl_iterate_phdr(
        int (*callback)(struct dl_phdr_info *, size_t, void *), void *data);

namespace {

std::mutex g_plt_mutex;
std::unordered_map<std::string, void *> g_lib_handles;
std::unordered_map<std::string, void *> g_symbol_replacements;
int (*g_raw_dl_iterate_phdr)(int (*)(struct dl_phdr_info *, size_t, void *), void *) = nullptr;

void *getLibHandleLocked(const char *libName) {
    if (!libName) return nullptr;
    auto it = g_lib_handles.find(libName);
    if (it != g_lib_handles.end()) {
        return it->second;
    }
    void *h = xdl_open(libName, XDL_DEFAULT);
    if (h) {
        g_lib_handles.emplace(libName, h);
    }
    return h;
}

bool shouldSkipModule(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    if (strcmp(name, "[vdso]") == 0) {
        return true;
    }
    const char *slash = strrchr(name, '/');
    const char *base = slash ? slash + 1 : name;
    return strcmp(base, "libc.so") == 0
            || strcmp(base, "libdl.so") == 0
            || strcmp(base, "libsigchain.so") == 0
            || strcmp(base, "libblackbox.so") == 0
            || strcmp(base, "linker") == 0
            || strcmp(base, "linker64") == 0;
}

const ElfW(Ehdr) *findModuleEhdr(const struct dl_phdr_info *info) {
    if (!info || !info->dlpi_phdr || info->dlpi_phnum == 0) {
        return nullptr;
    }
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD && ph.p_offset == 0) {
            const auto *ehdr = reinterpret_cast<const ElfW(Ehdr) *>(info->dlpi_addr + ph.p_vaddr);
            if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) == 0
                    && ehdr->e_ident[EI_CLASS] == EXPECTED_ELF_CLASS
                    && ehdr->e_machine == EXPECTED_EM_MACHINE) {
                return ehdr;
            }
            return nullptr;
        }
    }
    return nullptr;
}

int getOriginalSlotProt(const struct dl_phdr_info *info, uintptr_t slotAddr, size_t pageSize) {
    uintptr_t pageStart = slotAddr & ~(pageSize - 1);
    uintptr_t pageEnd = pageStart + pageSize;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_GNU_RELRO) {
            uintptr_t relroStart = (info->dlpi_addr + ph.p_vaddr) & ~(pageSize - 1);
            uintptr_t relroEnd = (info->dlpi_addr + ph.p_vaddr + ph.p_memsz) & ~(pageSize - 1);
            if (pageStart >= relroStart && pageEnd <= relroEnd) {
                return PROT_READ;
            }
        }
    }
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD) {
            uintptr_t segStart = info->dlpi_addr + ph.p_vaddr;
            uintptr_t segEnd = segStart + ph.p_memsz;
            if (slotAddr >= segStart && slotAddr < segEnd) {
                int prot = 0;
                if (ph.p_flags & PF_R) prot |= PROT_READ;
                if (ph.p_flags & PF_W) prot |= PROT_WRITE;
                if (ph.p_flags & PF_X) prot |= PROT_EXEC;
                return prot != 0 ? prot : (PROT_READ | PROT_WRITE);
            }
        }
    }
    return PROT_READ | PROT_WRITE;
}

uintptr_t resolveDynPtr(ElfW(Addr) loadBias, ElfW(Addr) val) {
    if (val == 0) return 0;
    return val < loadBias ? (loadBias + val) : val;
}

size_t patchGotSlot(const struct dl_phdr_info *info, uintptr_t *slot, void *replacement, size_t pageSize) {
    uintptr_t repVal = reinterpret_cast<uintptr_t>(replacement);
    uintptr_t curVal = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (curVal == repVal) {
        return 0;
    }
    uintptr_t slotAddr = reinterpret_cast<uintptr_t>(slot);
    uintptr_t pageStart = slotAddr & ~(pageSize - 1);
    size_t span = ((slotAddr + sizeof(uintptr_t) - pageStart) > pageSize) ? (2 * pageSize) : pageSize;
    int origProt = getOriginalSlotProt(info, slotAddr, pageSize);
    bool needMprotect = (origProt & PROT_WRITE) == 0;
    if (needMprotect) {
        if (mprotect(reinterpret_cast<void *>(pageStart), span, PROT_READ | PROT_WRITE) != 0) {
            return 0;
        }
    }
    __atomic_store_n(slot, repVal, __ATOMIC_RELEASE);
    __builtin___clear_cache(reinterpret_cast<char *>(slotAddr),
                            reinterpret_cast<char *>(slotAddr + sizeof(uintptr_t)));
    if (needMprotect) {
        mprotect(reinterpret_cast<void *>(pageStart), span, origProt);
    }
    return 1;
}

struct SingleSymbolPatch {
    const char *symbol;
    void *replacement;
    void **origOut;
};

const char *basenameOf(const char *name) {
    if (!name) return "";
    const char *slash = strrchr(name, '/');
    return slash ? (slash + 1) : name;
}

bool isUidSymbol(const char *symName) {
    return strcmp(symName, "getuid") == 0
            || strcmp(symName, "geteuid") == 0
            || strcmp(symName, "getresuid") == 0;
}

bool shouldPreserveKernelUidInModule(const char *moduleName) {
    if (!moduleName || moduleName[0] == '\0') {
        return false;
    }
    const char *base = basenameOf(moduleName);
    return strcmp(base, "libaudioclient.so") == 0
            || strcmp(base, "libaudioclient_aidl_conversion.so") == 0
            || strcmp(base, "libaaudio.so") == 0
            || strcmp(base, "libaaudio_internal.so") == 0
            || strcmp(base, "libmedia.so") == 0
            || strcmp(base, "libmedia_jni.so") == 0
            || strcmp(base, "libmediandk.so") == 0
            || strcmp(base, "libmediautils.so") == 0
            || strcmp(base, "libOpenSLES.so") == 0
            || strcmp(base, "libwilhelm.so") == 0
            || strcmp(base, "libaudiopolicy.so") == 0
            || strcmp(base, "libbinder.so") == 0;
}

size_t patchRelocEntry(
        const struct dl_phdr_info *info,
        ElfW(Addr) rOffset,
        ElfW(Xword) rInfo,
        const ElfW(Sym) *symtab,
        const char *strtab,
        size_t pageSize,
        const SingleSymbolPatch *singlePatch) {
    auto rType = ELF_R_TYPE_FN(rInfo);
    if (!IS_GOT_RELOC_TYPE(rType)) {
        return 0;
    }
    auto symIdx = ELF_R_SYM_FN(rInfo);
    if (symIdx == 0) {
        return 0;
    }
    const char *symName = strtab + symtab[symIdx].st_name;
    if (!symName || symName[0] == '\0') {
        return 0;
    }
    void *replacement = nullptr;
    if (singlePatch != nullptr) {
        if (strcmp(symName, singlePatch->symbol) != 0) {
            return 0;
        }
        replacement = singlePatch->replacement;
    } else {
        if (isUidSymbol(symName) && shouldPreserveKernelUidInModule(info->dlpi_name)) {
            return 0;
        }
        auto it = g_symbol_replacements.find(symName);
        if (it == g_symbol_replacements.end()) {
            return 0;
        }
        replacement = it->second;
    }
    auto *slot = reinterpret_cast<uintptr_t *>(info->dlpi_addr + rOffset);
    if (singlePatch != nullptr && singlePatch->origOut != nullptr && *singlePatch->origOut == nullptr) {
        uintptr_t curVal = __atomic_load_n(slot, __ATOMIC_RELAXED);
        if (curVal != reinterpret_cast<uintptr_t>(replacement)) {
            *singlePatch->origOut = reinterpret_cast<void *>(curVal);
        }
    }
    return patchGotSlot(info, slot, replacement, pageSize);
}

template <typename RelocT>
size_t scanRelocArray(
        const struct dl_phdr_info *info,
        const RelocT *relocs,
        size_t byteSize,
        const ElfW(Sym) *symtab,
        const char *strtab,
        size_t pageSize,
        const SingleSymbolPatch *singlePatch) {
    if (!relocs || byteSize == 0 || !symtab || !strtab) {
        return 0;
    }
    size_t patched = 0;
    size_t count = byteSize / sizeof(RelocT);
    for (size_t i = 0; i < count; ++i) {
        patched += patchRelocEntry(
                info, relocs[i].r_offset, relocs[i].r_info, symtab, strtab, pageSize, singlePatch);
    }
    return patched;
}

bool readSleb128(const uint8_t *&cursor, const uint8_t *end, int64_t &outVal) {
    uint64_t result = 0;
    unsigned shift = 0;
    uint8_t byte = 0;
    do {
        if (cursor >= end || shift >= 64) {
            return false;
        }
        byte = *cursor++;
        result |= static_cast<uint64_t>(byte & 0x7FU) << shift;
        shift += 7;
    } while ((byte & 0x80U) != 0);

    if (shift < 64 && (byte & 0x40U) != 0) {
        result |= (~0ULL) << shift;
    }
    outVal = static_cast<int64_t>(result);
    return true;
}

// Decode Android packed relocations (APS2) used by DT_ANDROID_REL / DT_ANDROID_RELA.
size_t scanAndroidPackedRelocs(
        const struct dl_phdr_info *info,
        const uint8_t *data,
        size_t byteSize,
        const ElfW(Sym) *symtab,
        const char *strtab,
        size_t pageSize,
        const SingleSymbolPatch *singlePatch) {
    if (!data || byteSize < 4 || !symtab || !strtab) {
        return 0;
    }
    if (memcmp(data, "APS2", 4) != 0) {
        return 0;
    }
    const uint8_t *cursor = data + 4;
    const uint8_t *end = data + byteSize;

    int64_t remaining = 0;
    int64_t offsetSigned = 0;
    if (!readSleb128(cursor, end, remaining) || !readSleb128(cursor, end, offsetSigned) || remaining < 0) {
        return 0;
    }

    constexpr int64_t kGroupedByInfo = 1 << 0;
    constexpr int64_t kGroupedByOffsetDelta = 1 << 1;
    constexpr int64_t kGroupedByAddend = 1 << 2;
    constexpr int64_t kHasAddend = 1 << 3;

    uint64_t rOffset = static_cast<uint64_t>(offsetSigned);
    uint64_t rInfo = 0;
    int64_t rAddend = 0;
    size_t patched = 0;

    while (remaining > 0) {
        int64_t groupSize = 0;
        int64_t groupFlags = 0;
        if (!readSleb128(cursor, end, groupSize) || !readSleb128(cursor, end, groupFlags)) {
            break;
        }
        if (groupSize <= 0 || groupSize > remaining) {
            break;
        }

        int64_t groupOffsetDelta = 0;
        if (groupFlags & kGroupedByOffsetDelta) {
            if (!readSleb128(cursor, end, groupOffsetDelta)) {
                break;
            }
        }
        if (groupFlags & kGroupedByInfo) {
            int64_t infoVal = 0;
            if (!readSleb128(cursor, end, infoVal)) {
                break;
            }
            rInfo = static_cast<uint64_t>(infoVal);
        }
        int64_t groupAddendDelta = 0;
        if ((groupFlags & kHasAddend) && (groupFlags & kGroupedByAddend)) {
            if (!readSleb128(cursor, end, groupAddendDelta)) {
                break;
            }
            rAddend += groupAddendDelta;
        } else if (!(groupFlags & kHasAddend)) {
            rAddend = 0;
        }

        for (int64_t i = 0; i < groupSize; ++i) {
            int64_t offsetDelta = groupOffsetDelta;
            if (!(groupFlags & kGroupedByOffsetDelta)) {
                if (!readSleb128(cursor, end, offsetDelta)) {
                    return patched;
                }
            }
            rOffset += static_cast<uint64_t>(offsetDelta);

            if (!(groupFlags & kGroupedByInfo)) {
                int64_t infoVal = 0;
                if (!readSleb128(cursor, end, infoVal)) {
                    return patched;
                }
                rInfo = static_cast<uint64_t>(infoVal);
            }
            if ((groupFlags & kHasAddend) && !(groupFlags & kGroupedByAddend)) {
                int64_t addendDelta = 0;
                if (!readSleb128(cursor, end, addendDelta)) {
                    return patched;
                }
                rAddend += addendDelta;
            }

            if (rAddend == 0) {
                patched += patchRelocEntry(
                        info,
                        static_cast<ElfW(Addr)>(rOffset),
                        static_cast<ElfW(Xword)>(rInfo),
                        symtab,
                        strtab,
                        pageSize,
                        singlePatch);
            }
        }

        remaining -= groupSize;
    }
    return patched;
}

size_t scanModuleRelocs(const struct dl_phdr_info *info, const SingleSymbolPatch *singlePatch) {
    if (!info || !findModuleEhdr(info)) {
        return 0;
    }

    const ElfW(Dyn) *dyn = nullptr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn) *>(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) {
        return 0;
    }

    const char *strtab = nullptr;
    const ElfW(Sym) *symtab = nullptr;
    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    ElfW(Sxword) pltrel = 0;
    uintptr_t rela = 0;
    size_t relasz = 0;
    uintptr_t rel = 0;
    size_t relsz = 0;
    uintptr_t androidRela = 0;
    size_t androidRelasz = 0;
    uintptr_t androidRel = 0;
    size_t androidRelsz = 0;

    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_STRTAB:
                strtab = reinterpret_cast<const char *>(resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr));
                break;
            case DT_SYMTAB:
                symtab = reinterpret_cast<const ElfW(Sym) *>(resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr));
                break;
            case DT_JMPREL:
                jmprel = resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr);
                break;
            case DT_PLTRELSZ:
                pltrelsz = static_cast<size_t>(d->d_un.d_val);
                break;
            case DT_PLTREL:
                pltrel = static_cast<ElfW(Sxword)>(d->d_un.d_val);
                break;
            case DT_RELA:
                rela = resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr);
                break;
            case DT_RELASZ:
                relasz = static_cast<size_t>(d->d_un.d_val);
                break;
            case DT_REL:
                rel = resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr);
                break;
            case DT_RELSZ:
                relsz = static_cast<size_t>(d->d_un.d_val);
                break;
#ifdef DT_ANDROID_RELA
            case DT_ANDROID_RELA:
                androidRela = resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr);
                break;
#endif
#ifdef DT_ANDROID_RELASZ
            case DT_ANDROID_RELASZ:
                androidRelasz = static_cast<size_t>(d->d_un.d_val);
                break;
#endif
#ifdef DT_ANDROID_REL
            case DT_ANDROID_REL:
                androidRel = resolveDynPtr(info->dlpi_addr, d->d_un.d_ptr);
                break;
#endif
#ifdef DT_ANDROID_RELSZ
            case DT_ANDROID_RELSZ:
                androidRelsz = static_cast<size_t>(d->d_un.d_val);
                break;
#endif
            default:
                break;
        }
    }

    if (!strtab || !symtab) {
        return 0;
    }

    size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    if (pageSize == 0) pageSize = 4096;

    size_t modPatched = 0;
    if (jmprel && pltrelsz > 0) {
        if (pltrel == DT_RELA) {
            modPatched += scanRelocArray(
                    info, reinterpret_cast<const ElfW(Rela) *>(jmprel), pltrelsz, symtab, strtab, pageSize, singlePatch);
        } else if (pltrel == DT_REL) {
            modPatched += scanRelocArray(
                    info, reinterpret_cast<const ElfW(Rel) *>(jmprel), pltrelsz, symtab, strtab, pageSize, singlePatch);
        }
    }
    if (rela && relasz > 0) {
        modPatched += scanRelocArray(
                info, reinterpret_cast<const ElfW(Rela) *>(rela), relasz, symtab, strtab, pageSize, singlePatch);
    }
    if (rel && relsz > 0) {
        modPatched += scanRelocArray(
                info, reinterpret_cast<const ElfW(Rel) *>(rel), relsz, symtab, strtab, pageSize, singlePatch);
    }
    if (androidRela && androidRelasz > 0) {
        modPatched += scanAndroidPackedRelocs(
                info, reinterpret_cast<const uint8_t *>(androidRela), androidRelasz, symtab, strtab, pageSize, singlePatch);
    }
    if (androidRel && androidRelsz > 0) {
        modPatched += scanAndroidPackedRelocs(
                info, reinterpret_cast<const uint8_t *>(androidRel), androidRelsz, symtab, strtab, pageSize, singlePatch);
    }
    return modPatched;
}

int iterateModuleCallback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *totalPatched = reinterpret_cast<size_t *>(data);
    if (!info || shouldSkipModule(info->dlpi_name)) {
        return 0;
    }
    size_t modPatched = scanModuleRelocs(info, nullptr);
    if (modPatched > 0) {
        ALOGD("PltHook: patched %zu slots in %s", modPatched, info->dlpi_name ? info->dlpi_name : "<null>");
        *totalPatched += modPatched;
    }
    return 0;
}

struct TargetModuleCtx {
    const char *moduleBasename;
    SingleSymbolPatch patch;
    size_t patched;
};

int iterateSingleModuleCallback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *ctx = reinterpret_cast<TargetModuleCtx *>(data);
    if (!info || !ctx || strcmp(basenameOf(info->dlpi_name), ctx->moduleBasename) != 0) {
        return 0;
    }
    size_t modPatched = scanModuleRelocs(info, &ctx->patch);
    if (modPatched > 0) {
        ALOGD("PltHook: patched targeted %s in %s (%zu slots)",
              ctx->patch.symbol, info->dlpi_name ? info->dlpi_name : "<null>", modPatched);
        ctx->patched += modPatched;
    }
    return 0;
}

} // namespace

bool PltHook::registerHook(const char *libName, const char *symbol, void *replacement, void **origOut) {
    if (!libName || !symbol || !replacement || !origOut) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    void *handle = getLibHandleLocked(libName);
    if (!handle) {
        return false;
    }
    void *target = xdl_sym(handle, symbol, nullptr);
    if (!target) {
        target = xdl_dsym(handle, symbol, nullptr);
    }
    if (!target) {
        return false;
    }
    if (*origOut == nullptr) {
        *origOut = target;
    }
    g_symbol_replacements[symbol] = replacement;
    return true;
}

void PltHook::setRawDlIteratePhdr(int (*fn)(int (*)(struct dl_phdr_info *, size_t, void *), void *)) {
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    g_raw_dl_iterate_phdr = fn;
}

void *PltHook::findReplacement(const char *symbol) {
    if (!symbol) return nullptr;
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    auto it = g_symbol_replacements.find(symbol);
    return it != g_symbol_replacements.end() ? it->second : nullptr;
}

size_t PltHook::patchModuleSymbol(
        const char *moduleBasename,
        const char *symbol,
        void *replacement,
        void **origOut) {
    if (!moduleBasename || !symbol || !replacement) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    int (*iterFn)(int (*)(struct dl_phdr_info *, size_t, void *), void *) =
            g_raw_dl_iterate_phdr ? g_raw_dl_iterate_phdr : dl_iterate_phdr;
    if (!iterFn) {
        return 0;
    }
    TargetModuleCtx ctx{moduleBasename, {symbol, replacement, origOut}, 0};
    iterFn(iterateSingleModuleCallback, &ctx);
    return ctx.patched;
}

void PltHook::applyAll() {
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    if (g_symbol_replacements.empty()) {
        return;
    }
    int (*iterFn)(int (*)(struct dl_phdr_info *, size_t, void *), void *) =
            g_raw_dl_iterate_phdr ? g_raw_dl_iterate_phdr : dl_iterate_phdr;
    if (!iterFn) {
        return;
    }
    size_t patched = 0;
    iterFn(iterateModuleCallback, &patched);
    if (patched > 0) {
        ALOGD("PltHook: Patched %zu GOT slots", patched);
    }
}

std::vector<std::string> PltHook::listRegisteredSymbols() {
    std::lock_guard<std::mutex> lock(g_plt_mutex);
    std::vector<std::string> out;
    out.reserve(g_symbol_replacements.size());
    for (const auto &kv : g_symbol_replacements) {
        out.push_back(kv.first);
    }
    std::sort(out.begin(), out.end());
    return out;
}
