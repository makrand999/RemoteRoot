#ifndef BLACKBOX_PLTHOOK_H
#define BLACKBOX_PLTHOOK_H

#include <stddef.h>
#include <string>
#include <vector>

struct dl_phdr_info;

class PltHook {
public:
    static bool registerHook(const char *libName, const char *symbol, void *replacement, void **origOut);
    static void setRawDlIteratePhdr(int (*fn)(int (*)(struct dl_phdr_info *, size_t, void *), void *));
    static void *findReplacement(const char *symbol);
    static size_t patchModuleSymbol(const char *moduleBasename, const char *symbol, void *replacement, void **origOut);
    static void applyAll();
    static std::vector<std::string> listRegisteredSymbols();
};

#endif
