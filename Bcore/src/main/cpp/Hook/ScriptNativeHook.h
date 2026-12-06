#ifndef BLACKBOX_SCRIPT_NATIVE_HOOK_H
#define BLACKBOX_SCRIPT_NATIVE_HOOK_H

#include <cstdint>
#include <jni.h>
#include <string>

namespace ScriptNativeHook {

enum Action : int {
    ACTION_RETURN_VAL = 0,
    ACTION_NOP_VOID = 1,
    ACTION_LOG = 2,
    ACTION_CALL_AND_OVERRIDE = 3,
    ACTION_JS_CALLBACK = 4,
};

void setJavaVM(JavaVM *vm);

bool registerHook(const std::string &id,
                  const std::string &library,
                  const std::string &symbol,
                  int64_t offset,
                  int action,
                  int64_t returnValue,
                  bool captureBacktrace = false,
                  uint32_t readStrMask = 0);

bool registerDirectHook(const std::string &id,
                        void *address,
                        int action,
                        int64_t returnValue,
                        bool captureBacktrace = false,
                        uint32_t readStrMask = 0);

bool registerProbe(const std::string &id,
                   const std::string &library,
                   const std::string &symbol,
                   int64_t offset,
                   bool captureBacktrace = false,
                   uint32_t readStrMask = 0);

bool patchCode(const std::string &id,
               const std::string &library,
               int64_t offset,
               const std::string &hexBytes);

bool revertCodePatch(const std::string &id);
void clearCodePatches();

void configureSsl(bool tap, bool unpin);
void configureSslEx(bool tap, bool unpin, bool keylog, bool certs, const std::string &extraLibrariesCsv);
std::string getSslTraceJson(int limit, bool clear);
std::string getSslKeylogJson(int limit, bool clear);
std::string getSslCertsJson(int limit, bool clear);

void applyPending();
void clearAll();
std::string statusJson();
std::string getNativeTraceJson(int limit, bool clear);

std::string listLoadedLibrariesJson(const std::string &filter);
std::string queryLibrarySymbolsJson(const std::string &library, const std::string &filter, int limit);
std::string getMemoryMapsJson(const std::string &filter);
std::string scanMemoryJson(const std::string &filter,
                           const std::string &query,
                           const std::string &mode,
                           const std::string &prevAddrsCsv,
                           int limit);
std::string readMemoryJson(uintptr_t addr, size_t size);
bool writeMemoryHex(uintptr_t addr, const std::string &hexBytes, bool useCodePatch);

std::string resolvePointerChainJson(const std::string &library,
                                    const std::string &offsetsCsv,
                                    size_t readSize);
bool setMemoryFreeze(const std::string &id,
                     const std::string &library,
                     uintptr_t fixedAddr,
                     const std::string &offsetsCsv,
                     const std::string &valueType,
                     const std::string &valueStr);
bool removeMemoryFreeze(const std::string &id);
void clearMemoryFreezes();
std::string listMemoryFreezesJson();

void setDlopenListenersActive(bool active);
void notifyLibraryLoaded(const char *path);

uintptr_t allocMemory(size_t size);
bool freeMemory(uintptr_t addr);
int64_t callNativeFunction(uintptr_t addr,
                           int64_t a0, int64_t a1, int64_t a2,
                           int64_t a3, int64_t a4, int64_t a5);

bool registerPltHook(const std::string &id,
                     const std::string &library,
                     const std::string &symbol,
                     int action,
                     int64_t returnValue);
bool unregisterHook(const std::string &id);
void clearJsCallbackHooks();

} // namespace ScriptNativeHook

#endif // BLACKBOX_SCRIPT_NATIVE_HOOK_H
