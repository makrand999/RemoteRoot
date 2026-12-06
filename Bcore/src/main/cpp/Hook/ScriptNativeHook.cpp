#include "ScriptNativeHook.h"
#include "Log.h"
#include "PltHook.h"
#include "Utils/SafeThreadState.h"
#include "Dobby/dobby.h"
#include "xdl.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <elf.h>
#include <link.h>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unordered_set>
#include <unwind.h>
#include <utility>
#include <vector>

namespace ScriptNativeHook {
namespace {

constexpr size_t kMaxSlots = 64;
constexpr size_t kMaxProbes = 32;
constexpr size_t kMaxFreezeSlots = 32;
constexpr size_t kMaxTraceEvents = 128;
constexpr size_t kMaxSslEvents = 512;
constexpr size_t kMaxSslPayloadBytes = 8192;
constexpr size_t kMaxKeylogLines = 512;
constexpr size_t kMaxSslCerts = 128;
constexpr size_t kMaxSslLibSlots = 8;

struct MapRange {
    uintptr_t start = 0;
    uintptr_t end = 0;
    bool read = false;
    bool write = false;
    bool exec = false;
    std::string perms;
    std::string path;
};

struct TraceEvent {
    uint64_t seq = 0;
    int64_t tsMs = 0;
    std::string id;
    std::string kind;
    uintptr_t addr = 0;
    std::array<uintptr_t, 4> args{};
    uintptr_t ret = 0;
    std::vector<std::string> strArgs;
    std::vector<std::string> backtrace;
};

struct SslEvent {
    uint64_t seq = 0;
    int64_t tsMs = 0;
    std::string dir;
    std::string connId;
    std::string local;
    std::string peer;
    std::string host;
    int bytes = 0;
    std::string payloadB64;
    std::string preview;
};

struct SslCertEvent {
    uint64_t seq = 0;
    int64_t tsMs = 0;
    std::string connId;
    std::string peer;
    std::string host;
    std::string derB64;
};

struct SslLibSlot {
    bool used = false;
    std::string libPath;
    int (*origRead)(void *ssl, void *buf, int num) = nullptr;
    int (*origWrite)(void *ssl, const void *buf, int num) = nullptr;
    void *(*origCtxNew)(const void *method) = nullptr;
    void (*origCtxCustomVerify)(void *ctx, int mode, void *cb) = nullptr;
    void (*origSetCustomVerify)(void *ssl, int mode, void *cb) = nullptr;
    long (*origGetVerifyResult)(const void *ssl) = nullptr;
    int (*sslGetFd)(const void *ssl) = nullptr;
    const char *(*sslGetServername)(const void *ssl, int type) = nullptr;
    void (*sslCtxSetKeylogCallback)(void *ctx, void (*cb)(const void *ssl, const char *line)) = nullptr;
    void *(*sslGetPeerCert)(const void *ssl) = nullptr;
    int (*i2dX509)(void *x, unsigned char **out) = nullptr;
    void (*x509Free)(void *x) = nullptr;
};

struct Slot {
    bool active = false;
    bool installed = false;
    std::string id;
    std::string library;
    std::string symbol;
    int64_t offset = -1;
    int action = ACTION_RETURN_VAL;
    int64_t returnValue = 0;
    bool captureBacktrace = false;
    uint32_t readStrMask = 0;
    void *targetAddr = nullptr;
    void *origFn = nullptr;
    std::atomic<uint64_t> hits{0};
};

struct ProbeSlot {
    bool active = false;
    bool installed = false;
    std::string id;
    std::string library;
    std::string symbol;
    int64_t offset = -1;
    bool captureBacktrace = false;
    uint32_t readStrMask = 0;
    void *targetAddr = nullptr;
    std::atomic<uint64_t> hits{0};
};

struct CodePatchBackup {
    std::string id;
    void *addr = nullptr;
    std::vector<uint8_t> original;
};

struct FreezeSlot {
    bool active = false;
    std::string id;
    std::string library;
    uintptr_t fixedAddr = 0;
    std::vector<int64_t> offsets;
    std::string valueType;
    std::string valueStr;
    std::vector<uint8_t> bytes;
    uintptr_t lastResolvedAddr = 0;
    uint64_t writes = 0;
};

std::mutex g_mutex;
std::mutex g_trace_mutex;
std::mutex g_ssl_mutex;
std::mutex g_cb_mutex;
std::mutex g_freeze_mutex;
std::condition_variable g_freeze_cv;
bool g_freeze_thread_running = false;
std::thread g_freeze_thread;
std::array<FreezeSlot, kMaxFreezeSlots> g_freezes;
JavaVM *g_jvm = nullptr;
jclass g_cb_cls = nullptr;
jmethodID g_cb_enter_mid = nullptr;
jmethodID g_cb_leave_mid = nullptr;
std::array<Slot, kMaxSlots> g_slots;
std::array<ProbeSlot, kMaxProbes> g_probes;
std::vector<CodePatchBackup> g_patches;
std::deque<TraceEvent> g_trace;
std::deque<SslEvent> g_ssl_trace;
std::deque<std::string> g_keylog_lines;
std::unordered_set<std::string> g_keylog_seen;
std::deque<SslCertEvent> g_ssl_certs;
std::unordered_set<uintptr_t> g_cert_seen_ssl;
uint64_t g_trace_seq = 0;
uint64_t g_ssl_seq = 0;
uint64_t g_cert_seq = 0;

bool g_ssl_tap = false;
bool g_ssl_unpin = false;
bool g_ssl_keylog = false;
bool g_ssl_certs_enabled = false;
std::vector<std::string> g_ssl_extra_libs;
std::array<SslLibSlot, kMaxSslLibSlots> g_ssl_libs;

using GenericFn = uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);

int64_t nowMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

std::string jsonEscape(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7f) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

bool containsIgnoreCase(const std::string &haystack, const std::string &needle) {
    if (needle.empty()) return true;
    auto it = std::search(
            haystack.begin(), haystack.end(),
            needle.begin(), needle.end(),
            [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a))
                        == std::tolower(static_cast<unsigned char>(b));
            });
    return it != haystack.end();
}

const char *basenameOf(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

bool libraryMatches(const char *dlpiName, const std::string &target) {
    if (!dlpiName || !dlpiName[0]) return false;
    if (target == "*") return true;
    if (target == dlpiName) return true;
    const char *base = basenameOf(dlpiName);
    if (target == base) return true;
    return containsIgnoreCase(dlpiName, target);
}

std::vector<MapRange> parseProcMaps(const std::string &filter) {
    std::vector<MapRange> ranges;
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return ranges;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long s = 0, e = 0, off = 0;
        char perms[8] = {0};
        unsigned int devMaj = 0, devMin = 0;
        unsigned long long inode = 0;
        int pathPos = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n",
                   &s, &e, perms, &off, &devMaj, &devMin, &inode, &pathPos) >= 3) {
            std::string path;
            if (pathPos > 0 && line[pathPos] != '\0') {
                path = line + pathPos;
                while (!path.empty() && (path.back() == '\n' || path.back() == '\r' || path.back() == ' ')) {
                    path.pop_back();
                }
            }
            if (!filter.empty() && !containsIgnoreCase(path, filter)) continue;
            MapRange mr;
            mr.start = static_cast<uintptr_t>(s);
            mr.end = static_cast<uintptr_t>(e);
            mr.perms = perms;
            mr.read = perms[0] == 'r';
            mr.write = perms[1] == 'w';
            mr.exec = perms[2] == 'x';
            mr.path = std::move(path);
            ranges.push_back(std::move(mr));
        }
    }
    fclose(fp);
    return ranges;
}

bool isRangeAccessible(const std::vector<MapRange> &maps, uintptr_t addr, size_t size, bool needWrite) {
    if (addr == 0 || size == 0 || addr + size < addr) return false;
    uintptr_t end = addr + size;
    for (const auto &m : maps) {
        if (addr >= m.start && end <= m.end) {
            return m.read && (!needWrite || m.write);
        }
    }
    return false;
}

std::string safeReadCString(uintptr_t ptr, size_t maxLen) {
    if (ptr < 0x1000) return "";
    auto maps = parseProcMaps("");
    if (!isRangeAccessible(maps, ptr, 1, false)) return "";
    uintptr_t maxEnd = ptr;
    for (const auto &m : maps) {
        if (ptr >= m.start && ptr < m.end && m.read) {
            maxEnd = m.end;
            break;
        }
    }
    size_t avail = std::min(maxLen, static_cast<size_t>(maxEnd - ptr));
    const char *p = reinterpret_cast<const char *>(ptr);
    std::string out;
    out.reserve(avail);
    for (size_t i = 0; i < avail; ++i) {
        char c = p[i];
        if (c == '\0') break;
        out.push_back(c);
    }
    return out;
}

struct UnwindState {
    std::vector<uintptr_t> frames;
    size_t maxFrames = 8;
};

_Unwind_Reason_Code unwindCallback(struct _Unwind_Context *ctx, void *arg) {
    auto *state = static_cast<UnwindState *>(arg);
    uintptr_t pc = _Unwind_GetIP(ctx);
    if (pc != 0) {
        state->frames.push_back(pc);
        if (state->frames.size() >= state->maxFrames) {
            return _URC_END_OF_STACK;
        }
    }
    return _URC_NO_REASON;
}

std::vector<std::string> captureNativeBacktrace() {
    UnwindState st;
    _Unwind_Backtrace(unwindCallback, &st);
    std::vector<std::string> out;
    void *cache = nullptr;
    for (size_t i = 1; i < st.frames.size(); ++i) {
        xdl_info_t info{};
        void *addr = reinterpret_cast<void *>(st.frames[i]);
        char buf[256];
        if (xdl_addr(addr, &info, &cache) != 0 && info.dli_fname) {
            uintptr_t rel = st.frames[i] - reinterpret_cast<uintptr_t>(info.dli_fbase);
            const char *base = basenameOf(info.dli_fname);
            if (info.dli_sname) {
                snprintf(buf, sizeof(buf), "%s+0x%llx (%s)",
                         base, static_cast<unsigned long long>(rel), info.dli_sname);
            } else {
                snprintf(buf, sizeof(buf), "%s+0x%llx",
                         base, static_cast<unsigned long long>(rel));
            }
        } else {
            snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(st.frames[i]));
        }
        out.emplace_back(buf);
    }
    xdl_addr_clean(&cache);
    return out;
}

void pushTraceEvent(TraceEvent ev) {
    std::lock_guard<std::mutex> lock(g_trace_mutex);
    ev.seq = ++g_trace_seq;
    ev.tsMs = nowMs();
    if (g_trace.size() >= kMaxTraceEvents) g_trace.pop_front();
    g_trace.push_back(std::move(ev));
}

std::string base64Encode(const uint8_t *data, size_t len) {
    static constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!data || len == 0) return "";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kB64[(v >> 18) & 0x3f]);
        out.push_back(kB64[(v >> 12) & 0x3f]);
        out.push_back((i + 1 < len) ? kB64[(v >> 6) & 0x3f] : '=');
        out.push_back((i + 2 < len) ? kB64[v & 0x3f] : '=');
    }
    return out;
}

std::string formatSockAddr(const struct sockaddr_storage &ss) {
    char ipBuf[INET6_ADDRSTRLEN] = {0};
    if (ss.ss_family == AF_INET) {
        const auto *in = reinterpret_cast<const struct sockaddr_in *>(&ss);
        if (!inet_ntop(AF_INET, &in->sin_addr, ipBuf, sizeof(ipBuf))) return "";
        return std::string(ipBuf) + ":" + std::to_string(ntohs(in->sin_port));
    }
    if (ss.ss_family == AF_INET6) {
        const auto *in6 = reinterpret_cast<const struct sockaddr_in6 *>(&ss);
        if (!inet_ntop(AF_INET6, &in6->sin6_addr, ipBuf, sizeof(ipBuf))) return "";
        std::string ip(ipBuf);
        if (ip.rfind("::ffff:", 0) == 0) {
            return ip.substr(7) + ":" + std::to_string(ntohs(in6->sin6_port));
        }
        return "[" + ip + "]:" + std::to_string(ntohs(in6->sin6_port));
    }
    return "";
}

void resolveSslEndpoints(const SslLibSlot &slot, void *ssl, std::string &localOut, std::string &peerOut, std::string &hostOut) {
    if (ssl && slot.sslGetFd) {
        int fd = slot.sslGetFd(ssl);
        if (fd >= 0) {
            struct sockaddr_storage ss{};
            socklen_t len = sizeof(ss);
            if (getsockname(fd, reinterpret_cast<struct sockaddr *>(&ss), &len) == 0) {
                localOut = formatSockAddr(ss);
            }
            len = sizeof(ss);
            if (getpeername(fd, reinterpret_cast<struct sockaddr *>(&ss), &len) == 0) {
                peerOut = formatSockAddr(ss);
            }
        }
    }
    if (ssl && slot.sslGetServername) {
        const char *sni = slot.sslGetServername(ssl, 0 /* TLSEXT_NAMETYPE_host_name */);
        if (sni && sni[0]) hostOut = sni;
    }
}

void nativeKeylogCallback(const void *, const char *line) {
    if (!g_ssl_keylog || !line || !line[0]) return;
    std::string entry(line);
    while (!entry.empty() && (entry.back() == '\r' || entry.back() == '\n')) entry.pop_back();
    if (entry.empty()) return;
    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    if (!g_keylog_seen.insert(entry).second) return;
    if (g_keylog_lines.size() >= kMaxKeylogLines) {
        g_keylog_seen.erase(g_keylog_lines.front());
        g_keylog_lines.pop_front();
    }
    g_keylog_lines.push_back(std::move(entry));
}

void maybeCapturePeerCert(const SslLibSlot &slot, void *ssl, const std::string &connId,
                          const std::string &peer, const std::string &host) {
    if (!g_ssl_certs_enabled || !ssl || !slot.sslGetPeerCert || !slot.i2dX509) return;
    uintptr_t key = reinterpret_cast<uintptr_t>(ssl);
    {
        std::lock_guard<std::mutex> lock(g_ssl_mutex);
        if (g_cert_seen_ssl.count(key)) return;
    }
    void *cert = slot.sslGetPeerCert(ssl);
    if (!cert) return;
    unsigned char *der = nullptr;
    int derLen = slot.i2dX509(cert, &der);
    if (slot.x509Free) slot.x509Free(cert);
    if (derLen <= 0 || !der) return;
    std::string derB64 = base64Encode(der, static_cast<size_t>(derLen));
    free(der);
    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    if (g_cert_seen_ssl.size() >= 1024) g_cert_seen_ssl.clear();
    g_cert_seen_ssl.insert(key);
    SslCertEvent cev;
    cev.seq = ++g_cert_seq;
    cev.tsMs = nowMs();
    cev.connId = connId;
    cev.peer = peer;
    cev.host = host;
    cev.derB64 = std::move(derB64);
    if (g_ssl_certs.size() >= kMaxSslCerts) g_ssl_certs.pop_front();
    g_ssl_certs.push_back(std::move(cev));
}

void pushSslEvent(const SslLibSlot &slot, void *ssl, const char *dir, const void *buf, int len) {
    if (!buf || len <= 0) return;
    char connBuf[32];
    snprintf(connBuf, sizeof(connBuf), "0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(ssl)));
    std::string connId(connBuf);
    std::string local, peer, host;
    resolveSslEndpoints(slot, ssl, local, peer, host);
    maybeCapturePeerCert(slot, ssl, connId, peer, host);

    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    SslEvent ev;
    ev.seq = ++g_ssl_seq;
    ev.tsMs = nowMs();
    ev.dir = dir;
    ev.connId = std::move(connId);
    ev.local = std::move(local);
    ev.peer = std::move(peer);
    ev.host = std::move(host);
    ev.bytes = len;
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t b64Len = std::min(static_cast<size_t>(len), kMaxSslPayloadBytes);
    ev.payloadB64 = base64Encode(p, b64Len);
    int previewLen = std::min(len, 1024);
    ev.preview.reserve(static_cast<size_t>(previewLen));
    for (int i = 0; i < previewLen; ++i) {
        unsigned char c = p[i];
        ev.preview.push_back((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t'
                             ? static_cast<char>(c) : '.');
    }
    if (g_ssl_trace.size() >= kMaxSslEvents) g_ssl_trace.pop_front();
    g_ssl_trace.push_back(std::move(ev));
}

bool ensureCallbackBridge(JNIEnv *env) {
    std::lock_guard<std::mutex> lock(g_cb_mutex);
    if (g_cb_cls && g_cb_enter_mid && g_cb_leave_mid) return true;
    if (!env) return false;
    jclass local = env->FindClass("top/niunaijun/blackbox/bridge/scripts/GuestNativeCallbackBridge");
    if (!local) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }
    g_cb_cls = reinterpret_cast<jclass>(env->NewGlobalRef(local));
    g_cb_enter_mid = env->GetStaticMethodID(local, "onNativeEnter", "(Ljava/lang/String;[J)Z");
    g_cb_leave_mid = env->GetStaticMethodID(local, "onNativeLeave", "(Ljava/lang/String;J[J)J");
    env->DeleteLocalRef(local);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    return g_cb_cls && g_cb_enter_mid && g_cb_leave_mid;
}

template <size_t Index>
uintptr_t trampoline(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) {
    Slot &slot = g_slots[Index];
    uint64_t hit = slot.hits.fetch_add(1, std::memory_order_relaxed) + 1;

    uintptr_t res = 0;
    SafeThreadSlot *tSlotCheck = SafeThreadState::findCurrent();
    bool inJsCb = (tSlotCheck != nullptr && tSlotCheck->flags.inJsNativeCb != 0);
    if (slot.action == ACTION_JS_CALLBACK && !inJsCb && g_jvm != nullptr) {
        JNIEnv *env = nullptr;
        bool needDetach = false;
        jint envRes = g_jvm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
        if (envRes == JNI_EDETACHED) {
            if (g_jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
                needDetach = true;
            } else {
                env = nullptr;
            }
        }
        if (env != nullptr && ensureCallbackBridge(env)) {
            SafeThreadState::ScopedSlot slotGuard;
            SafeThreadSlot *tSlot = slotGuard.get();
            if (tSlot) tSlot->flags.inJsNativeCb = 1;
            jstring idStr = env->NewStringUTF(slot.id.c_str());
            jlongArray ioArgs = env->NewLongArray(8);
            jlong buf[8] = {
                    static_cast<jlong>(a0),
                    static_cast<jlong>(a1),
                    static_cast<jlong>(a2),
                    static_cast<jlong>(a3),
                    static_cast<jlong>(a4),
                    static_cast<jlong>(a5),
                    0,
                    0
            };
            jboolean callLeave = JNI_FALSE;
            if (idStr && ioArgs) {
                env->SetLongArrayRegion(ioArgs, 0, 8, buf);
                callLeave = env->CallStaticBooleanMethod(g_cb_cls, g_cb_enter_mid, idStr, ioArgs);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                } else {
                    env->GetLongArrayRegion(ioArgs, 0, 8, buf);
                }
            }
            if (buf[6] != 0) {
                res = static_cast<uintptr_t>(buf[7]);
            } else {
                auto orig = reinterpret_cast<GenericFn>(slot.origFn);
                res = orig ? orig(
                        static_cast<uintptr_t>(buf[0]),
                        static_cast<uintptr_t>(buf[1]),
                        static_cast<uintptr_t>(buf[2]),
                        static_cast<uintptr_t>(buf[3]),
                        static_cast<uintptr_t>(buf[4]),
                        static_cast<uintptr_t>(buf[5])) : 0;
            }
            if (callLeave == JNI_TRUE && idStr && ioArgs) {
                jlong newRet = env->CallStaticLongMethod(g_cb_cls, g_cb_leave_mid, idStr, static_cast<jlong>(res), ioArgs);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                } else {
                    res = static_cast<uintptr_t>(newRet);
                }
            }
            if (ioArgs) env->DeleteLocalRef(ioArgs);
            if (idStr) env->DeleteLocalRef(idStr);
            if (tSlot) tSlot->flags.inJsNativeCb = 0;
            if (needDetach) g_jvm->DetachCurrentThread();
            return res;
        }
        if (needDetach) g_jvm->DetachCurrentThread();
        auto orig = reinterpret_cast<GenericFn>(slot.origFn);
        return orig ? orig(a0, a1, a2, a3, a4, a5) : 0;
    }

    if (slot.action == ACTION_RETURN_VAL) {
        res = static_cast<uintptr_t>(slot.returnValue);
    } else if (slot.action == ACTION_NOP_VOID) {
        res = 0;
    } else {
        auto orig = reinterpret_cast<GenericFn>(slot.origFn);
        res = orig ? orig(a0, a1, a2, a3, a4, a5) : 0;
        if (slot.action == ACTION_CALL_AND_OVERRIDE) {
            res = static_cast<uintptr_t>(slot.returnValue);
        }
    }

    if (hit <= 256 && (slot.action == ACTION_LOG || slot.captureBacktrace || slot.readStrMask != 0)) {
        TraceEvent ev;
        ev.id = slot.id;
        ev.kind = "hook";
        ev.addr = reinterpret_cast<uintptr_t>(slot.targetAddr);
        ev.args = {a0, a1, a2, a3};
        ev.ret = res;
        if (slot.readStrMask != 0) {
            for (int idx = 0; idx < 4; ++idx) {
                if ((slot.readStrMask & (1U << idx)) != 0) {
                    ev.strArgs.push_back(safeReadCString(ev.args[idx], 128));
                }
            }
        }
        if (slot.captureBacktrace) {
            ev.backtrace = captureNativeBacktrace();
        }
        pushTraceEvent(std::move(ev));
    }
    return res;
}

template <size_t Index>
void probeCallback(RegisterContext *ctx, const HookEntryInfo *info) {
    ProbeSlot &probe = g_probes[Index];
    uint64_t hit = probe.hits.fetch_add(1, std::memory_order_relaxed) + 1;
    if (hit > 256) return;
    TraceEvent ev;
    ev.id = probe.id;
    ev.kind = "probe";
    ev.addr = info ? reinterpret_cast<uintptr_t>(info->instruction_address) : 0;
#if defined(__aarch64__)
    if (ctx) {
        ev.args = {static_cast<uintptr_t>(ctx->general.x[0]),
                   static_cast<uintptr_t>(ctx->general.x[1]),
                   static_cast<uintptr_t>(ctx->general.x[2]),
                   static_cast<uintptr_t>(ctx->general.x[3])};
    }
#elif defined(__arm__)
    if (ctx) {
        ev.args = {static_cast<uintptr_t>(ctx->general.r[0]),
                   static_cast<uintptr_t>(ctx->general.r[1]),
                   static_cast<uintptr_t>(ctx->general.r[2]),
                   static_cast<uintptr_t>(ctx->general.r[3])};
    }
#endif
    if (probe.readStrMask != 0) {
        for (int idx = 0; idx < 4; ++idx) {
            if ((probe.readStrMask & (1U << idx)) != 0) {
                ev.strArgs.push_back(safeReadCString(ev.args[idx], 128));
            }
        }
    }
    if (probe.captureBacktrace) {
        ev.backtrace = captureNativeBacktrace();
    }
    pushTraceEvent(std::move(ev));
}

template <size_t... Is>
std::array<void *, sizeof...(Is)> makeTrampolines(std::index_sequence<Is...>) {
    return {reinterpret_cast<void *>(&trampoline<Is>)...};
}

template <size_t... Is>
std::array<DBICallTy, sizeof...(Is)> makeProbes(std::index_sequence<Is...>) {
    return {&probeCallback<Is>...};
}

const std::array<void *, kMaxSlots> kTrampolines = makeTrampolines(std::make_index_sequence<kMaxSlots>{});
const std::array<DBICallTy, kMaxProbes> kProbeFns = makeProbes(std::make_index_sequence<kMaxProbes>{});

int alwaysVerifyOk(void *, void *) {
    return 0; // ssl_verify_ok
}

template <size_t I>
int hookSslReadSlot(void *ssl, void *buf, int num) {
    auto &slot = g_ssl_libs[I];
    int n = slot.origRead ? slot.origRead(ssl, buf, num) : -1;
    if ((g_ssl_tap || g_ssl_certs_enabled) && n > 0) {
        if (g_ssl_tap) {
            pushSslEvent(slot, ssl, "read", buf, n);
        } else {
            char connBuf[32];
            snprintf(connBuf, sizeof(connBuf), "0x%llx",
                     static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(ssl)));
            std::string local, peer, host;
            resolveSslEndpoints(slot, ssl, local, peer, host);
            maybeCapturePeerCert(slot, ssl, connBuf, peer, host);
        }
    }
    return n;
}

template <size_t I>
int hookSslWriteSlot(void *ssl, const void *buf, int num) {
    auto &slot = g_ssl_libs[I];
    if (g_ssl_tap && num > 0) {
        pushSslEvent(slot, ssl, "write", buf, num);
    }
    return slot.origWrite ? slot.origWrite(ssl, buf, num) : -1;
}

template <size_t I>
void *hookSslCtxNewSlot(const void *method) {
    auto &slot = g_ssl_libs[I];
    void *ctx = slot.origCtxNew ? slot.origCtxNew(method) : nullptr;
    if (ctx && g_ssl_keylog && slot.sslCtxSetKeylogCallback) {
        slot.sslCtxSetKeylogCallback(ctx, &nativeKeylogCallback);
    }
    return ctx;
}

template <size_t I>
void hookSslCtxCustomVerifySlot(void *ctx, int mode, void *cb) {
    auto &slot = g_ssl_libs[I];
    if (slot.origCtxCustomVerify) {
        slot.origCtxCustomVerify(ctx, g_ssl_unpin ? 0 : mode,
                                 g_ssl_unpin ? reinterpret_cast<void *>(&alwaysVerifyOk) : cb);
    }
}

template <size_t I>
void hookSslSetCustomVerifySlot(void *ssl, int mode, void *cb) {
    auto &slot = g_ssl_libs[I];
    if (slot.origSetCustomVerify) {
        slot.origSetCustomVerify(ssl, g_ssl_unpin ? 0 : mode,
                                 g_ssl_unpin ? reinterpret_cast<void *>(&alwaysVerifyOk) : cb);
    }
}

template <size_t I>
long hookSslGetVerifyResultSlot(const void *ssl) {
    auto &slot = g_ssl_libs[I];
    if (g_ssl_unpin) return 0; // X509_V_OK
    return slot.origGetVerifyResult ? slot.origGetVerifyResult(ssl) : 0;
}

struct SslTrampolineTable {
    int (*readFn)(void *, void *, int);
    int (*writeFn)(void *, const void *, int);
    void *(*ctxNewFn)(const void *);
    void (*ctxVerifyFn)(void *, int, void *);
    void (*setVerifyFn)(void *, int, void *);
    long (*getVerifyFn)(const void *);
};

template <size_t... Is>
constexpr std::array<SslTrampolineTable, sizeof...(Is)> makeSslTables(std::index_sequence<Is...>) {
    return {{SslTrampolineTable{
            &hookSslReadSlot<Is>, &hookSslWriteSlot<Is>, &hookSslCtxNewSlot<Is>,
            &hookSslCtxCustomVerifySlot<Is>, &hookSslSetCustomVerifySlot<Is>,
            &hookSslGetVerifyResultSlot<Is>}...}};
}

const std::array<SslTrampolineTable, kMaxSslLibSlots> kSslTables =
        makeSslTables(std::make_index_sequence<kMaxSslLibSlots>{});

struct LoadedLib {
    std::string name;
    std::string path;
    uintptr_t baseAddr = 0;
    size_t memSize = 0;
    const ElfW(Phdr) *phdr = nullptr;
    ElfW(Half) phnum = 0;
};

int collectLibCallback(struct dl_phdr_info *info, size_t, void *data) {
    if (!info || !info->dlpi_name || !info->dlpi_name[0]) return 0;
    auto *list = static_cast<std::vector<LoadedLib> *>(data);
    LoadedLib lib;
    lib.path = info->dlpi_name;
    lib.name = basenameOf(info->dlpi_name);
    lib.baseAddr = static_cast<uintptr_t>(info->dlpi_addr);
    lib.phdr = info->dlpi_phdr;
    lib.phnum = info->dlpi_phnum;
    uintptr_t maxEnd = 0;
    if (info->dlpi_phdr) {
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
            const ElfW(Phdr) &ph = info->dlpi_phdr[i];
            if (ph.p_type == PT_LOAD) {
                uintptr_t end = static_cast<uintptr_t>(ph.p_vaddr + ph.p_memsz);
                if (end > maxEnd) maxEnd = end;
            }
        }
    }
    lib.memSize = maxEnd;
    list->push_back(std::move(lib));
    return 0;
}

std::vector<LoadedLib> enumerateLoadedLibraries() {
    std::vector<LoadedLib> libs;
    xdl_iterate_phdr(collectLibCallback, &libs, XDL_FULL_PATHNAME);
    return libs;
}

void *resolveTargetAddress(const std::vector<LoadedLib> &libs,
                           const std::string &library,
                           const std::string &symbol,
                           int64_t offset) {
    if (library == "*" && offset >= 0 && symbol.empty()) {
        return reinterpret_cast<void *>(static_cast<uintptr_t>(offset));
    }
    const LoadedLib *matched = nullptr;
    for (const auto &lib : libs) {
        if (libraryMatches(lib.path.c_str(), library)) {
            matched = &lib;
            break;
        }
    }
    if (!matched) return nullptr;

    if (!symbol.empty()) {
        void *handle = xdl_open(matched->path.c_str(), XDL_DEFAULT);
        void *target = nullptr;
        if (handle) {
            target = xdl_sym(handle, symbol.c_str(), nullptr);
            if (!target) target = xdl_dsym(handle, symbol.c_str(), nullptr);
            xdl_close(handle);
        }
        return target;
    }
    if (offset >= 0) {
        return reinterpret_cast<void *>(matched->baseAddr + static_cast<uintptr_t>(offset));
    }
    return nullptr;
}

void tryInstallSlotLocked(size_t idx, const std::vector<LoadedLib> &libs) {
    Slot &slot = g_slots[idx];
    if (!slot.active || slot.installed) return;
    void *target = resolveTargetAddress(libs, slot.library, slot.symbol, slot.offset);
    if (!target) return;
    void *orig = nullptr;
    if (DobbyHook(target, kTrampolines[idx], &orig) == RS_SUCCESS) {
        slot.targetAddr = target;
        slot.origFn = orig;
        slot.installed = true;
        ALOGD("ScriptNativeHook installed [%s] at %p", slot.id.c_str(), target);
    }
}

void tryInstallProbeLocked(size_t idx, const std::vector<LoadedLib> &libs) {
    ProbeSlot &probe = g_probes[idx];
    if (!probe.active || probe.installed) return;
    void *target = resolveTargetAddress(libs, probe.library, probe.symbol, probe.offset);
    if (!target) return;
    if (DobbyInstrument(target, kProbeFns[idx]) == RS_SUCCESS) {
        probe.targetAddr = target;
        probe.installed = true;
        ALOGD("ScriptNativeHook probe installed [%s] at %p", probe.id.c_str(), target);
    }
}

bool matchesSslLibrary(const LoadedLib &lib) {
    if (lib.name.find("ssl") != std::string::npos
            || lib.name.find("boringssl") != std::string::npos
            || lib.name.find("flutter") != std::string::npos
            || lib.name.find("cronet") != std::string::npos) {
        return true;
    }
    for (const auto &extra : g_ssl_extra_libs) {
        if (!extra.empty() && (lib.name.find(extra) != std::string::npos || lib.path.find(extra) != std::string::npos)) {
            return true;
        }
    }
    return false;
}

void tryInstallSslLocked(const std::vector<LoadedLib> &libs) {
    if (!g_ssl_tap && !g_ssl_unpin && !g_ssl_keylog && !g_ssl_certs_enabled) return;
    for (const auto &lib : libs) {
        if (!matchesSslLibrary(lib)) continue;

        size_t slotIdx = kMaxSslLibSlots;
        bool alreadyHooked = false;
        for (size_t i = 0; i < kMaxSslLibSlots; ++i) {
            if (g_ssl_libs[i].used && g_ssl_libs[i].libPath == lib.path) {
                alreadyHooked = true;
                break;
            }
            if (!g_ssl_libs[i].used && slotIdx == kMaxSslLibSlots) {
                slotIdx = i;
            }
        }
        if (alreadyHooked || slotIdx == kMaxSslLibSlots) continue;

        void *handle = xdl_open(lib.path.c_str(), XDL_DEFAULT);
        if (!handle) continue;
        void *pRead = xdl_sym(handle, "SSL_read", nullptr);
        void *pWrite = xdl_sym(handle, "SSL_write", nullptr);
        void *pCtxNew = xdl_sym(handle, "SSL_CTX_new", nullptr);
        void *pCtxVerify = xdl_sym(handle, "SSL_CTX_set_custom_verify", nullptr);
        void *pSetVerify = xdl_sym(handle, "SSL_set_custom_verify", nullptr);
        void *pGetVerify = xdl_sym(handle, "SSL_get_verify_result", nullptr);
        void *pGetFd = xdl_sym(handle, "SSL_get_fd", nullptr);
        void *pGetSni = xdl_sym(handle, "SSL_get_servername", nullptr);
        void *pKeylogCb = xdl_sym(handle, "SSL_CTX_set_keylog_callback", nullptr);
        void *pPeerCert = xdl_sym(handle, "SSL_get1_peer_certificate", nullptr);
        if (!pPeerCert) pPeerCert = xdl_sym(handle, "SSL_get_peer_certificate", nullptr);
        void *pI2dX509 = xdl_sym(handle, "i2d_X509", nullptr);
        void *pX509Free = xdl_sym(handle, "X509_free", nullptr);
        xdl_close(handle);

        auto &slot = g_ssl_libs[slotIdx];
        const auto &tbl = kSslTables[slotIdx];
        slot.sslGetFd = reinterpret_cast<int (*)(const void *)>(pGetFd);
        slot.sslGetServername = reinterpret_cast<const char *(*)(const void *, int)>(pGetSni);
        slot.sslCtxSetKeylogCallback = reinterpret_cast<void (*)(void *, void (*)(const void *, const char *))>(pKeylogCb);
        slot.sslGetPeerCert = reinterpret_cast<void *(*)(const void *)>(pPeerCert);
        slot.i2dX509 = reinterpret_cast<int (*)(void *, unsigned char **)>(pI2dX509);
        slot.x509Free = reinterpret_cast<void (*)(void *)>(pX509Free);

        bool any = false;
        if (pRead) {
            any |= (DobbyHook(pRead, reinterpret_cast<void *>(tbl.readFn),
                              reinterpret_cast<void **>(&slot.origRead)) == RS_SUCCESS);
        }
        if (pWrite) {
            any |= (DobbyHook(pWrite, reinterpret_cast<void *>(tbl.writeFn),
                              reinterpret_cast<void **>(&slot.origWrite)) == RS_SUCCESS);
        }
        if (pCtxNew && pKeylogCb) {
            any |= (DobbyHook(pCtxNew, reinterpret_cast<void *>(tbl.ctxNewFn),
                              reinterpret_cast<void **>(&slot.origCtxNew)) == RS_SUCCESS);
        }
        if (pCtxVerify) {
            any |= (DobbyHook(pCtxVerify, reinterpret_cast<void *>(tbl.ctxVerifyFn),
                              reinterpret_cast<void **>(&slot.origCtxCustomVerify)) == RS_SUCCESS);
        }
        if (pSetVerify) {
            any |= (DobbyHook(pSetVerify, reinterpret_cast<void *>(tbl.setVerifyFn),
                              reinterpret_cast<void **>(&slot.origSetCustomVerify)) == RS_SUCCESS);
        }
        if (pGetVerify) {
            any |= (DobbyHook(pGetVerify, reinterpret_cast<void *>(tbl.getVerifyFn),
                              reinterpret_cast<void **>(&slot.origGetVerifyResult)) == RS_SUCCESS);
        }
        if (any) {
            slot.used = true;
            slot.libPath = lib.path;
            ALOGD("ScriptNativeHook SSL hooks installed in %s (slot %zu, keylog=%d, certs=%d)",
                  lib.name.c_str(), slotIdx, pKeylogCb ? 1 : 0, (pPeerCert && pI2dX509) ? 1 : 0);
        }
    }
}

bool parseHexBytes(const std::string &hex, std::vector<uint8_t> &out) {
    out.clear();
    std::string cleaned;
    cleaned.reserve(hex.size());
    for (char c : hex) {
        if (!std::isspace(static_cast<unsigned char>(c))) cleaned.push_back(c);
    }
    if (cleaned.empty() || (cleaned.size() % 2) != 0) return false;
    for (size_t i = 0; i < cleaned.size(); i += 2) {
        if (!std::isxdigit(static_cast<unsigned char>(cleaned[i]))
                || !std::isxdigit(static_cast<unsigned char>(cleaned[i + 1]))) {
            return false;
        }
        char pair[3] = {cleaned[i], cleaned[i + 1], '\0'};
        out.push_back(static_cast<uint8_t>(strtoul(pair, nullptr, 16)));
    }
    return true;
}

bool parseAobPattern(const std::string &pattern, std::vector<uint8_t> &bytes, std::vector<uint8_t> &mask) {
    bytes.clear();
    mask.clear();
    std::istringstream iss(pattern);
    std::string tok;
    while (iss >> tok) {
        if (tok == "?" || tok == "??") {
            bytes.push_back(0);
            mask.push_back(0);
        } else if (tok.size() == 2
                   && std::isxdigit(static_cast<unsigned char>(tok[0]))
                   && std::isxdigit(static_cast<unsigned char>(tok[1]))) {
            bytes.push_back(static_cast<uint8_t>(strtoul(tok.c_str(), nullptr, 16)));
            mask.push_back(1);
        } else {
            return false;
        }
    }
    return !bytes.empty();
}

uint32_t countSymbolsFromHash(const ElfW(Dyn) *dyn, uintptr_t bias) {
    const uint32_t *elfHash = nullptr;
    const uint32_t *gnuHash = nullptr;
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_HASH) {
            elfHash = reinterpret_cast<const uint32_t *>(bias + d->d_un.d_ptr);
        } else if (d->d_tag == DT_GNU_HASH) {
            gnuHash = reinterpret_cast<const uint32_t *>(bias + d->d_un.d_ptr);
        }
    }
    if (elfHash) return elfHash[1];
    if (gnuHash) {
        uint32_t nbuckets = gnuHash[0];
        uint32_t symoffset = gnuHash[1];
        uint32_t bloomSize = gnuHash[2];
        const ElfW(Addr) *bloom = reinterpret_cast<const ElfW(Addr) *>(gnuHash + 4);
        const uint32_t *buckets = reinterpret_cast<const uint32_t *>(bloom + bloomSize);
        const uint32_t *chains = buckets + nbuckets;
        uint32_t maxIdx = symoffset;
        for (uint32_t i = 0; i < nbuckets; ++i) {
            if (buckets[i] >= maxIdx) maxIdx = buckets[i];
        }
        if (maxIdx >= symoffset) {
            while ((chains[maxIdx - symoffset] & 1U) == 0) ++maxIdx;
            return maxIdx + 1;
        }
        return symoffset;
    }
    return 0;
}

} // namespace

void setJavaVM(JavaVM *vm) {
    g_jvm = vm;
}

bool registerHook(const std::string &id,
                  const std::string &library,
                  const std::string &symbol,
                  int64_t offset,
                  int action,
                  int64_t returnValue,
                  bool captureBacktrace,
                  uint32_t readStrMask) {
    std::lock_guard<std::mutex> lock(g_mutex);
    int freeIdx = -1;
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (g_slots[i].active && g_slots[i].id == id) {
            if (g_slots[i].installed) {
                g_slots[i].action = action;
                g_slots[i].returnValue = returnValue;
                g_slots[i].captureBacktrace = captureBacktrace;
                g_slots[i].readStrMask = readStrMask;
                return true;
            }
            freeIdx = static_cast<int>(i);
            break;
        }
        if (!g_slots[i].active && freeIdx < 0) {
            freeIdx = static_cast<int>(i);
        }
    }
    if (freeIdx < 0) return false;

    Slot &slot = g_slots[static_cast<size_t>(freeIdx)];
    slot.active = true;
    slot.installed = false;
    slot.id = id;
    slot.library = library;
    slot.symbol = symbol;
    slot.offset = offset;
    slot.action = action;
    slot.returnValue = returnValue;
    slot.captureBacktrace = captureBacktrace;
    slot.readStrMask = readStrMask;
    slot.targetAddr = nullptr;
    slot.origFn = nullptr;
    slot.hits.store(0, std::memory_order_relaxed);

    auto libs = enumerateLoadedLibraries();
    tryInstallSlotLocked(static_cast<size_t>(freeIdx), libs);
    return true;
}

bool registerDirectHook(const std::string &id,
                        void *address,
                        int action,
                        int64_t returnValue,
                        bool captureBacktrace,
                        uint32_t readStrMask) {
    if (!address) return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    int freeIdx = -1;
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (g_slots[i].active && g_slots[i].id == id) {
            if (g_slots[i].installed) {
                g_slots[i].action = action;
                g_slots[i].returnValue = returnValue;
                g_slots[i].captureBacktrace = captureBacktrace;
                g_slots[i].readStrMask = readStrMask;
                return true;
            }
            freeIdx = static_cast<int>(i);
            break;
        }
        if (!g_slots[i].active && freeIdx < 0) freeIdx = static_cast<int>(i);
    }
    if (freeIdx < 0) return false;

    Slot &slot = g_slots[static_cast<size_t>(freeIdx)];
    slot.active = true;
    slot.installed = false;
    slot.id = id;
    slot.library = "*";
    slot.symbol = "";
    slot.offset = reinterpret_cast<int64_t>(address);
    slot.action = action;
    slot.returnValue = returnValue;
    slot.captureBacktrace = captureBacktrace;
    slot.readStrMask = readStrMask;
    slot.hits.store(0, std::memory_order_relaxed);

    void *orig = nullptr;
    if (DobbyHook(address, kTrampolines[static_cast<size_t>(freeIdx)], &orig) == RS_SUCCESS) {
        slot.targetAddr = address;
        slot.origFn = orig;
        slot.installed = true;
        return true;
    }
    slot.active = false;
    return false;
}

bool registerProbe(const std::string &id,
                   const std::string &library,
                   const std::string &symbol,
                   int64_t offset,
                   bool captureBacktrace,
                   uint32_t readStrMask) {
    std::lock_guard<std::mutex> lock(g_mutex);
    int freeIdx = -1;
    for (size_t i = 0; i < kMaxProbes; ++i) {
        if (g_probes[i].active && g_probes[i].id == id) {
            g_probes[i].captureBacktrace = captureBacktrace;
            g_probes[i].readStrMask = readStrMask;
            if (g_probes[i].installed) return true;
            freeIdx = static_cast<int>(i);
            break;
        }
        if (!g_probes[i].active && freeIdx < 0) freeIdx = static_cast<int>(i);
    }
    if (freeIdx < 0) return false;

    ProbeSlot &probe = g_probes[static_cast<size_t>(freeIdx)];
    probe.active = true;
    probe.installed = false;
    probe.id = id;
    probe.library = library;
    probe.symbol = symbol;
    probe.offset = offset;
    probe.captureBacktrace = captureBacktrace;
    probe.readStrMask = readStrMask;
    probe.targetAddr = nullptr;
    probe.hits.store(0, std::memory_order_relaxed);

    auto libs = enumerateLoadedLibraries();
    tryInstallProbeLocked(static_cast<size_t>(freeIdx), libs);
    return true;
}

bool patchCode(const std::string &id,
               const std::string &library,
               int64_t offset,
               const std::string &hexBytes) {
    std::vector<uint8_t> patch;
    if (!parseHexBytes(hexBytes, patch) || patch.size() > 256) return false;

    std::lock_guard<std::mutex> lock(g_mutex);
    for (const auto &existing : g_patches) {
        if (existing.id == id) return true;
    }

    auto libs = enumerateLoadedLibraries();
    void *target = resolveTargetAddress(libs, library, "", offset);
    if (!target) return false;

    auto maps = parseProcMaps("");
    uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    if (!isRangeAccessible(maps, addr, patch.size(), false)) return false;

    CodePatchBackup backup;
    backup.id = id;
    backup.addr = target;
    backup.original.resize(patch.size());
    memcpy(backup.original.data(), target, patch.size());

    if (CodePatch(target, patch.data(), static_cast<uint32_t>(patch.size())) != kMemoryOperationSuccess) {
        return false;
    }
    g_patches.push_back(std::move(backup));
    ALOGD("ScriptNativeHook patched [%s] at %p (%zu bytes)", id.c_str(), target, patch.size());
    return true;
}

bool revertCodePatch(const std::string &id) {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (auto it = g_patches.begin(); it != g_patches.end(); ++it) {
        if (it->id == id) {
            CodePatch(it->addr, it->original.data(), static_cast<uint32_t>(it->original.size()));
            g_patches.erase(it);
            return true;
        }
    }
    return false;
}

void clearCodePatches() {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (auto it = g_patches.rbegin(); it != g_patches.rend(); ++it) {
        CodePatch(it->addr, it->original.data(), static_cast<uint32_t>(it->original.size()));
    }
    g_patches.clear();
}

void configureSsl(bool tap, bool unpin) {
    configureSslEx(tap, unpin, tap, tap, "");
}

void configureSslEx(bool tap, bool unpin, bool keylog, bool certs, const std::string &extraLibrariesCsv) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_ssl_tap = tap;
    g_ssl_unpin = unpin;
    g_ssl_keylog = keylog;
    g_ssl_certs_enabled = certs;
    if (!extraLibrariesCsv.empty()) {
        std::istringstream iss(extraLibrariesCsv);
        std::string tok;
        while (std::getline(iss, tok, ',')) {
            while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) tok.erase(tok.begin());
            while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) tok.pop_back();
            if (!tok.empty() && std::find(g_ssl_extra_libs.begin(), g_ssl_extra_libs.end(), tok) == g_ssl_extra_libs.end()) {
                g_ssl_extra_libs.push_back(tok);
            }
        }
    }
    if (tap || unpin || keylog || certs) {
        tryInstallSslLocked(enumerateLoadedLibraries());
    }
}

std::string getSslTraceJson(int limit, bool clear) {
    if (limit <= 0) limit = 50;
    if (limit > 512) limit = 512;
    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    std::ostringstream out;
    out << "{\"events\":[";
    int start = static_cast<int>(g_ssl_trace.size()) - limit;
    if (start < 0) start = 0;
    bool first = true;
    for (size_t i = static_cast<size_t>(start); i < g_ssl_trace.size(); ++i) {
        const auto &ev = g_ssl_trace[i];
        if (!first) out << ",";
        first = false;
        out << "{\"seq\":" << ev.seq
            << ",\"ts_ms\":" << ev.tsMs
            << ",\"dir\":\"" << ev.dir << "\""
            << ",\"conn_id\":\"" << jsonEscape(ev.connId) << "\""
            << ",\"local\":\"" << jsonEscape(ev.local) << "\""
            << ",\"peer\":\"" << jsonEscape(ev.peer) << "\""
            << ",\"host\":\"" << jsonEscape(ev.host) << "\""
            << ",\"bytes\":" << ev.bytes
            << ",\"payload_b64\":\"" << ev.payloadB64 << "\""
            << ",\"preview\":\"" << jsonEscape(ev.preview) << "\"}";
    }
    out << "],\"count\":" << (g_ssl_trace.size() - static_cast<size_t>(start)) << "}";
    if (clear) g_ssl_trace.clear();
    return out.str();
}

std::string getSslKeylogJson(int limit, bool clear) {
    if (limit <= 0) limit = 200;
    if (limit > 512) limit = 512;
    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    std::ostringstream out;
    out << "{\"lines\":[";
    int start = static_cast<int>(g_keylog_lines.size()) - limit;
    if (start < 0) start = 0;
    bool first = true;
    for (size_t i = static_cast<size_t>(start); i < g_keylog_lines.size(); ++i) {
        if (!first) out << ",";
        first = false;
        out << "\"" << jsonEscape(g_keylog_lines[i]) << "\"";
    }
    out << "],\"count\":" << (g_keylog_lines.size() - static_cast<size_t>(start)) << "}";
    if (clear) {
        g_keylog_lines.clear();
        g_keylog_seen.clear();
    }
    return out.str();
}

std::string getSslCertsJson(int limit, bool clear) {
    if (limit <= 0) limit = 100;
    if (limit > 256) limit = 256;
    std::lock_guard<std::mutex> lock(g_ssl_mutex);
    std::ostringstream out;
    out << "{\"certs\":[";
    int start = static_cast<int>(g_ssl_certs.size()) - limit;
    if (start < 0) start = 0;
    bool first = true;
    for (size_t i = static_cast<size_t>(start); i < g_ssl_certs.size(); ++i) {
        const auto &c = g_ssl_certs[i];
        if (!first) out << ",";
        first = false;
        out << "{\"seq\":" << c.seq
            << ",\"ts_ms\":" << c.tsMs
            << ",\"conn_id\":\"" << jsonEscape(c.connId) << "\""
            << ",\"peer\":\"" << jsonEscape(c.peer) << "\""
            << ",\"host\":\"" << jsonEscape(c.host) << "\""
            << ",\"der_b64\":\"" << c.derB64 << "\"}";
    }
    out << "],\"count\":" << (g_ssl_certs.size() - static_cast<size_t>(start)) << "}";
    if (clear) {
        g_ssl_certs.clear();
        g_cert_seen_ssl.clear();
    }
    return out.str();
}

void applyPending() {
    std::lock_guard<std::mutex> lock(g_mutex);
    auto libs = enumerateLoadedLibraries();
    for (size_t i = 0; i < kMaxSlots; ++i) {
        tryInstallSlotLocked(i, libs);
    }
    for (size_t i = 0; i < kMaxProbes; ++i) {
        tryInstallProbeLocked(i, libs);
    }
    tryInstallSslLocked(libs);
}

void clearAll() {
    clearCodePatches();
    clearMemoryFreezes();
    std::lock_guard<std::mutex> lock(g_mutex);
    for (auto &slot : g_slots) {
        if (slot.installed && slot.targetAddr) DobbyDestroy(slot.targetAddr);
        slot.active = false;
        slot.installed = false;
        slot.id.clear();
        slot.library.clear();
        slot.symbol.clear();
        slot.offset = -1;
        slot.targetAddr = nullptr;
        slot.origFn = nullptr;
        slot.hits.store(0, std::memory_order_relaxed);
    }
    for (auto &probe : g_probes) {
        if (probe.installed && probe.targetAddr) DobbyDestroy(probe.targetAddr);
        probe.active = false;
        probe.installed = false;
        probe.id.clear();
        probe.library.clear();
        probe.symbol.clear();
        probe.offset = -1;
        probe.targetAddr = nullptr;
        probe.hits.store(0, std::memory_order_relaxed);
    }
}

std::string statusJson() {
    std::lock_guard<std::mutex> lock(g_mutex);
    std::ostringstream out;
    out << "[";
    bool first = true;
    for (const auto &slot : g_slots) {
        if (!slot.active) continue;
        if (!first) out << ",";
        first = false;
        out << "{\"id\":\"" << jsonEscape(slot.id) << "\""
            << ",\"kind\":\"hook\""
            << ",\"library\":\"" << jsonEscape(slot.library) << "\""
            << ",\"symbol\":\"" << jsonEscape(slot.symbol) << "\""
            << ",\"offset\":" << slot.offset
            << ",\"installed\":" << (slot.installed ? "true" : "false")
            << ",\"hits\":" << slot.hits.load(std::memory_order_relaxed) << "}";
    }
    for (const auto &probe : g_probes) {
        if (!probe.active) continue;
        if (!first) out << ",";
        first = false;
        out << "{\"id\":\"" << jsonEscape(probe.id) << "\""
            << ",\"kind\":\"probe\""
            << ",\"library\":\"" << jsonEscape(probe.library) << "\""
            << ",\"symbol\":\"" << jsonEscape(probe.symbol) << "\""
            << ",\"offset\":" << probe.offset
            << ",\"installed\":" << (probe.installed ? "true" : "false")
            << ",\"hits\":" << probe.hits.load(std::memory_order_relaxed) << "}";
    }
    out << "]";
    return out.str();
}

std::string getNativeTraceJson(int limit, bool clear) {
    if (limit <= 0) limit = 50;
    if (limit > 200) limit = 200;
    std::lock_guard<std::mutex> lock(g_trace_mutex);
    std::ostringstream out;
    out << "{\"events\":[";
    int start = static_cast<int>(g_trace.size()) - limit;
    if (start < 0) start = 0;
    bool first = true;
    for (size_t i = static_cast<size_t>(start); i < g_trace.size(); ++i) {
        const auto &ev = g_trace[i];
        if (!first) out << ",";
        first = false;
        out << "{\"seq\":" << ev.seq
            << ",\"ts_ms\":" << ev.tsMs
            << ",\"id\":\"" << jsonEscape(ev.id) << "\""
            << ",\"kind\":\"" << jsonEscape(ev.kind) << "\""
            << ",\"addr\":\"0x" << std::hex << ev.addr << std::dec << "\""
            << ",\"ret\":\"0x" << std::hex << ev.ret << std::dec << "\""
            << ",\"args\":[\"0x" << std::hex << ev.args[0] << "\",\"0x" << ev.args[1]
            << "\",\"0x" << ev.args[2] << "\",\"0x" << ev.args[3] << std::dec << "\"]";
        if (!ev.strArgs.empty()) {
            out << ",\"str_args\":[";
            for (size_t s = 0; s < ev.strArgs.size(); ++s) {
                if (s > 0) out << ",";
                out << "\"" << jsonEscape(ev.strArgs[s]) << "\"";
            }
            out << "]";
        }
        if (!ev.backtrace.empty()) {
            out << ",\"backtrace\":[";
            for (size_t b = 0; b < ev.backtrace.size(); ++b) {
                if (b > 0) out << ",";
                out << "\"" << jsonEscape(ev.backtrace[b]) << "\"";
            }
            out << "]";
        }
        out << "}";
    }
    out << "],\"count\":" << (g_trace.size() - static_cast<size_t>(start)) << "}";
    if (clear) g_trace.clear();
    return out.str();
}

std::string listLoadedLibrariesJson(const std::string &filter) {
    auto libs = enumerateLoadedLibraries();
    std::ostringstream out;
    out << "{\"libraries\":[";
    bool first = true;
    int count = 0;
    for (const auto &lib : libs) {
        if (!filter.empty() && !containsIgnoreCase(lib.path, filter)) continue;
        if (count >= 250) break;
        if (!first) out << ",";
        first = false;
        char addrBuf[32];
        snprintf(addrBuf, sizeof(addrBuf), "0x%llx", static_cast<unsigned long long>(lib.baseAddr));
        out << "{\"name\":\"" << jsonEscape(lib.name) << "\""
            << ",\"path\":\"" << jsonEscape(lib.path) << "\""
            << ",\"base\":\"" << addrBuf << "\""
            << ",\"size\":" << static_cast<unsigned long long>(lib.memSize) << "}";
        ++count;
    }
    out << "],\"total\":" << libs.size() << "}";
    return out.str();
}

std::string queryLibrarySymbolsJson(const std::string &library, const std::string &filter, int limit) {
    if (limit <= 0) limit = 100;
    if (limit > 300) limit = 300;
    auto libs = enumerateLoadedLibraries();
    const LoadedLib *matched = nullptr;
    for (const auto &lib : libs) {
        if (libraryMatches(lib.path.c_str(), library)) {
            matched = &lib;
            break;
        }
    }
    if (!matched || !matched->phdr) return "{\"found\":false,\"symbols\":[]}";

    const ElfW(Dyn) *dyn = nullptr;
    for (ElfW(Half) i = 0; i < matched->phnum; ++i) {
        if (matched->phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn) *>(matched->baseAddr + matched->phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return "{\"found\":true,\"symbols\":[]}";

    const ElfW(Sym) *symtab = nullptr;
    const char *strtab = nullptr;
    size_t strsz = 0;
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_SYMTAB) symtab = reinterpret_cast<const ElfW(Sym) *>(matched->baseAddr + d->d_un.d_ptr);
        else if (d->d_tag == DT_STRTAB) strtab = reinterpret_cast<const char *>(matched->baseAddr + d->d_un.d_ptr);
        else if (d->d_tag == DT_STRSZ) strsz = static_cast<size_t>(d->d_un.d_val);
    }
    if (!symtab || !strtab) return "{\"found\":true,\"symbols\":[]}";

    uint32_t symCount = countSymbolsFromHash(dyn, matched->baseAddr);
    if (symCount > 65536) symCount = 65536;

    std::ostringstream out;
    out << "{\"found\":true,\"library\":\"" << jsonEscape(matched->name) << "\",\"symbols\":[";
    bool first = true;
    int emitted = 0;
    for (uint32_t i = 0; i < symCount && emitted < limit; ++i) {
        const ElfW(Sym) &sym = symtab[i];
        if (sym.st_value == 0 || sym.st_shndx == SHN_UNDEF) continue;
        if (strsz > 0 && sym.st_name >= strsz) continue;
        const char *name = strtab + sym.st_name;
        if (!name || !name[0]) continue;
        if (!filter.empty() && !containsIgnoreCase(name, filter)) continue;
        if (!first) out << ",";
        first = false;
        out << "{\"name\":\"" << jsonEscape(name) << "\""
            << ",\"offset\":" << static_cast<unsigned long long>(sym.st_value) << "}";
        ++emitted;
    }
    out << "],\"count\":" << emitted << "}";
    return out.str();
}

std::string getMemoryMapsJson(const std::string &filter) {
    auto maps = parseProcMaps(filter);
    std::ostringstream out;
    out << "{\"maps\":[";
    int limit = std::min(static_cast<int>(maps.size()), 300);
    for (int i = 0; i < limit; ++i) {
        const auto &m = maps[static_cast<size_t>(i)];
        if (i > 0) out << ",";
        out << "{\"start\":\"0x" << std::hex << m.start << "\""
            << ",\"end\":\"0x" << m.end << std::dec << "\""
            << ",\"size\":" << static_cast<unsigned long long>(m.end - m.start)
            << ",\"perms\":\"" << jsonEscape(m.perms) << "\""
            << ",\"path\":\"" << jsonEscape(m.path) << "\"}";
    }
    out << "],\"total\":" << maps.size() << "}";
    return out.str();
}

bool encodeTypedPattern(const std::string &mode,
                        const std::string &query,
                        std::vector<uint8_t> &needle,
                        std::vector<uint8_t> &mask) {
    needle.clear();
    mask.clear();
    if (mode == "aob" || mode == "hex") {
        if (mode == "hex") {
            if (!parseHexBytes(query, needle) || needle.empty()) return false;
            mask.assign(needle.size(), 1);
            return true;
        }
        return parseAobPattern(query, needle, mask);
    } else if (mode == "utf8") {
        if (query.empty()) return false;
        needle.assign(query.begin(), query.end());
        mask.assign(needle.size(), 1);
        return true;
    } else if (mode == "i32") {
        int32_t v = static_cast<int32_t>(strtol(query.c_str(), nullptr, 0));
        needle.resize(4);
        memcpy(needle.data(), &v, 4);
        mask.assign(4, 1);
        return true;
    } else if (mode == "i64") {
        int64_t v = static_cast<int64_t>(strtoll(query.c_str(), nullptr, 0));
        needle.resize(8);
        memcpy(needle.data(), &v, 8);
        mask.assign(8, 1);
        return true;
    } else if (mode == "f32") {
        float v = strtof(query.c_str(), nullptr);
        needle.resize(4);
        memcpy(needle.data(), &v, 4);
        mask.assign(4, 1);
        return true;
    } else if (mode == "f64") {
        double v = strtod(query.c_str(), nullptr);
        needle.resize(8);
        memcpy(needle.data(), &v, 8);
        mask.assign(8, 1);
        return true;
    }
    return false;
}

std::vector<int64_t> parseOffsetListCsv(const std::string &csv) {
    std::vector<int64_t> out;
    if (csv.empty()) return out;
    std::istringstream iss(csv);
    std::string tok;
    while (std::getline(iss, tok, ',')) {
        size_t s = tok.find_first_not_of(" \t");
        if (s == std::string::npos) continue;
        size_t e = tok.find_last_not_of(" \t");
        std::string trimmed = tok.substr(s, e - s + 1);
        out.push_back(static_cast<int64_t>(strtoll(trimmed.c_str(), nullptr, 0)));
    }
    return out;
}

bool followPointerChain(const std::vector<LoadedLib> &libs,
                        const std::vector<MapRange> &maps,
                        const std::string &library,
                        uintptr_t fixedAddr,
                        const std::vector<int64_t> &offsets,
                        uintptr_t &outAddr,
                        std::vector<uintptr_t> *outTrace,
                        std::string &outErr) {
    outAddr = 0;
    if (outTrace) outTrace->clear();
    if (offsets.empty()) {
        if (fixedAddr == 0) {
            outErr = "missing_address_or_offsets";
            return false;
        }
        outAddr = fixedAddr;
        if (outTrace) outTrace->push_back(outAddr);
        return true;
    }

    uintptr_t cur = fixedAddr;
    if (!library.empty() && library != "*") {
        const LoadedLib *found = nullptr;
        for (const auto &lib : libs) {
            if (libraryMatches(lib.path.c_str(), library)) {
                found = &lib;
                break;
            }
        }
        if (!found) {
            outErr = "library_not_loaded";
            return false;
        }
        cur = found->baseAddr;
    }

    int64_t signedStart = static_cast<int64_t>(cur) + offsets[0];
    if (signedStart <= 0) {
        outErr = "invalid_base_offset";
        return false;
    }
    cur = static_cast<uintptr_t>(signedStart);
    if (outTrace) outTrace->push_back(cur);

    for (size_t i = 1; i < offsets.size(); ++i) {
        if (!isRangeAccessible(maps, cur, sizeof(uintptr_t), false)) {
            outErr = "unreadable_chain_link";
            return false;
        }
        uintptr_t ptrVal = *reinterpret_cast<const uintptr_t *>(cur);
        if (ptrVal < 0x1000) {
            outErr = "null_chain_pointer";
            return false;
        }
        int64_t next = static_cast<int64_t>(ptrVal) + offsets[i];
        if (next <= 0) {
            outErr = "invalid_chain_offset";
            return false;
        }
        cur = static_cast<uintptr_t>(next);
        if (outTrace) outTrace->push_back(cur);
    }
    outAddr = cur;
    return true;
}

void freezeWorkerLoop() {
    while (true) {
        std::unique_lock<std::mutex> lock(g_freeze_mutex);
        bool any = false;
        for (const auto &f : g_freezes) {
            if (f.active) { any = true; break; }
        }
        if (!any) {
            g_freeze_thread_running = false;
            return;
        }
        auto maps = parseProcMaps("");
        std::vector<LoadedLib> libs;
        bool libsLoaded = false;

        for (auto &f : g_freezes) {
            if (!f.active || f.bytes.empty()) continue;
            uintptr_t target = 0;
            if (f.offsets.empty()) {
                target = f.fixedAddr;
            } else {
                if (!libsLoaded && !f.library.empty() && f.library != "*") {
                    libs = enumerateLoadedLibraries();
                    libsLoaded = true;
                }
                std::string err;
                if (!followPointerChain(libs, maps, f.library, f.fixedAddr, f.offsets, target, nullptr, err)) {
                    continue;
                }
            }
            if (isRangeAccessible(maps, target, f.bytes.size(), true)) {
                f.lastResolvedAddr = target;
                void *dst = reinterpret_cast<void *>(target);
                if (memcmp(dst, f.bytes.data(), f.bytes.size()) != 0) {
                    memcpy(dst, f.bytes.data(), f.bytes.size());
                    f.writes++;
                }
            }
        }
        g_freeze_cv.wait_for(lock, std::chrono::milliseconds(25));
    }
}

void ensureFreezeWorkerLocked() {
    if (!g_freeze_thread_running) {
        if (g_freeze_thread.joinable()) g_freeze_thread.join();
        g_freeze_thread_running = true;
        g_freeze_thread = std::thread(freezeWorkerLoop);
    }
}

std::string scanMemoryJson(const std::string &filter,
                           const std::string &query,
                           const std::string &mode,
                           const std::string &prevAddrsCsv,
                           int limit) {
    if (limit <= 0) limit = 100;
    if (limit > 250) limit = 250;

    std::vector<uint8_t> needle;
    std::vector<uint8_t> mask;
    if (!encodeTypedPattern(mode, query, needle, mask)) {
        if (mode == "aob") return "{\"error\":\"invalid_aob_pattern\"}";
        if (mode == "utf8") return "{\"error\":\"empty_query\"}";
        return "{\"error\":\"unsupported_scan_mode\"}";
    }

    auto maps = parseProcMaps("");
    std::vector<uintptr_t> hits;

    auto matchAt = [&](const uint8_t *p) -> bool {
        for (size_t k = 0; k < needle.size(); ++k) {
            if (mask[k] && p[k] != needle[k]) return false;
        }
        return true;
    };

    if (!prevAddrsCsv.empty()) {
        std::istringstream iss(prevAddrsCsv);
        std::string tok;
        while (std::getline(iss, tok, ',')) {
            if (tok.empty()) continue;
            uintptr_t addr = static_cast<uintptr_t>(strtoull(tok.c_str(), nullptr, 0));
            if (isRangeAccessible(maps, addr, needle.size(), false)
                    && matchAt(reinterpret_cast<const uint8_t *>(addr))) {
                hits.push_back(addr);
                if (static_cast<int>(hits.size()) >= limit) break;
            }
        }
    } else {
        size_t scannedBytes = 0;
        constexpr size_t kMaxScanBytes = 256ULL * 1024 * 1024;
        constexpr size_t kMaxUnfilteredRegionBytes = 64ULL * 1024 * 1024;
        for (const auto &m : maps) {
            if (!m.read) continue;
            if (m.path == "[vvar]" || m.path == "[vdso]") continue;
            if (!filter.empty() && !containsIgnoreCase(m.path, filter)) continue;
            size_t len = static_cast<size_t>(m.end - m.start);
            if (len < needle.size()) continue;
            // Skip huge anonymous/arena reservations on wildcard scans so smaller heap regions still get scanned.
            if (filter.empty() && len > kMaxUnfilteredRegionBytes) continue;
            if (scannedBytes + len > kMaxScanBytes) continue;
            scannedBytes += len;
            const uint8_t *base = reinterpret_cast<const uint8_t *>(m.start);
            for (size_t i = 0; i <= len - needle.size(); ++i) {
                if (matchAt(base + i)) {
                    hits.push_back(m.start + i);
                    if (static_cast<int>(hits.size()) >= limit) break;
                }
            }
            if (static_cast<int>(hits.size()) >= limit) break;
        }
    }

    std::ostringstream out;
    out << "{\"matches\":[";
    for (size_t i = 0; i < hits.size(); ++i) {
        if (i > 0) out << ",";
        out << "\"0x" << std::hex << hits[i] << std::dec << "\"";
    }
    out << "],\"count\":" << hits.size() << "}";
    return out.str();
}

std::string readMemoryJson(uintptr_t addr, size_t size) {
    if (size == 0 || size > 4096) return "{\"error\":\"invalid_size\"}";
    auto maps = parseProcMaps("");
    if (!isRangeAccessible(maps, addr, size, false)) return "{\"error\":\"address_unreadable\"}";
    const uint8_t *p = reinterpret_cast<const uint8_t *>(addr);
    std::ostringstream hex;
    std::string ascii;
    ascii.reserve(size);
    for (size_t i = 0; i < size; ++i) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", p[i]);
        hex << buf;
        ascii.push_back((p[i] >= 0x20 && p[i] < 0x7f) ? static_cast<char>(p[i]) : '.');
    }
    std::ostringstream out;
    out << "{\"address\":\"0x" << std::hex << addr << std::dec << "\""
        << ",\"size\":" << size
        << ",\"hex\":\"" << hex.str() << "\""
        << ",\"ascii\":\"" << jsonEscape(ascii) << "\"}";
    return out.str();
}

bool writeMemoryHex(uintptr_t addr, const std::string &hexBytes, bool useCodePatch) {
    std::vector<uint8_t> bytes;
    if (!parseHexBytes(hexBytes, bytes) || bytes.size() > 1024) return false;
    auto maps = parseProcMaps("");
    if (useCodePatch) {
        if (!isRangeAccessible(maps, addr, bytes.size(), false)) return false;
        return CodePatch(reinterpret_cast<void *>(addr), bytes.data(),
                         static_cast<uint32_t>(bytes.size())) == kMemoryOperationSuccess;
    }
    if (!isRangeAccessible(maps, addr, bytes.size(), true)) return false;
    memcpy(reinterpret_cast<void *>(addr), bytes.data(), bytes.size());
    return true;
}

std::string resolvePointerChainJson(const std::string &library,
                                    const std::string &offsetsCsv,
                                    size_t readSize) {
    auto offsets = parseOffsetListCsv(offsetsCsv);
    if (offsets.empty()) return "{\"error\":\"empty_offsets\"}";
    auto libs = (!library.empty() && library != "*") ? enumerateLoadedLibraries() : std::vector<LoadedLib>();
    auto maps = parseProcMaps("");
    uintptr_t target = 0;
    std::vector<uintptr_t> trace;
    std::string err;
    if (!followPointerChain(libs, maps, library, 0, offsets, target, &trace, err)) {
        return std::string("{\"error\":\"") + err + "\"}";
    }
    std::ostringstream out;
    out << "{\"ok\":true,\"resolved_address\":\"0x" << std::hex << target << std::dec << "\""
        << ",\"chain\":[";
    for (size_t i = 0; i < trace.size(); ++i) {
        if (i > 0) out << ",";
        out << "\"0x" << std::hex << trace[i] << std::dec << "\"";
    }
    out << "]";
    if (readSize > 0 && readSize <= 4096 && isRangeAccessible(maps, target, readSize, false)) {
        const uint8_t *p = reinterpret_cast<const uint8_t *>(target);
        std::ostringstream hex;
        for (size_t i = 0; i < readSize; ++i) {
            char buf[3];
            snprintf(buf, sizeof(buf), "%02x", p[i]);
            hex << buf;
        }
        out << ",\"hex\":\"" << hex.str() << "\"";
        if (readSize >= 4) {
            int32_t i32 = 0;
            float f32 = 0.0f;
            memcpy(&i32, p, 4);
            memcpy(&f32, p, 4);
            out << ",\"i32\":" << i32 << ",\"f32\":" << f32;
        }
        if (readSize >= 8) {
            int64_t i64 = 0;
            double f64 = 0.0;
            memcpy(&i64, p, 8);
            memcpy(&f64, p, 8);
            out << ",\"i64\":" << i64 << ",\"f64\":" << f64;
        }
    }
    out << "}";
    return out.str();
}

bool setMemoryFreeze(const std::string &id,
                     const std::string &library,
                     uintptr_t fixedAddr,
                     const std::string &offsetsCsv,
                     const std::string &valueType,
                     const std::string &valueStr) {
    if (id.empty()) return false;
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
    if (!encodeTypedPattern(valueType, valueStr, bytes, mask) || bytes.empty() || bytes.size() > 256) {
        return false;
    }
    auto offsets = parseOffsetListCsv(offsetsCsv);
    if (fixedAddr == 0 && offsets.empty()) return false;

    std::lock_guard<std::mutex> lock(g_freeze_mutex);
    int idx = -1;
    for (size_t i = 0; i < kMaxFreezeSlots; ++i) {
        if (g_freezes[i].active && g_freezes[i].id == id) {
            idx = static_cast<int>(i);
            break;
        }
        if (!g_freezes[i].active && idx < 0) idx = static_cast<int>(i);
    }
    if (idx < 0) return false;

    FreezeSlot &slot = g_freezes[static_cast<size_t>(idx)];
    slot.active = true;
    slot.id = id;
    slot.library = library;
    slot.fixedAddr = fixedAddr;
    slot.offsets = std::move(offsets);
    slot.valueType = valueType;
    slot.valueStr = valueStr;
    slot.bytes = std::move(bytes);
    slot.lastResolvedAddr = fixedAddr;
    slot.writes = 0;
    ensureFreezeWorkerLocked();
    return true;
}

bool removeMemoryFreeze(const std::string &id) {
    std::lock_guard<std::mutex> lock(g_freeze_mutex);
    bool removed = false;
    for (auto &f : g_freezes) {
        if (f.active && f.id == id) {
            f.active = false;
            f.id.clear();
            f.bytes.clear();
            f.offsets.clear();
            removed = true;
        }
    }
    g_freeze_cv.notify_all();
    return removed;
}

void clearMemoryFreezes() {
    std::lock_guard<std::mutex> lock(g_freeze_mutex);
    for (auto &f : g_freezes) {
        f.active = false;
        f.id.clear();
        f.bytes.clear();
        f.offsets.clear();
    }
    g_freeze_cv.notify_all();
}

std::string listMemoryFreezesJson() {
    std::lock_guard<std::mutex> lock(g_freeze_mutex);
    std::ostringstream out;
    out << "{\"freezes\":[";
    size_t count = 0;
    for (const auto &f : g_freezes) {
        if (!f.active) continue;
        if (count > 0) out << ",";
        count++;
        out << "{\"id\":\"" << jsonEscape(f.id) << "\""
            << ",\"library\":\"" << jsonEscape(f.library) << "\""
            << ",\"address\":\"0x" << std::hex << f.lastResolvedAddr << std::dec << "\""
            << ",\"value_type\":\"" << jsonEscape(f.valueType) << "\""
            << ",\"value\":\"" << jsonEscape(f.valueStr) << "\""
            << ",\"writes\":" << f.writes << "}";
    }
    out << "],\"count\":" << count << "}";
    return out.str();
}

static std::atomic<bool> g_dlopen_listeners_active{false};
static jmethodID g_cb_lib_loaded_mid = nullptr;
static std::mutex g_alloc_mutex;
static std::unordered_set<uintptr_t> g_tracked_allocs;

void setDlopenListenersActive(bool active) {
    g_dlopen_listeners_active.store(active, std::memory_order_release);
}

void notifyLibraryLoaded(const char *path) {
    if (!path || !path[0] || !g_dlopen_listeners_active.load(std::memory_order_acquire) || !g_jvm) {
        return;
    }
    SafeThreadSlot *tSlotCheck = SafeThreadState::findCurrent();
    if (tSlotCheck != nullptr && tSlotCheck->flags.inJsNativeCb != 0) {
        return;
    }
    JNIEnv *env = nullptr;
    bool needDetach = false;
    jint envRes = g_jvm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    if (envRes == JNI_EDETACHED) {
        if (g_jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            needDetach = true;
        } else {
            return;
        }
    }
    if (env != nullptr && ensureCallbackBridge(env)) {
        if (g_cb_lib_loaded_mid == nullptr) {
            std::lock_guard<std::mutex> lock(g_cb_mutex);
            if (g_cb_lib_loaded_mid == nullptr && g_cb_cls != nullptr) {
                g_cb_lib_loaded_mid = env->GetStaticMethodID(g_cb_cls, "onLibraryLoaded", "(Ljava/lang/String;)V");
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    g_cb_lib_loaded_mid = nullptr;
                }
            }
        }
        if (g_cb_lib_loaded_mid != nullptr) {
            SafeThreadState::ScopedSlot slotGuard;
            SafeThreadSlot *tSlot = slotGuard.get();
            if (tSlot) tSlot->flags.inJsNativeCb = 1;
            jstring pathStr = env->NewStringUTF(path);
            if (pathStr) {
                env->CallStaticVoidMethod(g_cb_cls, g_cb_lib_loaded_mid, pathStr);
                if (env->ExceptionCheck()) env->ExceptionClear();
                env->DeleteLocalRef(pathStr);
            }
            if (tSlot) tSlot->flags.inJsNativeCb = 0;
        }
    }
    if (needDetach) g_jvm->DetachCurrentThread();
}

uintptr_t allocMemory(size_t size) {
    if (size == 0 || size > 16u * 1024u * 1024u) {
        return 0;
    }
    void *ptr = calloc(1, size);
    if (!ptr) return 0;
    uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
    std::lock_guard<std::mutex> lock(g_alloc_mutex);
    g_tracked_allocs.insert(addr);
    return addr;
}

bool freeMemory(uintptr_t addr) {
    if (addr == 0) return false;
    {
        std::lock_guard<std::mutex> lock(g_alloc_mutex);
        auto it = g_tracked_allocs.find(addr);
        if (it == g_tracked_allocs.end()) return false;
        g_tracked_allocs.erase(it);
    }
    free(reinterpret_cast<void *>(addr));
    return true;
}

int64_t callNativeFunction(uintptr_t addr,
                           int64_t a0, int64_t a1, int64_t a2,
                           int64_t a3, int64_t a4, int64_t a5) {
    if (addr == 0) return 0;
    auto fn = reinterpret_cast<GenericFn>(addr);
    return static_cast<int64_t>(fn(
            static_cast<uintptr_t>(a0),
            static_cast<uintptr_t>(a1),
            static_cast<uintptr_t>(a2),
            static_cast<uintptr_t>(a3),
            static_cast<uintptr_t>(a4),
            static_cast<uintptr_t>(a5)));
}

bool registerPltHook(const std::string &id,
                     const std::string &library,
                     const std::string &symbol,
                     int action,
                     int64_t returnValue) {
    if (id.empty() || symbol.empty()) return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    int idx = -1;
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (g_slots[i].active && g_slots[i].id == id) {
            idx = static_cast<int>(i);
            break;
        }
        if (!g_slots[i].active && idx < 0) idx = static_cast<int>(i);
    }
    if (idx < 0) return false;
    Slot &slot = g_slots[static_cast<size_t>(idx)];
    slot.active = true;
    slot.installed = true;
    slot.id = id;
    slot.library = library.empty() ? "*" : library;
    slot.symbol = symbol;
    slot.offset = -1;
    slot.action = action;
    slot.returnValue = returnValue;
    slot.targetAddr = nullptr; // PLT hook (not Dobby inline)
    slot.origFn = nullptr;
    slot.hits.store(0, std::memory_order_relaxed);
    const char *libFilter = (library.empty() || library == "*") ? nullptr : library.c_str();
    bool ok = PltHook::registerHook(libFilter, symbol.c_str(),
                                    reinterpret_cast<void *>(kTrampolines[static_cast<size_t>(idx)]),
                                    &slot.origFn);
    if (ok) {
        PltHook::applyAll();
    } else {
        slot.active = false;
        slot.installed = false;
    }
    return ok;
}

bool unregisterHook(const std::string &id) {
    if (id.empty()) return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    bool removed = false;
    for (auto &slot : g_slots) {
        if (slot.active && slot.id == id) {
            if (slot.installed && slot.targetAddr != nullptr) {
                DobbyDestroy(slot.targetAddr);
            }
            slot.active = false;
            slot.installed = false;
            slot.id.clear();
            slot.library.clear();
            slot.symbol.clear();
            slot.offset = -1;
            slot.targetAddr = nullptr;
            slot.origFn = nullptr;
            slot.hits.store(0, std::memory_order_relaxed);
            removed = true;
        }
    }
    return removed;
}

void clearJsCallbackHooks() {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (auto &slot : g_slots) {
        if (slot.active && slot.action == ACTION_JS_CALLBACK && slot.targetAddr != nullptr) {
            if (slot.installed) {
                DobbyDestroy(slot.targetAddr);
            }
            slot.active = false;
            slot.installed = false;
            slot.id.clear();
            slot.library.clear();
            slot.symbol.clear();
            slot.offset = -1;
            slot.targetAddr = nullptr;
            slot.origFn = nullptr;
            slot.hits.store(0, std::memory_order_relaxed);
        }
    }
}

} // namespace ScriptNativeHook
