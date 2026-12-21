#include "IdentityHook.h"
#include "Utils/StealthConfig.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"

#include <dlfcn.h>
#include <link.h>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

#if defined(__aarch64__)
constexpr size_t kMinHookSize = 16;
#elif defined(__arm__)
constexpr size_t kMinHookSize = 8;
#else
constexpr size_t kMinHookSize = 16;
#endif

int (*orig_dl_iterate_phdr)(int (*cb)(struct dl_phdr_info *, size_t, void *), void *data) = nullptr;
int (*orig_dladdr)(const void *addr, Dl_info *info) = nullptr;

thread_local int tInIdentityHook = 0;

struct ReentrancyGuard {
    bool active;
    ReentrancyGuard() : active(tInIdentityHook == 0) {
        ++tInIdentityHook;
    }
    ~ReentrancyGuard() {
        --tInIdentityHook;
    }
};

// Permanent string pool so rewritten dlpi_name / dli_fname pointers never
// become dangling after iterate_callback() or a subsequent dladdr() call.
std::mutex gPoolLock;
std::deque<std::string> gStringPool;
std::unordered_map<std::string, const char *> gStringIndex;

const char *internStableString(const std::string &value) {
    std::lock_guard<std::mutex> lock(gPoolLock);
    auto it = gStringIndex.find(value);
    if (it != gStringIndex.end()) {
        return it->second;
    }
    gStringPool.push_back(value);
    const char *ptr = gStringPool.back().c_str();
    gStringIndex.emplace(gStringPool.back(), ptr);
    return ptr;
}

bool isSystemOrRuntimeCaller(const void *callerAddr) {
    if (!callerAddr || !orig_dladdr) return false;
    Dl_info info{};
    if (!orig_dladdr(callerAddr, &info) || !info.dli_fname || info.dli_fname[0] == '\0') {
        return false;
    }
    const char *fn = info.dli_fname;
    return strstr(fn, "/system/") != nullptr ||
           strstr(fn, "/apex/") != nullptr ||
           strstr(fn, "/vendor/") != nullptr ||
           strstr(fn, "libc.so") != nullptr ||
           strstr(fn, "libdl.so") != nullptr ||
           strstr(fn, "libart.so") != nullptr ||
           strstr(fn, "libunwind") != nullptr ||
           strstr(fn, "libc++") != nullptr ||
           strstr(fn, "linker") != nullptr ||
           strstr(fn, "libandroid_runtime") != nullptr ||
           strstr(fn, "libfortify_rt") != nullptr ||
           strstr(fn, "libcore_rt") != nullptr ||
           strstr(fn, "libfrida") != nullptr ||
           strstr(fn, "libwebviewchromium") != nullptr ||
           strstr(fn, "libmonochrome") != nullptr;
}

struct IterState {
    int (*cb)(struct dl_phdr_info *, size_t, void *);
    void *data;
    std::vector<StealthPathRule> rules;
    std::string hostPkg;
};

int iterate_callback(struct dl_phdr_info *info, size_t size, void *data) {
    IterState *state = static_cast<IterState *>(data);
    if (!info || !state || !state->cb) {
        return state && state->cb ? state->cb(info, size, state->data) : 0;
    }

    const char *rawName = info->dlpi_name;
    if (rawName && rawName[0] != '\0' && StealthConfig::hasFlag(StealthFlags::DL_ITERATE)) {
        std::string rewritten = StealthConfig::rewritePathWithRules(rawName, state->rules);
        if (StealthConfig::isHiddenTokenWithHost(rewritten, state->hostPkg)) {
            // Hide host/container libraries from guest-initiated iteration.
            return 0;
        }
        if (rewritten != rawName) {
            std::vector<char> buffer(size);
            memcpy(buffer.data(), info, size);
            struct dl_phdr_info *copy = reinterpret_cast<struct dl_phdr_info *>(buffer.data());
            copy->dlpi_name = internStableString(rewritten);
            return state->cb(copy, size, state->data);
        }
    }
    return state->cb(info, size, state->data);
}

int new_dl_iterate_phdr(int (*cb)(struct dl_phdr_info *, size_t, void *), void *data) {
    if (!orig_dl_iterate_phdr) return 0;
    ReentrancyGuard guard;
    if (!guard.active || !cb || !StealthConfig::hasFlag(StealthFlags::DL_ITERATE)) {
        return orig_dl_iterate_phdr(cb, data);
    }
    // Never filter/rewrite for system unwinders, ART, libc, WebView, or Frida.
    if (isSystemOrRuntimeCaller(__builtin_return_address(0))) {
        return orig_dl_iterate_phdr(cb, data);
    }
    IterState state;
    state.cb = cb;
    state.data = data;
    state.rules = StealthConfig::snapshotRules();
    state.hostPkg = StealthConfig::identity().hostPkg;
    return orig_dl_iterate_phdr(iterate_callback, &state);
}

int new_dladdr(const void *addr, Dl_info *info) {
    if (!orig_dladdr) return 0;
    ReentrancyGuard guard;
    int result = orig_dladdr(addr, info);
    if (!guard.active || !result || !info || !info->dli_fname || !info->dli_fname[0]) {
        return result;
    }
    if (!StealthConfig::hasFlag(StealthFlags::DLADDR)) {
        return result;
    }
    if (isSystemOrRuntimeCaller(__builtin_return_address(0))) {
        return result;
    }
    std::string raw(info->dli_fname);
    std::string rewritten = StealthConfig::rewritePath(raw);
    if (StealthConfig::isHiddenToken(rewritten)) {
        info->dli_fname = "";
        info->dli_sname = nullptr;
        info->dli_fbase = nullptr;
        info->dli_saddr = nullptr;
        return 0;
    }
    if (rewritten != raw) {
        info->dli_fname = internStableString(rewritten);
    }
    return result;
}

void installOn(void *handle, const char *symbol, void *replacement, void **orig, bool trySym) {
    if (!handle || !symbol || !replacement || !orig || *orig != nullptr) return;
    size_t symSize = 0;
    void *target = xdl_dsym(handle, symbol, &symSize);
    if (!target && trySym) {
        target = xdl_sym(handle, symbol, &symSize);
    }
    if (!target) return;
    if (symSize > 0 && symSize < kMinHookSize) {
        ALOGD("IdentityHook: skipping tiny stub %s (size=%zu < %zu)", symbol, symSize, kMinHookSize);
        return;
    }
    if (DobbyHook(target, replacement, orig) == 0) {
        ALOGD("IdentityHook: hooked %s (%p, size=%zu)", symbol, target, symSize);
    } else {
        ALOGE("IdentityHook: DobbyHook failed for %s", symbol);
    }
}

bool sInitialized = false;

} // namespace

void IdentityHook::init() {
    if (sInitialized) return;
    sInitialized = true;

    // On Android 10+, libdl.so exports tiny 4-8 byte forwarding stubs to
    // linker64/linker (__loader_dl_iterate_phdr / __loader_dladdr). Hook the
    // real linker implementations first so Dobby never clobbers adjacent stubs.
#if defined(__LP64__)
    const char *linkerName = "linker64";
#else
    const char *linkerName = "linker";
#endif
    void *linker = xdl_open(linkerName, XDL_DEFAULT);
    if (linker) {
        installOn(linker, "__loader_dl_iterate_phdr", (void *) new_dl_iterate_phdr,
                  (void **) &orig_dl_iterate_phdr, true);
        installOn(linker, "__loader_dladdr", (void *) new_dladdr,
                  (void **) &orig_dladdr, true);
        xdl_close(linker);
    }

    if (orig_dl_iterate_phdr == nullptr || orig_dladdr == nullptr) {
        void *libc = xdl_open("libc.so", XDL_DEFAULT);
        if (libc) {
            installOn(libc, "dl_iterate_phdr", (void *) new_dl_iterate_phdr,
                      (void **) &orig_dl_iterate_phdr, false);
            installOn(libc, "dladdr", (void *) new_dladdr,
                      (void **) &orig_dladdr, false);
            xdl_close(libc);
        } else {
            ALOGE("IdentityHook: failed to open libc.so");
        }
    }

    if (orig_dl_iterate_phdr == nullptr || orig_dladdr == nullptr) {
        void *libdl = xdl_open("libdl.so", XDL_DEFAULT);
        if (libdl) {
            installOn(libdl, "dl_iterate_phdr", (void *) new_dl_iterate_phdr,
                      (void **) &orig_dl_iterate_phdr, false);
            installOn(libdl, "dladdr", (void *) new_dladdr,
                      (void **) &orig_dladdr, false);
            xdl_close(libdl);
        }
    }

    ALOGD("IdentityHook: dl_iterate_phdr=%p dladdr=%p installed", orig_dl_iterate_phdr, orig_dladdr);
}
