#include "IdentityHook.h"
#include "Utils/StealthConfig.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"

#include <dlfcn.h>
#include <link.h>
#include <cstring>
#include <string>
#include <vector>

namespace {

int (*orig_dl_iterate_phdr)(int (*cb)(struct dl_phdr_info *, size_t, void *), void *data) = nullptr;
int (*orig_dladdr)(const void *addr, Dl_info *info) = nullptr;

struct IterState {
    int (*cb)(struct dl_phdr_info *, size_t, void *);
    void *data;
};

int iterate_callback(struct dl_phdr_info *info, size_t size, void *data) {
    IterState *state = static_cast<IterState *>(data);
    if (!info || !state || !state->cb) {
        return state && state->cb ? state->cb(info, size, state->data) : 0;
    }

    const char *rawName = info->dlpi_name;
    if (rawName && rawName[0] != '\0' && StealthConfig::hasFlag(StealthFlags::DL_ITERATE)) {
        std::string rewritten = StealthConfig::rewritePath(rawName);
        if (StealthConfig::isHiddenToken(rewritten)) {
            // Hide host/container libraries from the iteration entirely.
            return 0;
        }
        if (rewritten != rawName) {
            std::vector<char> buffer(size);
            memcpy(buffer.data(), info, size);
            struct dl_phdr_info *copy = reinterpret_cast<struct dl_phdr_info *>(buffer.data());
            copy->dlpi_name = rewritten.c_str();
            return state->cb(copy, size, state->data);
        }
    }
    return state->cb(info, size, state->data);
}

int new_dl_iterate_phdr(int (*cb)(struct dl_phdr_info *, size_t, void *), void *data) {
    if (!orig_dl_iterate_phdr) return 0;
    if (!cb || !StealthConfig::hasFlag(StealthFlags::DL_ITERATE)) {
        return orig_dl_iterate_phdr(cb, data);
    }
    IterState state;
    state.cb = cb;
    state.data = data;
    return orig_dl_iterate_phdr(iterate_callback, &state);
}

thread_local std::string tlsDladdrName;

int new_dladdr(const void *addr, Dl_info *info) {
    if (!orig_dladdr) return 0;
    int result = orig_dladdr(addr, info);
    if (!result || !info || !info->dli_fname || !info->dli_fname[0]) {
        return result;
    }
    if (!StealthConfig::hasFlag(StealthFlags::DLADDR)) {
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
        tlsDladdrName = rewritten;
        info->dli_fname = tlsDladdrName.c_str();
    }
    return result;
}

void installOn(void *handle, const char *symbol, void *replacement, void **orig) {
    if (!handle || !symbol || !replacement || !orig || *orig != nullptr) return;
    void *target = xdl_dsym(handle, symbol, nullptr);
    if (!target) return;
    if (DobbyHook(target, replacement, orig) == 0) {
        ALOGD("IdentityHook: hooked %s (%p)", symbol, target);
    } else {
        ALOGE("IdentityHook: DobbyHook failed for %s", symbol);
    }
}

bool sInitialized = false;

} // namespace

void IdentityHook::init() {
    if (sInitialized) return;
    sInitialized = true;

    void *libc = xdl_open("libc.so", XDL_DEFAULT);
    if (libc) {
        installOn(libc, "dl_iterate_phdr", (void *) new_dl_iterate_phdr,
                  (void **) &orig_dl_iterate_phdr);
        installOn(libc, "dladdr", (void *) new_dladdr, (void **) &orig_dladdr);
        // Keep handle open: symbols may be resolved later too.
    } else {
        ALOGE("IdentityHook: failed to open libc.so");
    }

    if (orig_dl_iterate_phdr == nullptr || orig_dladdr == nullptr) {
        void *libdl = xdl_open("libdl.so", XDL_DEFAULT);
        if (libdl) {
            installOn(libdl, "dl_iterate_phdr", (void *) new_dl_iterate_phdr,
                      (void **) &orig_dl_iterate_phdr);
            installOn(libdl, "dladdr", (void *) new_dladdr, (void **) &orig_dladdr);
        }
    }

    ALOGD("IdentityHook: dl_iterate_phdr=%p dladdr=%p installed", orig_dl_iterate_phdr, orig_dladdr);
}
