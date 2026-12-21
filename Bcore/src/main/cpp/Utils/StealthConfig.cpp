#include "StealthConfig.h"

#include <algorithm>
#include <mutex>

namespace {

std::mutex gLock;
int gFlags = 0;
StealthIdentity gIdentity;
std::vector<StealthPathRule> gRules;

void rebuildRulesLocked() {
    gRules.clear();

    auto addRule = [](const std::string &from, const std::string &to) {
        if (from.empty() || to.empty() || from == to) return;
        StealthPathRule r;
        r.from = from;
        r.to = to;
        gRules.push_back(std::move(r));
    };

    const StealthIdentity &id = gIdentity;

    // Most specific first: real guest data / apk inside the container directory.
    addRule(id.realGuestDataDir, id.fakeGuestDataDir);
    addRule(id.realGuestApkPath, id.fakeGuestApkPath);
    if (!id.realGuestApkPath.empty()) {
        std::string::size_type slash = id.realGuestApkPath.find_last_of('/');
        if (slash != std::string::npos && slash > 0) {
            addRule(id.realGuestApkPath.substr(0, slash), id.fakeGuestApkDir);
        }
    }

    // Generic container prefixes -> guest-visible equivalents.
    if (!id.guestPkg.empty()) {
        if (!id.hostPkg.empty()) {
            addRule("/data/data/" + id.hostPkg, "/data/data/" + id.guestPkg);
            addRule("/data/user/0/" + id.hostPkg, "/data/user/0/" + id.guestPkg);
            addRule("/data/user_de/0/" + id.hostPkg, "/data/user_de/0/" + id.guestPkg);
        }
        addRule("/blackbox/data/user/0/" + id.guestPkg, "/data/user/0/" + id.guestPkg);
        addRule("/blackbox/data/app/" + id.guestPkg, id.fakeGuestApkDir.empty()
                ? std::string("/data/app/" + id.guestPkg)
                : id.fakeGuestApkDir);
    }

    // Host app data + host apk directory -> guest-visible paths.
    addRule(id.hostDataDir, id.fakeGuestDataDir);
    addRule(id.hostApkDir, id.fakeGuestApkDir.empty() ? id.fakeGuestDataDir : id.fakeGuestApkDir);

    // Longest source string first so nested paths win.
    std::sort(gRules.begin(), gRules.end(),
              [](const StealthPathRule &a, const StealthPathRule &b) {
                  return a.from.size() > b.from.size();
              });
}

} // namespace

void StealthConfig::setFlags(int flags) {
    std::lock_guard<std::mutex> lock(gLock);
    gFlags = flags;
}

int StealthConfig::flags() {
    std::lock_guard<std::mutex> lock(gLock);
    return gFlags;
}

bool StealthConfig::hasFlag(int flag) {
    std::lock_guard<std::mutex> lock(gLock);
    return (gFlags & flag) != 0;
}

void StealthConfig::setIdentity(const StealthIdentity &id) {
    std::lock_guard<std::mutex> lock(gLock);
    gIdentity = id;
    rebuildRulesLocked();
}

StealthIdentity StealthConfig::identity() {
    std::lock_guard<std::mutex> lock(gLock);
    return gIdentity;
}

std::string StealthConfig::guestComm() {
    std::lock_guard<std::mutex> lock(gLock);
    std::string name = gIdentity.guestProcess.empty() ? gIdentity.guestPkg : gIdentity.guestProcess;
    if (name.empty()) {
        name = gIdentity.hostPkg;
    }
    // Linux task comm is limited to 15 characters.
    if (name.size() > 15) {
        name.resize(15);
    }
    return name;
}

std::vector<StealthPathRule> StealthConfig::snapshotRules() {
    std::lock_guard<std::mutex> lock(gLock);
    return gRules;
}

std::string StealthConfig::rewritePathWithRules(const std::string &text,
                                                const std::vector<StealthPathRule> &rules) {
    if (text.empty() || rules.empty()) return text;

    std::string out = text;
    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 8) {
        changed = false;
        for (const auto &rule : rules) {
            size_t pos = 0;
            while ((pos = out.find(rule.from, pos)) != std::string::npos) {
                out.replace(pos, rule.from.size(), rule.to);
                pos += rule.to.size();
                changed = true;
            }
        }
    }
    return out;
}

std::string StealthConfig::rewritePath(const std::string &text) {
    if (text.empty()) return text;
    std::vector<StealthPathRule> rules = snapshotRules();
    return rewritePathWithRules(text, rules);
}

bool StealthConfig::isHiddenTokenWithHost(const std::string &text, const std::string &hostPkg) {
    if (text.empty()) return false;
    if (!hostPkg.empty() && text.find(hostPkg) != std::string::npos) {
        return true;
    }

    static const char *const kHiddenTokens[] = {
            "/blackbox/",
            "libfortify_rt.so",
            "libfortifyscan.so",
            "libdobby",
            "libxdl",
            "libfrida",
            "frida-agent",
            "frida-server",
            "re.frida",
            "libgadget",
            "gum-js",
            "libhook.js",
            "libcore_rt",
            "libcore_init",
            "libsubstrate",
            "libmagisk",
            "lsposed",
            "edxposed",
            "zygisk",
            "/data/adb/",
            "/data/local/tmp/",
            "magisk",
            "supersu",
            "superuser",
            nullptr
    };

    for (int i = 0; kHiddenTokens[i] != nullptr; ++i) {
        if (text.find(kHiddenTokens[i]) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool StealthConfig::isHiddenToken(const std::string &text) {
    if (text.empty()) return false;

    std::string hostPkg;
    {
        std::lock_guard<std::mutex> lock(gLock);
        hostPkg = gIdentity.hostPkg;
    }
    return isHiddenTokenWithHost(text, hostPkg);
}

void StealthConfig::reset() {
    std::lock_guard<std::mutex> lock(gLock);
    gFlags = 0;
    gIdentity = StealthIdentity();
    gRules.clear();
}
