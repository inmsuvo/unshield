#include "IO.h"
#include "Log.h"
#include <cstring>
#include <cstdlib>
#include <mutex>

jmethodID getAbsolutePathMethodId;

static std::vector<IO::RelocateInfo> relocate_rule;
static std::mutex relocate_mutex;
static std::string s_guest_pkg;

static bool is_blocked_resource_path(const char *path) {
    if (!path) return false;
    if (strstr(path, "resource-cache")) return true;
    if (strstr(path, "@idmap")) return true;
    if (strstr(path, "data@resource-cache@")) return true;
    if (strstr(path, ".frro")) return true;
    if (strstr(path, "systemui")) return true;
    return false;
}

static bool is_preferred_virtual_target(const std::string &candidate, const std::string &current) {
    if (current.empty()) return true;
    bool candUser0 = candidate.rfind("/data/user/", 0) == 0 || candidate.rfind("/data/app/", 0) == 0;
    bool currUser0 = current.rfind("/data/user/", 0) == 0 || current.rfind("/data/app/", 0) == 0;
    if (candUser0 != currUser0) return candUser0;
    return candidate.size() > current.size();
}

std::string IO::redirectPathCopy(const char *__path) {
    if (!__path || __path[0] == '\0') {
        return std::string();
    }
    if (is_blocked_resource_path(__path)) {
        return "/dev/null";
    }
    if (strstr(__path, "/blackbox/")) {
        return std::string();
    }

    std::lock_guard<std::mutex> lock(relocate_mutex);
    for (const auto &info : relocate_rule) {
        if (info.targetPath.empty()) continue;
        const char *pos = strstr(__path, info.targetPath.c_str());
        if (pos) {
            std::string result(__path);
            size_t idx = 0;
            while ((idx = result.find(info.targetPath, idx)) != std::string::npos) {
                result.replace(idx, info.targetPath.size(), info.relocatePath);
                idx += info.relocatePath.size();
            }
            return result;
        }
    }
    return std::string();
}

std::string IO::reverseRedirectPathCopy(const char *realPath) {
    if (!realPath || realPath[0] == '\0') {
        return std::string();
    }
    if (!strstr(realPath, "/blackbox/")) {
        return std::string();
    }

    std::string bestReloc;
    std::string bestTarget;
    size_t realLen = strlen(realPath);

    {
        std::lock_guard<std::mutex> lock(relocate_mutex);
        for (const auto &info : relocate_rule) {
            if (info.relocatePath.empty() || info.targetPath.empty()) continue;
            // Skip fake root-block rules like /sbin/su -> /sbin/su-fake
            if (info.relocatePath.find("/blackbox/") == std::string::npos) continue;
            size_t rlen = info.relocatePath.size();
            if (rlen > realLen) continue;
            if (strncmp(realPath, info.relocatePath.c_str(), rlen) == 0 &&
                (realPath[rlen] == '\0' || realPath[rlen] == '/')) {
                if (rlen > bestReloc.size() ||
                    (rlen == bestReloc.size() && is_preferred_virtual_target(info.targetPath, bestTarget))) {
                    bestReloc = info.relocatePath;
                    bestTarget = info.targetPath;
                }
            }
        }
    }

    if (!bestReloc.empty()) {
        std::string out(bestTarget);
        out.append(realPath + bestReloc.size());
        return out;
    }

    // Generic fallback if a /blackbox/data/... path wasn't in exact rule prefix
    const char *bb = strstr(realPath, "/blackbox/data/");
    if (bb) {
        return std::string(bb + 9); // starts with "/data/..."
    }
    return std::string();
}

std::string IO::getGuestPackageName() {
    std::lock_guard<std::mutex> lock(relocate_mutex);
    return s_guest_pkg;
}

std::string IO::getGuestCommName() {
    std::string pkg = getGuestPackageName();
    if (pkg.empty()) return std::string();
    if (pkg.size() <= 15) return pkg;
    return pkg.substr(pkg.size() - 15);
}

const char *IO::redirectPath(const char *__path) {
    std::string redirected = redirectPathCopy(__path);
    if (redirected.empty()) {
        return __path;
    }
    if (redirected == "/dev/null") {
        return "/dev/null";
    }
    char *ret = (char *) malloc(redirected.size() + 1);
    if (!ret) {
        return __path;
    }
    memcpy(ret, redirected.c_str(), redirected.size() + 1);
    return ret;
}

jstring IO::redirectPath(JNIEnv *env, jstring path) {
    return BoxCore::redirectPathString(env, path);
}

jobject IO::redirectPath(JNIEnv *env, jobject path) {
    return BoxCore::redirectPathFile(env, path);
}

void IO::addRule(const char *targetPath, const char *relocatePath) {
    if (!targetPath || !relocatePath || targetPath[0] == '\0' || relocatePath[0] == '\0') {
        return;
    }
    std::lock_guard<std::mutex> lock(relocate_mutex);
    if (s_guest_pkg.empty() && strstr(relocatePath, "/blackbox/") != nullptr) {
        const char *p = nullptr;
        if (strncmp(targetPath, "/data/user/0/", 13) == 0) {
            p = targetPath + 13;
        } else if (strncmp(targetPath, "/data/data/", 11) == 0) {
            p = targetPath + 11;
        }
        if (p && p[0] != '\0') {
            const char *slash = strchr(p, '/');
            std::string pkg = slash ? std::string(p, (size_t) (slash - p)) : std::string(p);
            if (!pkg.empty() && pkg.find('.') != std::string::npos) {
                s_guest_pkg = pkg;
            }
        }
    }
    for (const auto &existing : relocate_rule) {
        if (existing.targetPath == targetPath) {
            return;
        }
    }
    IO::RelocateInfo info;
    info.targetPath = targetPath;
    info.relocatePath = relocatePath;
    relocate_rule.push_back(std::move(info));
}

void IO::init(JNIEnv *env) {
    jclass tmpFile = env->FindClass("java/io/File");
    getAbsolutePathMethodId = env->GetMethodID(tmpFile, "getAbsolutePath", "()Ljava/lang/String;");
}
