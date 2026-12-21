#ifndef FORTIFY_STEALTH_CONFIG_H
#define FORTIFY_STEALTH_CONFIG_H

#include <string>
#include <vector>

/*
 * StealthFlags: independent toggles controlled from Java (StealthManager).
 * Each bit enables one sanitization layer. Master switch = 0 flags.
 */
namespace StealthFlags {
    constexpr int MAPS       = 1 << 0; // /proc/self/maps + smaps
    constexpr int STATUS     = 1 << 1; // /proc/self/status + task/*/status
    constexpr int COMM       = 1 << 2; // /proc/self/comm + task/*/comm
    constexpr int STAT       = 1 << 3; // /proc/self/stat + task/*/stat
    constexpr int ENVIRON    = 1 << 4; // /proc/self/environ
    constexpr int HIDE_LIBS  = 1 << 5; // drop host/container library map lines
    constexpr int DL_ITERATE = 1 << 6; // dl_iterate_phdr filtering
    constexpr int DLADDR     = 1 << 7; // dladdr filtering
    constexpr int MOUNTINFO  = 1 << 8; // /proc/self/mountinfo + mounts
    constexpr int CMDLINE    = 1 << 9; // /proc/self/cmdline (incl. openat relative)
}

struct StealthIdentity {
    std::string hostPkg;          // e.g. unshield.suvo.app
    std::string guestPkg;         // e.g. com.target.app
    std::string guestProcess;     // e.g. com.target.app or com.target.app:remote
    std::string realGuestDataDir; // /data/user/0/<host>/blackbox/data/user/0/<guest>
    std::string fakeGuestDataDir; // /data/user/0/<guest>
    std::string realGuestApkPath; // /data/user/0/<host>/blackbox/data/app/<guest>/base.apk
    std::string fakeGuestApkPath; // /data/app/~~..==/<guest>-..==/base.apk
    std::string fakeGuestApkDir;  // /data/app/~~..==/<guest>-..==
    std::string hostDataDir;      // /data/user/0/<host>
    std::string hostApkDir;       // /data/app/~~..==/<host>-..==
};

struct StealthPathRule {
    std::string from;
    std::string to;
};

class StealthConfig {
public:
    static void setFlags(int flags);
    static int flags();
    static bool hasFlag(int flag);

    static void setIdentity(const StealthIdentity &id);
    static StealthIdentity identity();
    static std::string guestComm();
    static std::vector<StealthPathRule> snapshotRules();

    // Rewrites host/container paths into plausible guest paths.
    // Always returns a string (original when no rule matched).
    static std::string rewritePath(const std::string &text);
    static std::string rewritePathWithRules(const std::string &text,
                                            const std::vector<StealthPathRule> &rules);

    // True when text still contains a container/host-only marker after rewriting.
    static bool isHiddenToken(const std::string &text);
    static bool isHiddenTokenWithHost(const std::string &text, const std::string &hostPkg);

    static void reset();
};

#endif // FORTIFY_STEALTH_CONFIG_H
