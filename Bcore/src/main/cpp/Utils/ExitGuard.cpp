#include <android/log.h>
#include "ExitGuard.h"

#define LOG_TAG "ExitGuard"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

/*
 * Exit blocking DISABLED by design.
 * Hacker wants the app to believe it is a real device — not force it to stay alive
 * after a successful detect. Detection surface is fixed elsewhere (props, files,
 * Build, path spoof, telephony).
 */
extern "C" void ExitGuard_setEnabled(int enabled) {
    (void)enabled;
}

extern "C" void ExitGuard_install() {
    LOGD("ExitGuard: install is a no-op (detect-spoof only, no exit block)");
}
