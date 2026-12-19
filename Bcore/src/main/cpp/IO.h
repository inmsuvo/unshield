#ifndef VIRTUALM_IO_H
#define VIRTUALM_IO_H

#include <jni.h>
#include <string>
#include <vector>
#include "BoxCore.h"

class IO {
public:
    static void init(JNIEnv *env);

    struct RelocateInfo {
        std::string targetPath;
        std::string relocatePath;
    };

    static void addRule(const char *targetPath, const char *relocatePath);

    static jstring redirectPath(JNIEnv *env, jstring path);

    static jobject redirectPath(JNIEnv *env, jobject path);

    static const char *redirectPath(const char *__path);

    // Returns redirected path string if a rule matches, or empty string if unchanged.
    static std::string redirectPathCopy(const char *__path);

    // Reverse-maps a real /blackbox/ path back to its clean virtual path, or empty if unchanged.
    static std::string reverseRedirectPathCopy(const char *realPath);

    // Returns guest package name inferred from IO rules (e.g. "com.beta.pro"), or empty.
    static std::string getGuestPackageName();

    // Returns Linux 15-char comm name for guest process (last 15 chars of guest package name).
    static std::string getGuestCommName();
};

#endif
