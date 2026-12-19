#include <jni.h>
#include "JniHook.h"
#include "Log.h"
#include "ArtMethod.h"

static struct {
    int api_level;
    unsigned int art_field_size;
    int art_field_flags_offset;

    unsigned int art_method_size;
    int art_method_flags_offset;
    int art_method_native_offset;

    int class_flags_offset;

    jclass method_utils_class;
    jmethodID get_method_desc_id;
    jmethodID get_method_declaring_class_id;
    jmethodID get_method_name_id;

} HookEnv;

static const char *GetMethodDesc(JNIEnv *env, jobject javaMethod) {
    auto desc = reinterpret_cast<jstring>(env->CallStaticObjectMethod(HookEnv.method_utils_class,
                                                                      HookEnv.get_method_desc_id,
                                                                      javaMethod));
    return env->GetStringUTFChars(desc, JNI_FALSE);
}

static const char *GetMethodDeclaringClass(JNIEnv *env, jobject javaMethod) {
    auto desc = reinterpret_cast<jstring>(env->CallStaticObjectMethod(HookEnv.method_utils_class,
                                                                      HookEnv.get_method_declaring_class_id,
                                                                      javaMethod));
    return env->GetStringUTFChars(desc, JNI_FALSE);
}

static const char *GetMethodName(JNIEnv *env, jobject javaMethod) {
    auto desc = reinterpret_cast<jstring>(env->CallStaticObjectMethod(HookEnv.method_utils_class,
                                                                      HookEnv.get_method_name_id,
                                                                      javaMethod));
    return env->GetStringUTFChars(desc, JNI_FALSE);
}

inline static uint32_t GetAccessFlags(const char *art_method) {
    return *reinterpret_cast<const uint32_t *>(art_method + HookEnv.art_method_flags_offset);
}

inline static bool SetAccessFlags(char *art_method, uint32_t flags) {
    *reinterpret_cast<uint32_t *>(art_method + HookEnv.art_method_flags_offset) = flags;
    return true;
}

inline static bool AddAccessFlag(char *art_method, uint32_t flag) {
    uint32_t old_flag = GetAccessFlags(art_method);
    uint32_t new_flag = old_flag | flag;
    return new_flag != old_flag && SetAccessFlags(art_method, new_flag);
}

inline static bool ClearAccessFlag(char *art_method, uint32_t flag) {
    uint32_t old_flag = GetAccessFlags(art_method);
    uint32_t new_flag = old_flag & ~flag;
    return new_flag != old_flag && SetAccessFlags(art_method, new_flag);
}

inline static bool HasAccessFlag(char *art_method, uint32_t flag) {
    uint32_t flags = GetAccessFlags(art_method);
    ALOGD("AccessFlag:flags = 0x%x,flag = 0x%x", flags, flag);
    return (flags & flag) == flag;
}

inline static bool IsNativeMethod(char *art_method) {
    try {
        return HasAccessFlag(art_method, kAccNative);
    } catch (...) {
        ALOGD("NativeCore: Error checking native method flag, assuming not native");
        return false;
    }
}

inline static bool ClearFastNativeFlag(char *art_method) {
    return HookEnv.api_level < __ANDROID_API_P__ && ClearAccessFlag(art_method, kAccFastNative);
}

static void *GetArtMethod(JNIEnv *env, jclass clazz, jmethodID methodId) {
    if (!env || !clazz || !methodId) return nullptr;
    if (HookEnv.api_level >= __ANDROID_API_Q__) {
        jclass executable = env->FindClass("java/lang/reflect/Executable");
        if (!executable) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        jfieldID artId = env->GetFieldID(executable, "artMethod", "J");
        if (!artId) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(executable);
            return nullptr;
        }
        jobject method = env->ToReflectedMethod(clazz, methodId, true);
        if (!method || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (method) env->DeleteLocalRef(method);
            env->DeleteLocalRef(executable);
            return nullptr;
        }
        void *res = reinterpret_cast<void *>(env->GetLongField(method, artId));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            res = nullptr;
        }
        env->DeleteLocalRef(method);
        env->DeleteLocalRef(executable);
        return res;
    } else {
        return methodId;
    }
}

static void *GetFieldMethod(JNIEnv *env, jobject field) {
    if (!env || !field) return nullptr;
    if (HookEnv.api_level >= __ANDROID_API_Q__) {
        jclass fieldClass = env->FindClass("java/lang/reflect/Field");
        if (!fieldClass) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        jmethodID getArtField = env->GetMethodID(fieldClass, "getArtField", "()J");
        if (!getArtField) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(fieldClass);
            return nullptr;
        }
        void *res = reinterpret_cast<void *>(env->CallLongMethod(field, getArtField));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            res = nullptr;
        }
        env->DeleteLocalRef(fieldClass);
        return res;
    } else {
        return env->FromReflectedField(field);
    }
}

bool CheckFlags(void *artMethod) {
    if (!artMethod || HookEnv.art_method_flags_offset <= 0) {
        return false;
    }
    char *method = static_cast<char *>(artMethod);
    try {
        if (!HasAccessFlag(method, kAccNative)) {
            ALOGD("Method is not native, skipping hook");
            return false;
        }
        ClearFastNativeFlag(method);
        return true;
    } catch (...) {
        ALOGD("Error checking method flags, assuming not native");
        return false;
    }
}

void JniHook::HookJniFun(JNIEnv *env, jobject java_method, void *new_fun,
                         void **orig_fun, bool is_static) {
    if (!HookEnv.method_utils_class) {
        return;
    }
    const char *class_name = GetMethodDeclaringClass(env, java_method);
    const char *method_name = GetMethodName(env, java_method);
    const char *sign = GetMethodDesc(env, java_method);
    HookJniFun(env, class_name, method_name, sign, new_fun, orig_fun, is_static);
}

void
JniHook::HookJniFun(JNIEnv *env, const char *class_name, const char *method_name, const char *sign,
                    void *new_fun, void **orig_fun, bool is_static) {
    if (HookEnv.art_method_native_offset == 0 || HookEnv.art_method_flags_offset == 0) {
        return;
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    jclass clazz = env->FindClass(class_name);
    if (!clazz) {
        ALOGD("findClass fail: %s %s", class_name, method_name);
        env->ExceptionClear();
        return;
    }
    jmethodID method = nullptr;
    if (is_static) {
        method = env->GetStaticMethodID(clazz, method_name, sign);
    } else {
        method = env->GetMethodID(clazz, method_name, sign);
    }
    if (!method) {
        env->ExceptionClear();
        ALOGD("get method id fail: %s %s", class_name, method_name);
        return;
    }
    JNINativeMethod gMethods[] = {
            {method_name, sign, (void *) new_fun},
    };

    auto artMethod = reinterpret_cast<uintptr_t *>(GetArtMethod(env, clazz, method));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    if (!artMethod) {
        ALOGE("get art method fail. class: %s, method: %s", class_name, method_name);
        return;
    }
    if (!CheckFlags(artMethod)) {
        ALOGD("Skipping hook for non-native method: %s.%s", class_name, method_name);
        return;
    }
    *orig_fun = reinterpret_cast<void *>(artMethod[HookEnv.art_method_native_offset]);
    if (env->RegisterNatives(clazz, gMethods, 1) < 0) {
        ALOGE("jni hook error. class: %s, method: %s", class_name, method_name);
        env->ExceptionClear();
        return;
    }

    if (HookEnv.api_level == __ANDROID_API_O__ || HookEnv.api_level == __ANDROID_API_O_MR1__) {
        AddAccessFlag((char *) artMethod, kAccFastNative);
    }
    ALOGD("register class: %s, method: %s success!", class_name, method_name);
}

__attribute__((section (".mytext")))  JNICALL void native_offset
        (JNIEnv *env, jclass obj) {
}

__attribute__((section (".mytext")))  JNICALL void native_offset2
        (JNIEnv *env, jclass obj) {
}

__attribute__((section (".mytext")))  JNICALL void set_method_accessible
        (JNIEnv *env, jclass obj, jclass clazz, jobject method) {
    if (HookEnv.art_method_flags_offset <= 0 || !method) return;
    jmethodID methodId = env->FromReflectedMethod(method);
    char *art_method = static_cast<char *>(GetArtMethod(env, clazz, methodId));
    if (!art_method) return;
    AddAccessFlag(art_method, kAccPublic);
    if (HookEnv.api_level >= __ANDROID_API_Q__) {
        AddAccessFlag(art_method, kAccPublicApi);
    }
}

__attribute__((section (".mytext")))  JNICALL void set_field_accessible
        (JNIEnv *env, jclass obj, jclass clazz, jobject field) {
    if (HookEnv.art_field_flags_offset <= 0 || !field) return;
    char *artField = static_cast<char *>(GetFieldMethod(env, field));
    if (!artField) return;
    uint32_t *flagsPtr = reinterpret_cast<uint32_t *>(artField + HookEnv.art_field_flags_offset);
    uint32_t f = *flagsPtr | kAccPublic;
    if (HookEnv.api_level >= __ANDROID_API_Q__) {
        f |= kAccPublicApi;
    }
    f &= ~kAccFinal;
    *flagsPtr = f;
}

void registerNative(JNIEnv *env) {
    jclass clazz = env->FindClass("top/niunaijun/jnihook/jni/JniHook");
    if (!clazz) {
        env->ExceptionClear();
        return;
    }
    JNINativeMethod gMethods[] = {
            {"nativeOffset",  "()V",                                            (void *) native_offset},
            {"nativeOffset2", "()V",                                            (void *) native_offset2},
            {"setAccessible", "(Ljava/lang/Class;Ljava/lang/reflect/Method;)V", (void *) set_method_accessible},
            {"setAccessible", "(Ljava/lang/Class;Ljava/lang/reflect/Field;)V",  (void *) set_field_accessible},
    };
    if (env->RegisterNatives(clazz, gMethods, sizeof(gMethods) / sizeof(gMethods[0])) < 0) {
        ALOGE("jni register error.");
        env->ExceptionClear();
    }
}

void JniHook::InitJniHook(JNIEnv *env, int api_level) {
    registerNative(env);
    HookEnv.api_level = api_level;

    jclass clazz = env->FindClass("top/niunaijun/jnihook/jni/JniHook");
    if (!clazz) {
        env->ExceptionClear();
        ALOGE("init jni hook error. JniHook class not found!");
        return;
    }
    jmethodID nativeOffsetId = env->GetStaticMethodID(clazz, "nativeOffset", "()V");
    jmethodID nativeOffset2Id = env->GetStaticMethodID(clazz, "nativeOffset2", "()V");

    jfieldID nativeOffsetFieldId = env->GetStaticFieldID(clazz, "NATIVE_OFFSET", "I");
    jfieldID nativeOffsetField2Id = env->GetStaticFieldID(clazz, "NATIVE_OFFSET_2", "I");

    void *nativeOffsetField = GetFieldMethod(env, env->ToReflectedField(clazz, nativeOffsetFieldId,
                                                                        true));
    void *nativeOffsetField2 = GetFieldMethod(env, env->ToReflectedField(clazz, nativeOffsetField2Id,
                                                                         true));
    if (!nativeOffsetField || !nativeOffsetField2 || nativeOffsetField2 <= nativeOffsetField) {
        ALOGE("init jni hook error. invalid ArtField layout!");
        return;
    }
    HookEnv.art_field_size = (unsigned int) ((size_t) nativeOffsetField2 - (size_t) nativeOffsetField);

    void *nativeOffset = GetArtMethod(env, clazz, nativeOffsetId);
    void *nativeOffset2 = GetArtMethod(env, clazz, nativeOffset2Id);
    if (!nativeOffset || !nativeOffset2 || nativeOffset2 <= nativeOffset) {
        ALOGE("init jni hook error. invalid ArtMethod layout!");
        return;
    }
    HookEnv.art_method_size = (unsigned int) ((size_t) nativeOffset2 - (size_t) nativeOffset);

    size_t ptrSlots = HookEnv.art_method_size / sizeof(uintptr_t);
    auto artMethod = reinterpret_cast<uintptr_t *>(nativeOffset);
    size_t idx = 0;
    for (idx = 0; idx < ptrSlots; ++idx) {
        if (reinterpret_cast<void *>(artMethod[idx]) == native_offset) {
            HookEnv.art_method_native_offset = (int) idx;
            break;
        }
    }
    if (idx == ptrSlots) {
        ALOGE("init jni hook error. art_method_native_offset not found!");
        return;
    }

    const uint32_t baseMethodFlags = kAccPublic | kAccStatic | kAccNative | kAccFinal;
    uint32_t exactMethodFlags = baseMethodFlags;
    if (api_level >= __ANDROID_API_Q__) {
        exactMethodFlags |= kAccPublicApi;
    }
    if (api_level >= __ANDROID_API_S__) {
        exactMethodFlags |= kAccNterpInvokeFastPathFlag;
    }

    size_t u32MethodSlots = HookEnv.art_method_size / sizeof(uint32_t);
    char *start = reinterpret_cast<char *>(artMethod);
    int foundMethodFlagsOffset = 0;
    // Pass 1: exact match
    for (size_t i = 1; i < u32MethodSlots; ++i) {
        uint32_t value = *(uint32_t *) (start + i * sizeof(uint32_t));
        if (value == exactMethodFlags) {
            foundMethodFlagsOffset = (int) (i * sizeof(uint32_t));
            break;
        }
    }
    // Pass 2: Android 14/15/16+ resilient low-16-bit Java access flags match
    if (foundMethodFlagsOffset == 0) {
        for (size_t i = 1; i < u32MethodSlots; ++i) {
            uint32_t value = *(uint32_t *) (start + i * sizeof(uint32_t));
            if ((value & 0xFFFFu) == baseMethodFlags) {
                foundMethodFlagsOffset = (int) (i * sizeof(uint32_t));
                break;
            }
        }
    }
    if (foundMethodFlagsOffset == 0) {
        ALOGE("init jni hook error. art_method_flags_offset not found!");
        return;
    }
    HookEnv.art_method_flags_offset = foundMethodFlagsOffset;

    const uint32_t baseFieldFlags = kAccPublic | kAccStatic | kAccFinal;
    uint32_t exactFieldFlags = baseFieldFlags;
    if (api_level >= __ANDROID_API_Q__) {
        exactFieldFlags |= kAccPublicApi;
    }
    size_t u32FieldSlots = HookEnv.art_field_size / sizeof(uint32_t);
    char *fieldStart = reinterpret_cast<char *>(nativeOffsetField);
    int foundFieldFlagsOffset = 0;
    for (size_t i = 1; i < u32FieldSlots; ++i) {
        uint32_t value = *(uint32_t *) (fieldStart + i * sizeof(uint32_t));
        if (value == exactFieldFlags) {
            foundFieldFlagsOffset = (int) (i * sizeof(uint32_t));
            break;
        }
    }
    if (foundFieldFlagsOffset == 0) {
        for (size_t i = 1; i < u32FieldSlots; ++i) {
            uint32_t value = *(uint32_t *) (fieldStart + i * sizeof(uint32_t));
            if ((value & 0xFFFFu) == baseFieldFlags) {
                foundFieldFlagsOffset = (int) (i * sizeof(uint32_t));
                break;
            }
        }
    }
    if (foundFieldFlagsOffset == 0) {
        ALOGE("init jni hook error. art_field_flags_offset not found!");
        return;
    }
    HookEnv.art_field_flags_offset = foundFieldFlagsOffset;

    jclass methodUtilsLocal = env->FindClass("top/niunaijun/jnihook/MethodUtils");
    if (methodUtilsLocal) {
        HookEnv.method_utils_class = (jclass) env->NewGlobalRef(methodUtilsLocal);
        env->DeleteLocalRef(methodUtilsLocal);
        HookEnv.get_method_desc_id = env->GetStaticMethodID(HookEnv.method_utils_class, "getDesc",
                                                            "(Ljava/lang/reflect/Method;)Ljava/lang/String;");
        HookEnv.get_method_declaring_class_id = env->GetStaticMethodID(HookEnv.method_utils_class,
                                                                       "getDeclaringClass",
                                                                       "(Ljava/lang/reflect/Method;)Ljava/lang/String;");
        HookEnv.get_method_name_id = env->GetStaticMethodID(HookEnv.method_utils_class, "getMethodName",
                                                            "(Ljava/lang/reflect/Method;)Ljava/lang/String;");
    }
}
