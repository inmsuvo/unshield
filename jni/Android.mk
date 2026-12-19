LOCAL_PATH := $(call my-dir)

SG_CPP_HARDEN := -std=c++14 -O2 -g0 -fvisibility=hidden -fvisibility-inlines-hidden \
                 -fno-rtti -fno-exceptions \
                 -fomit-frame-pointer \
                 -fno-unwind-tables -fno-asynchronous-unwind-tables \
                 -ffunction-sections -fdata-sections \
                 -fstack-protector-strong \
                 -D_FORTIFY_SOURCE=2 -DNDEBUG

SG_SEED := $(shell od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -d ' \n' || echo 2654435761)
SG_CPP_HARDEN += -DSG_BUILD_SEED=$(SG_SEED)u

ifneq ($(AMICE_PLUGIN),)
  SG_CPP_HARDEN += -fpass-plugin=$(AMICE_PLUGIN)
else ifeq ($(USE_OLLVM),1)
  SG_CPP_HARDEN += -mllvm -fla \
                   -mllvm -sub -mllvm -sub_loop=3 \
                   -mllvm -bcf -mllvm -bcf_prob=40 -mllvm -bcf_loop=2 \
                   -mllvm -split -mllvm -split_num=3
endif

SG_LD_HARDEN := -Wl,--version-script=$(LOCAL_PATH)/export_jni_only.map \
                -Wl,-s -Wl,--gc-sections -Wl,--icf=all -Wl,--exclude-libs,ALL \
                -Wl,--build-id=none -Wl,--hash-style=gnu \
                -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384

# Memory-scanner native engine for Unshield PVM Inspector
include $(CLEAR_VARS)
LOCAL_MODULE    := fortifyscan
LOCAL_SRC_FILES := memory_scanner.cpp
LOCAL_LDLIBS    := -llog
LOCAL_CPPFLAGS  := $(SG_CPP_HARDEN)
LOCAL_LDFLAGS   := $(SG_LD_HARDEN)
include $(BUILD_SHARED_LIBRARY)
