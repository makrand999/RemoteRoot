#ifndef BLACKBOX_PROXY_STEALTH_HOOK_H
#define BLACKBOX_PROXY_STEALTH_HOOK_H

#include "BaseHook.h"
#include <jni.h>

class ProxyStealthHook : public BaseHook {
public:
    static void init(JNIEnv *env);
    static void registerClassAlias(JNIEnv *env, jclass clazz, jstring spoofedName, jboolean isProxy);
    static bool isActive();
    static void setActive(bool active);
};

#endif
