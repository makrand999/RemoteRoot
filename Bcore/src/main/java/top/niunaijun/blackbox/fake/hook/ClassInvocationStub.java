package top.niunaijun.blackbox.fake.hook;

import android.text.TextUtils;
import android.util.Log;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.utils.MethodParameterUtils;


public abstract class ClassInvocationStub implements InvocationHandler, IInjectHook {
    public static final String TAG = ClassInvocationStub.class.getSimpleName();

    private final Map<String, MethodHook> mMethodHookMap = new HashMap<>();
    private final Map<String, MethodHook> mDynamicMethodHookMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> mMethodHits = new ConcurrentHashMap<>();
    private final AtomicLong mTotalHits = new AtomicLong(0);
    private volatile boolean mHookEnabled = true;
    private Object mBase;
    private Object mProxyInvocation;
    private boolean onlyProxy;

    public void setHookEnabled(boolean enabled) {
        mHookEnabled = enabled;
    }

    public boolean isHookEnabled() {
        return mHookEnabled;
    }

    public long getTotalHits() {
        return mTotalHits.get();
    }

    public Map<String, Long> snapshotMethodHits() {
        Map<String, Long> out = new HashMap<>();
        for (Map.Entry<String, AtomicLong> e : mMethodHits.entrySet()) {
            out.put(e.getKey(), e.getValue().get());
        }
        return out;
    }

    public List<String> getHookedMethodNames() {
        List<String> names = new ArrayList<>();
        names.addAll(mMethodHookMap.keySet());
        for (String dyn : mDynamicMethodHookMap.keySet()) {
            if (!names.contains(dyn)) names.add(dyn);
        }
        Collections.sort(names);
        return names;
    }

    public String getBaseClassName() {
        return mBase != null ? mBase.getClass().getName() : "";
    }

    private void recordHit(String methodName) {
        mTotalHits.incrementAndGet();
        if (methodName != null) {
            mMethodHits.computeIfAbsent(methodName, k -> new AtomicLong(0)).incrementAndGet();
        }
    }

    protected abstract Object getWho();

    protected abstract void inject(Object baseInvocation, Object proxyInvocation);

    protected void onBindMethod() {

    }

    protected Object getProxyInvocation() {
        return mProxyInvocation;
    }

    protected Object getBase() {
        return mBase;
    }

    protected void onlyProxy(boolean o) {
        onlyProxy = o;
    }

    @Override
    public void injectHook() {
        mBase = getWho();
        
        if (mBase == null) {
            return;
        }
        mProxyInvocation = Proxy.newProxyInstance(mBase.getClass().getClassLoader(), MethodParameterUtils.getAllInterface(mBase.getClass()), this);
        NativeCore.safeRegisterStealthClassAlias(mProxyInvocation.getClass(), mBase.getClass().getName(), true);
        if (!onlyProxy) {
            inject(mBase, mProxyInvocation);
        }

        onBindMethod();
        Class<?>[] declaredClasses = this.getClass().getDeclaredClasses();
        for (Class<?> declaredClass : declaredClasses) {
            initAnnotation(declaredClass);
        }
        ScanClass scanClass = this.getClass().getAnnotation(ScanClass.class);
        if (scanClass != null) {
            for (Class<?> aClass : scanClass.value()) {
                for (Class<?> declaredClass : aClass.getDeclaredClasses()) {
                    initAnnotation(declaredClass);
                }
            }
        }
    }

    protected void initAnnotation(Class<?> clazz) {
        ProxyMethod proxyMethod = clazz.getAnnotation(ProxyMethod.class);
        if (proxyMethod != null) {
            final String name = proxyMethod.value();
            if (!TextUtils.isEmpty(name)) {
                try {
                    addMethodHook(name, (MethodHook) clazz.newInstance());
                } catch (Throwable t) {
                    t.printStackTrace();
                }
            }
        }
        ProxyMethods proxyMethods = clazz.getAnnotation(ProxyMethods.class);
        if (proxyMethods != null) {
            String[] value = proxyMethods.value();
            for (String name : value) {
                try {
                    addMethodHook(name, (MethodHook) clazz.newInstance());
                } catch (Throwable t) {
                    t.printStackTrace();
                }
            }
        }
    }

    protected void addMethodHook(MethodHook methodHook) {
        mMethodHookMap.put(methodHook.getMethodName(), methodHook);
    }

    protected void addMethodHook(String name, MethodHook methodHook) {
        mMethodHookMap.put(name, methodHook);
    }

    public void addDynamicMethodHook(String name, MethodHook methodHook) {
        if (name != null && methodHook != null) {
            mDynamicMethodHookMap.put(name, methodHook);
        }
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String methodName = method.getName();
        if (!mHookEnabled) {
            try {
                return method.invoke(mBase, args);
            } catch (java.lang.reflect.InvocationTargetException ite) {
                throw ite.getCause() != null ? ite.getCause() : ite;
            } catch (Throwable e) {
                throw e.getCause() != null ? e.getCause() : e;
            }
        }
        MethodHook dynamicHook = mDynamicMethodHookMap.get(methodName);
        if (dynamicHook == null) {
            dynamicHook = mDynamicMethodHookMap.get("*");
        }
        if (dynamicHook != null && dynamicHook.isEnable()) {
            recordHit(methodName);
            Object dynBefore = dynamicHook.beforeHook(mBase, method, args);
            if (dynBefore != null) {
                return dynBefore;
            }
            Object dynResult = dynamicHook.hook(mBase, method, args);
            return dynamicHook.afterHook(dynResult);
        }

        MethodHook methodHook = mMethodHookMap.get(methodName);
        if (methodHook == null || !methodHook.isEnable()) {
            try {
                return method.invoke(mBase, args);
            } catch (Throwable e) {
                throw e.getCause() != null ? e.getCause() : e;
            }
        }

        recordHit(methodName);
        Object result = methodHook.beforeHook(mBase, method, args);
        if (result != null) {
            return result;
        }
        result = methodHook.hook(mBase, method, args);
        result = methodHook.afterHook(result);
        return result;
    }
}
