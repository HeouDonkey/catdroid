package dev.catdroid.agent.binder;

import android.os.Build;
import android.os.IBinder;

import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import sun.misc.Unsafe;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Pure-Java Hidden API bypass using dynamic Unsafe + MethodHandle ART layout discovery
 * (zero hardcoded offsets), plus an M1 diagnostic spike against android.os.ServiceManager.
 */
public final class HiddenApiBypass {

    private static volatile boolean sExempted;
    private static volatile String sActiveStrategy;
    private static DiscoveryResult sCachedDiscovery;

    private HiddenApiBypass() {
    }

    /**
     * Reference class on the app classpath used strictly to measure ART's in-memory
     * Executable.artMethod, MethodHandle.artFieldOrMethod, and Class.methods offsets dynamically.
     */
    public static final class NeverCall {
        private static void a() {
        }

        private static void b() {
        }

        public static Object stubStaticNoArg() {
            return null;
        }
    }

    private static final class DiscoveryResult {
        boolean unsafeOk;
        long execArtMethodOffset = -1;
        long mhArtFieldOffset = -1;
        long classMethodsOffset = -1;
        long artMethodSize = -1;
        long artMethodBias = -1;
        int neverCallCount = -1;
        String invokeMode;
        String error;

        JSONObject toJson() throws JSONException {
            JSONObject o = new JSONObject();
            o.put("unsafe_ok", unsafeOk);
            o.put("exec_art_method_offset", execArtMethodOffset);
            o.put("mh_art_field_offset", mhArtFieldOffset);
            o.put("methods_field_offset", classMethodsOffset);
            o.put("art_method_size", artMethodSize);
            o.put("art_method_bias", artMethodBias);
            o.put("never_call_count", neverCallCount);
            if (invokeMode != null) {
                o.put("invoke_mode", invokeMode);
            }
            if (error != null) {
                o.put("discovery_error", error);
            }
            return o;
        }
    }

    public static String getActiveStrategy() {
        return sActiveStrategy;
    }

    private static boolean verifyExempted() {
        try {
            Class<?> vmRuntimeCls = Class.forName("dalvik.system.VMRuntime");
            Method exempt = vmRuntimeCls.getDeclaredMethod("setHiddenApiExemptions", String[].class);
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Method getService = smCls.getDeclaredMethod("getService", String.class);
            return exempt != null && getService != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static synchronized boolean exemptAll(JSONObject diagOut) {
        if (sExempted) {
            if (diagOut != null) {
                try {
                    if (sCachedDiscovery != null) {
                        diagOut.put("discovery", sCachedDiscovery.toJson());
                    }
                    diagOut.put("exempted", true);
                    diagOut.put("strategy", "cached");
                    diagOut.put("active_strategy", sActiveStrategy != null ? sActiveStrategy : "unknown");
                } catch (JSONException ignored) {
                }
            }
            return true;
        }

        DiscoveryResult disc = new DiscoveryResult();
        JSONArray attempts = new JSONArray();
        Throwable lastError = null;
        String[] strategies = new String[]{"unsafe_dynamic", "double_reflection", "direct_reflection"};

        for (String strategy : strategies) {
            JSONObject attempt = new JSONObject();
            try {
                attempt.put("strategy", strategy);
                String vmRuntimeClass;
                if ("unsafe_dynamic".equals(strategy)) {
                    vmRuntimeClass = tryUnsafeDynamic(disc);
                } else if ("double_reflection".equals(strategy)) {
                    vmRuntimeClass = tryDoubleReflection();
                } else {
                    vmRuntimeClass = tryDirectReflection();
                }
                attempt.put("ok", true);
                attempts.put(attempt);

                sExempted = true;
                sActiveStrategy = strategy;
                sCachedDiscovery = disc;
                if (diagOut != null) {
                    diagOut.put("discovery", disc.toJson());
                    diagOut.put("attempts", attempts);
                    diagOut.put("exempted", true);
                    diagOut.put("strategy", strategy);
                    diagOut.put("active_strategy", strategy);
                    diagOut.put("vm_runtime_class", vmRuntimeClass);
                }
                return true;
            } catch (Throwable t) {
                Throwable root = unwrap(t);
                lastError = root;
                if ("unsafe_dynamic".equals(strategy)) {
                    disc.error = root.getClass().getName() + ": " + root.getMessage();
                }
                try {
                    attempt.put("ok", false);
                    attempt.put("error", JsonUtil.errorObject(root));
                    attempts.put(attempt);
                } catch (JSONException ignored) {
                }
            }
        }

        sCachedDiscovery = disc;
        if (diagOut != null) {
            try {
                diagOut.put("discovery", disc.toJson());
                diagOut.put("attempts", attempts);
                diagOut.put("exempted", false);
                diagOut.put("active_strategy", JSONObject.NULL);
                if (lastError != null) {
                    diagOut.put("error", JsonUtil.errorObject(lastError));
                }
            } catch (JSONException ignored) {
            }
        }
        return false;
    }

    private static String tryUnsafeDynamic(DiscoveryResult disc) throws Exception {
        Unsafe unsafe = acquireUnsafe();
        disc.unsafeOk = true;

        Method ma = NeverCall.class.getDeclaredMethod("a");
        Method mb = NeverCall.class.getDeclaredMethod("b");
        Method mc = NeverCall.class.getDeclaredMethod("stubStaticNoArg");
        Constructor<NeverCall> ctor = NeverCall.class.getDeclaredConstructor();
        ma.setAccessible(true);
        mb.setAccessible(true);
        mc.setAccessible(true);
        ctor.setAccessible(true);

        MethodHandles.Lookup lookup = MethodHandles.lookup();
        MethodHandle mhA = lookup.unreflect(ma);
        MethodHandle mhB = lookup.unreflect(mb);

        // 1. Dynamically locate Executable.artMethod and MethodHandle.artFieldOrMethod offsets.
        long[] pairOffsets = findMatchingNativePtrOffsets(unsafe, ma, mb, mhA, mhB);
        disc.execArtMethodOffset = pairOffsets[0];
        disc.mhArtFieldOffset = pairOffsets[1];

        long ptrA = unsafe.getLong(ma, disc.execArtMethodOffset);
        long ptrB = unsafe.getLong(mb, disc.execArtMethodOffset);
        long ptrC = unsafe.getLong(mc, disc.execArtMethodOffset);
        long ptrCtor = unsafe.getLong(ctor, disc.execArtMethodOffset);

        long[] ptrs = new long[]{ptrA, ptrB, ptrC, ptrCtor};
        Arrays.sort(ptrs);

        long minDiff = Long.MAX_VALUE;
        for (int i = 1; i < ptrs.length; i++) {
            long diff = ptrs[i] - ptrs[i - 1];
            if (diff > 0 && diff < minDiff) {
                minDiff = diff;
            }
        }
        if (minDiff == Long.MAX_VALUE || minDiff <= 0 || minDiff > 256) {
            throw new IllegalStateException("Unexpected ArtMethod stride: " + minDiff);
        }
        disc.artMethodSize = minDiff;

        // 2. Locate Class.methods without reading unknown native addresses: check heap longs near ptrs[0].
        long minPtr = ptrs[0];
        long maxPtr = ptrs[ptrs.length - 1];
        disc.classMethodsOffset = findClassMethodsOffset(unsafe, NeverCall.class, minPtr, maxPtr);

        long neverMethodsPtr = unsafe.getLong(NeverCall.class, disc.classMethodsOffset);
        disc.neverCallCount = unsafe.getInt(neverMethodsPtr);
        disc.artMethodBias = minPtr - neverMethodsPtr;
        sCachedDiscovery = disc;

        // 3. Locate VMRuntime.getRuntime() & VMRuntime.setHiddenApiExemptions(String[])
        Class<?> vmRuntimeCls = Class.forName("dalvik.system.VMRuntime");
        ResolvedArtMethod getRuntime = findArtMethod(unsafe, lookup, mc, disc, vmRuntimeCls, "getRuntime", 0);
        ResolvedArtMethod setExempt = findArtMethod(unsafe, lookup, mc, disc, vmRuntimeCls, "setHiddenApiExemptions", 1);

        if (getRuntime == null || setExempt == null) {
            throw new IllegalStateException("Failed to locate VMRuntime methods: getRuntime="
                    + (getRuntime != null) + " setHiddenApiExemptions=" + (setExempt != null));
        }

        // 4. Invoke materialized Executable methods directly (MethodHandles.reflectAs bypasses hidden API lookup checks).
        getRuntime.method.setAccessible(true);
        Object vmRuntime = getRuntime.method.invoke(null);
        setExempt.method.setAccessible(true);
        setExempt.method.invoke(vmRuntime, (Object) new String[]{"L"});
        disc.invokeMode = "reflect_as_invoke";
        if (!verifyExempted()) {
            throw new IllegalStateException("Post-exemption reflection check failed");
        }
        return vmRuntime != null ? vmRuntime.getClass().getName() : "null";
    }

    private static String tryDoubleReflection() throws Exception {
        Method forName = Class.class.getDeclaredMethod("forName", String.class);
        Method getDeclaredMethod = Class.class.getDeclaredMethod(
                "getDeclaredMethod", String.class, Class[].class);
        Class<?> vmRuntimeCls = (Class<?>) forName.invoke(null, "dalvik.system.VMRuntime");
        Method getRuntime = (Method) getDeclaredMethod.invoke(
                vmRuntimeCls, "getRuntime", new Class<?>[0]);
        Method setExempt = (Method) getDeclaredMethod.invoke(
                vmRuntimeCls, "setHiddenApiExemptions", new Class<?>[]{String[].class});
        getRuntime.setAccessible(true);
        setExempt.setAccessible(true);
        Object vmRuntime = getRuntime.invoke(null);
        setExempt.invoke(vmRuntime, (Object) new String[]{"L"});
        if (!verifyExempted()) {
            throw new IllegalStateException("Post-exemption reflection check failed");
        }
        return vmRuntime != null ? vmRuntime.getClass().getName() : "null";
    }

    private static String tryDirectReflection() throws Exception {
        Class<?> vmRuntimeCls = Class.forName("dalvik.system.VMRuntime");
        Method getRuntime = vmRuntimeCls.getDeclaredMethod("getRuntime");
        getRuntime.setAccessible(true);
        Object vmRuntime = getRuntime.invoke(null);
        Method setExempt = vmRuntimeCls.getDeclaredMethod("setHiddenApiExemptions", String[].class);
        setExempt.setAccessible(true);
        setExempt.invoke(vmRuntime, (Object) new String[]{"L"});
        if (!verifyExempted()) {
            throw new IllegalStateException("Post-exemption reflection check failed");
        }
        return vmRuntime != null ? vmRuntime.getClass().getName() : "null";
    }

    public static JSONObject runSpike() throws JSONException {
        JSONObject result = new JSONObject();
        result.put("sdk_int", Build.VERSION.SDK_INT);
        result.put("release", Build.VERSION.RELEASE);
        result.put("fingerprint", Build.FINGERPRINT);

        result.put("before", probeHiddenApiTargets());
        JSONObject bypassDiag = new JSONObject();
        boolean ok = exemptAll(bypassDiag);
        result.put("bypass", bypassDiag);
        result.put("bypass_ok", ok);
        result.put("after", probeHiddenApiTargets());
        return result;
    }

    private static JSONObject probeHiddenApiTargets() throws JSONException {
        JSONObject out = new JSONObject();
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Method getService = sm.getDeclaredMethod("getService", String.class);
            IBinder am = (IBinder) getService.invoke(null, "activity");
            out.put("get_service_activity_ok", am != null);
            if (am != null) {
                out.put("activity_ping", am.pingBinder());
                try {
                    out.put("activity_descriptor", am.getInterfaceDescriptor());
                } catch (Throwable t) {
                    out.put("activity_descriptor_error", t.toString());
                }
            }
        } catch (Throwable t) {
            out.put("get_service_activity_ok", false);
            out.put("get_service_activity_error", JsonUtil.errorObject(unwrap(t)));
        }

        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Method listServices = sm.getDeclaredMethod("listServices");
            String[] names = (String[]) listServices.invoke(null);
            out.put("list_services_ok", names != null);
            if (names != null) {
                out.put("service_count", names.length);
                JSONArray sample = new JSONArray();
                for (int i = 0; i < Math.min(10, names.length); i++) {
                    sample.put(names[i]);
                }
                out.put("sample_services", sample);
            }
        } catch (Throwable t) {
            out.put("list_services_ok", false);
            out.put("list_services_error", JsonUtil.errorObject(unwrap(t)));
        }

        try {
            Class<?> vmRuntimeCls = Class.forName("dalvik.system.VMRuntime");
            Method m = vmRuntimeCls.getDeclaredMethod("setHiddenApiExemptions", String[].class);
            out.put("blocked_vmruntime_lookup_ok", m != null);
        } catch (Throwable t) {
            out.put("blocked_vmruntime_lookup_ok", false);
            out.put("blocked_vmruntime_lookup_error", JsonUtil.errorObject(unwrap(t)));
        }

        try {
            Class<?> atCls = Class.forName("android.app.ActivityThread");
            Method curAt = atCls.getDeclaredMethod("currentActivityThread");
            Object at = curAt.invoke(null);
            out.put("activity_thread_ok", at != null);
        } catch (Throwable t) {
            out.put("activity_thread_ok", false);
            out.put("activity_thread_error", JsonUtil.errorObject(unwrap(t)));
        }
        return out;
    }

    private static final class ResolvedArtMethod {
        final long artMethodPtr;
        final Method method;

        ResolvedArtMethod(long artMethodPtr, Method method) {
            this.artMethodPtr = artMethodPtr;
            this.method = method;
        }
    }

    private static ResolvedArtMethod findArtMethod(
            Unsafe unsafe,
            MethodHandles.Lookup lookup,
            Method templateMethod,
            DiscoveryResult disc,
            Class<?> targetClass,
            String name,
            int paramCount
    ) {
        long methodsPtr = unsafe.getLong(targetClass, disc.classMethodsOffset);
        if (methodsPtr == 0L) {
            return null;
        }
        int numMethods = unsafe.getInt(methodsPtr);
        if (numMethods <= 0 || numMethods > 65535) {
            throw new IllegalStateException("Unexpected method count for " + targetClass.getName() + ": " + numMethods);
        }
        for (int i = 0; i < numMethods; i++) {
            long ptr = methodsPtr + disc.artMethodBias + (long) i * disc.artMethodSize;
            try {
                MethodHandle probeMh = lookup.unreflect(templateMethod);
                unsafe.putLong(probeMh, disc.mhArtFieldOffset, ptr);
                Executable exec = MethodHandles.reflectAs(Executable.class, probeMh);
                if (exec instanceof Method) {
                    Method m = (Method) exec;
                    if (name.equals(m.getName()) && m.getParameterCount() == paramCount) {
                        return new ResolvedArtMethod(ptr, m);
                    }
                }
            } catch (Throwable ignored) {
                // Skip constructors, <clinit>, or mismatched handleKind entries safely.
            }
        }
        return null;
    }

    private static Unsafe acquireUnsafe() throws Exception {
        for (String fieldName : new String[]{"theUnsafe", "THE_ONE"}) {
            try {
                Field f = Unsafe.class.getDeclaredField(fieldName);
                f.setAccessible(true);
                Object val = f.get(null);
                if (val instanceof Unsafe) {
                    return (Unsafe) val;
                }
            } catch (NoSuchFieldException ignored) {
            }
        }
        for (Field f : Unsafe.class.getDeclaredFields()) {
            if (f.getType() == Unsafe.class) {
                f.setAccessible(true);
                Object val = f.get(null);
                if (val instanceof Unsafe) {
                    return (Unsafe) val;
                }
            }
        }
        throw new IllegalStateException("Cannot acquire sun.misc.Unsafe instance");
    }

    private static long[] findMatchingNativePtrOffsets(
            Unsafe unsafe,
            Method ma,
            Method mb,
            MethodHandle mhA,
            MethodHandle mhB
    ) {
        List<Long> execOffsets = new ArrayList<>();
        List<Long> execValsA = new ArrayList<>();
        List<Long> execValsB = new ArrayList<>();

        for (long off = 8; off <= 96; off += 4) {
            long va = unsafe.getLong(ma, off);
            long vb = unsafe.getLong(mb, off);
            long diff = Math.abs(vb - va);
            if (va > 0x10000L && vb > 0x10000L && (va & 3L) == 0 && (vb & 3L) == 0 && diff >= 16 && diff <= 256) {
                execOffsets.add(off);
                execValsA.add(va);
                execValsB.add(vb);
            }
        }

        for (int i = 0; i < execOffsets.size(); i++) {
            long va = execValsA.get(i);
            long vb = execValsB.get(i);
            for (long mhOff = 8; mhOff <= 96; mhOff += 4) {
                if (unsafe.getLong(mhA, mhOff) == va && unsafe.getLong(mhB, mhOff) == vb) {
                    return new long[]{execOffsets.get(i), mhOff};
                }
            }
        }
        throw new IllegalStateException("Could not match Executable.artMethod and MethodHandle.artFieldOrMethod offsets");
    }

    private static long findClassMethodsOffset(Unsafe unsafe, Class<?> cls, long minArtPtr, long maxArtPtr) {
        for (long off = 8; off <= 256; off += 4) {
            long val = unsafe.getLong(cls, off);
            if (val <= 0x10000L || (val & 3L) != 0) {
                continue;
            }
            long deltaMin = minArtPtr - val;
            long deltaMax = maxArtPtr - val;
            if (deltaMin >= 4 && deltaMin <= 4096 && deltaMax >= deltaMin && deltaMax <= 8192) {
                return off;
            }
        }
        throw new IllegalStateException("Could not locate Class.methods offset safely");
    }

    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null && cur.getCause() != cur
                && (cur.getClass().getName().endsWith("InvocationTargetException"))) {
            cur = cur.getCause();
        }
        return cur;
    }
}
