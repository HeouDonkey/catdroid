package dev.catdroid.agent.binder;

import android.os.IBinder;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * Reflection bridge to the hidden {@code android.os.ServiceManager}.
 *
 * <p>ServiceManager is not part of the public SDK, so every call is made reflectively after
 * {@link HiddenApiBypass#exemptAll(String)} has been applied lazily. All failures are reported as
 * unchecked exceptions so handlers can map SELinux denials to a canonical outcome.</p>
 */
public final class ServiceManagerBridge {

    private static final Object LOCK = new Object();
    private static volatile boolean attempted;
    private static volatile Method listMethod;
    private static volatile Method checkMethod;
    private static volatile Method getMethod;
    private static volatile String failure;

    private ServiceManagerBridge() {
    }

    private static boolean ensureReady() {
        if (attempted) {
            return failure == null;
        }
        synchronized (LOCK) {
            if (attempted) {
                return failure == null;
            }
            attempted = true;
            try {
                HiddenApiBypass.exemptAll(null);
                Class<?> sm = Class.forName("android.os.ServiceManager");
                listMethod = sm.getDeclaredMethod("listServices");
                checkMethod = sm.getDeclaredMethod("checkService", String.class);
                getMethod = sm.getDeclaredMethod("getService", String.class);
                listMethod.setAccessible(true);
                checkMethod.setAccessible(true);
                getMethod.setAccessible(true);
            } catch (Throwable t) {
                failure = t.getClass().getSimpleName() + ": " + t.getMessage();
            }
            return failure == null;
        }
    }

    private static void ensureOrThrow() {
        if (!ensureReady()) {
            throw new IllegalStateException("ServiceManager unavailable: " + failure);
        }
    }

    private static Object invoke(Method method, Object... args) {
        try {
            return method.invoke(null, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            if (cause instanceof Error) {
                throw (Error) cause;
            }
            throw new IllegalStateException(cause);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("ServiceManager access denied", e);
        }
    }

    /** Blocking lookup. Returns null when the service is not registered. */
    public static IBinder getService(String name) {
        ensureOrThrow();
        return (IBinder) invoke(getMethod, name);
    }

    /** Non-blocking lookup, matching ServiceManager.checkService semantics. */
    public static IBinder checkService(String name) {
        ensureOrThrow();
        return (IBinder) invoke(checkMethod, name);
    }

    public static String[] listServices() {
        ensureOrThrow();
        Object value = invoke(listMethod);
        return value instanceof String[] ? (String[]) value : new String[0];
    }
}