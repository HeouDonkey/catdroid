package dev.catdroid.agent.binder;

import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.DeadObjectException;
import android.os.IBinder;
import android.os.IInterface;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.util.Base64;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.handlers.Outcome;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.Closeable;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Online hidden AIDL introspection and reflective Stub invocation.
 *
 * <p>Uses {@link HiddenApiBypass} before reflecting {@code <descriptor>} and {@code <descriptor>$Stub}
 * so third-party probes can inspect system/OEM {@code @hide} AIDL contracts and invoke methods directly
 * through {@code Stub.asInterface(IBinder)} without root.</p>
 */
public final class AidlInspector {

    private static final int MAX_INSPECT_LIMIT = 1000;
    private static final int MAX_RESULT_DEPTH = 6;
    private static final int MAX_COLLECTION_ITEMS = 200;

    private AidlInspector() {
    }

    /** Shared binder lookup across ping/transact/inspect/invoke. */
    public static final class BinderTarget {
        public final IBinder binder;
        public final Outcome failure;

        private BinderTarget(IBinder binder, Outcome failure) {
            this.binder = binder;
            this.failure = failure;
        }
    }

    public static BinderTarget resolveTarget(AgentRuntime runtime, JSONObject params, JSONObject data)
            throws JSONException {
        String service = params.optString("service", "").trim();
        String handleId = params.optString("handle_id", "").trim();
        if (!handleId.isEmpty()) {
            data.put("handle_id", handleId);
            try {
                IBinder binder = runtime.getHandleRegistry().resolveBinder(handleId);
                return new BinderTarget(binder, null);
            } catch (HandleRegistry.StaleHandleException e) {
                return new BinderTarget(null, Outcome.of("target_died", data, HandleRegistry.errorFor(e)));
            }
        }
        if (service.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'service' or 'handle_id' parameter");
        }
        data.put("service", service);
        IBinder binder = ServiceManagerBridge.checkService(service);
        if (binder == null) {
            return new BinderTarget(null, Outcome.of("not_found", data,
                    JsonUtil.simpleError("ERR_SERVICE_NOT_FOUND",
                            "Service " + service + " is not registered or not findable from this SELinux domain")));
        }
        return new BinderTarget(binder, null);
    }

    public static Outcome inspect(AgentRuntime runtime, JSONObject params) throws JSONException {
        HiddenApiBypass.exemptAll(null);
        JSONObject data = new JSONObject();
        String service = params.optString("service", "").trim();
        String handleId = params.optString("handle_id", "").trim();
        String explicitIface = params.optString("interface_name", "").trim();
        String filter = params.optString("filter", "").trim().toLowerCase(Locale.ROOT);
        int limit = clampLimit(params.optInt("limit", 200));

        if (service.isEmpty() && handleId.isEmpty() && explicitIface.isEmpty()) {
            throw new IllegalArgumentException(
                    "binder.inspect requires 'service', 'handle_id', or 'interface_name'");
        }

        IBinder binder = null;
        if (!service.isEmpty() || !handleId.isEmpty()) {
            BinderTarget resolved = resolveTarget(runtime, params, data);
            if (resolved.failure != null) {
                return resolved.failure;
            }
            binder = resolved.binder;
        }

        String descriptor = !explicitIface.isEmpty() ? explicitIface : ParcelCodec.safeDescriptor(binder);
        if (descriptor == null || descriptor.isEmpty()) {
            return Outcome.of("target_exception", data,
                    JsonUtil.simpleError("ERR_NO_DESCRIPTOR",
                            "Target binder returned null interface descriptor; pass interface_name explicitly"));
        }

        String stubName = descriptor + "$Stub";
        Class<?> ifaceCls = loadClass(descriptor, binder);
        Class<?> stubCls = loadClass(stubName, binder);

        data.put("interface_descriptor", descriptor);
        data.put("stub_class", stubName);
        data.put("interface_found", ifaceCls != null);
        data.put("stub_found", stubCls != null);
        data.put("hidden_api_strategy", nonNullStr(HiddenApiBypass.getActiveStrategy()));
        data.put("filter", filter);
        data.put("limit", limit);

        Map<String, Integer> txCodes = stubCls != null ? scanStubTransactions(stubCls) : Collections.emptyMap();
        List<MethodEntry> entries = new ArrayList<>();
        Set<String> matchedTxKeys = new HashSet<>();

        if (ifaceCls != null) {
            for (Method m : ifaceCls.getDeclaredMethods()) {
                if (isSkippedInterfaceMethod(m)) {
                    continue;
                }
                Integer txCode = matchTransactionCode(m.getName(), txCodes, matchedTxKeys);
                entries.add(new MethodEntry(m, txCode));
            }
        }

        entries.sort(Comparator
                .comparingInt((MethodEntry e) -> e.code != null ? e.code : Integer.MAX_VALUE)
                .thenComparing(e -> e.method.getName())
                .thenComparingInt(e -> e.method.getParameterCount()));

        JSONArray methodsOut = new JSONArray();
        int matched = 0;
        for (MethodEntry entry : entries) {
            String mName = entry.method.getName();
            if (!filter.isEmpty() && !mName.toLowerCase(Locale.ROOT).contains(filter)) {
                continue;
            }
            matched++;
            if (methodsOut.length() >= limit) {
                continue;
            }
            methodsOut.put(entry.toJson());
        }

        JSONArray unmatchedTx = new JSONArray();
        for (Map.Entry<String, Integer> tx : txCodes.entrySet()) {
            if (matchedTxKeys.contains(tx.getKey())) {
                continue;
            }
            if (!filter.isEmpty() && !tx.getKey().toLowerCase(Locale.ROOT).contains(filter)) {
                continue;
            }
            JSONObject txObj = new JSONObject();
            txObj.put("name", tx.getKey());
            txObj.put("code", tx.getValue());
            unmatchedTx.put(txObj);
        }

        data.put("methods", methodsOut);
        data.put("total_methods", entries.size());
        data.put("matched", matched);
        data.put("count", methodsOut.length());
        data.put("truncated", matched > methodsOut.length());
        data.put("unmatched_transactions", unmatchedTx);
        if (stubCls == null) {
            data.put("note", "No Java AIDL Stub class on classpath for '" + descriptor
                    + "' (likely native C++/Rust service or non-bootclasspath app Stub). "
                    + "Use binder.transact with numeric codes if needed.");
        }
        return Outcome.allowed(data);
    }

    public static int resolveTransactionCode(IBinder binder, String explicitInterface, String methodName) {
        if (methodName == null || methodName.trim().isEmpty()) {
            throw new IllegalArgumentException("method name cannot be empty");
        }
        HiddenApiBypass.exemptAll(null);
        String descriptor = explicitInterface != null && !explicitInterface.trim().isEmpty()
                ? explicitInterface.trim() : ParcelCodec.safeDescriptor(binder);
        if (descriptor == null || descriptor.isEmpty()) {
            throw new IllegalArgumentException(
                    "Cannot resolve --method without an interface descriptor (pass --interface-token)");
        }
        Class<?> stubCls = loadClass(descriptor + "$Stub", binder);
        if (stubCls == null) {
            throw new IllegalArgumentException("AIDL Stub class not found for descriptor: " + descriptor);
        }
        Map<String, Integer> txCodes = scanStubTransactions(stubCls);
        String needle = methodName.trim();
        Integer exact = txCodes.get(needle);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, Integer> e : txCodes.entrySet()) {
            if (e.getKey().equalsIgnoreCase(needle)) {
                return e.getValue();
            }
        }
        throw new IllegalArgumentException(
                "No TRANSACTION_" + needle + " found on " + stubCls.getName()
                        + " (available transactions: " + txCodes.size() + ")");
    }

    public static Outcome invoke(AgentRuntime runtime, JSONObject params) throws JSONException {
        HiddenApiBypass.exemptAll(null);
        JSONObject data = new JSONObject();
        BinderTarget resolved = resolveTarget(runtime, params, data);
        if (resolved.failure != null) {
            return resolved.failure;
        }
        IBinder binder = resolved.binder;

        String methodName = params.optString("method", "").trim();
        if (methodName.isEmpty()) {
            throw new IllegalArgumentException("binder.invoke requires a non-empty 'method' parameter");
        }
        String explicitIface = params.optString("interface_name", "").trim();
        String descriptor = !explicitIface.isEmpty() ? explicitIface : ParcelCodec.safeDescriptor(binder);
        data.put("method", methodName);
        data.put("interface_descriptor", descriptor != null ? descriptor : JSONObject.NULL);
        data.put("hidden_api_strategy", nonNullStr(HiddenApiBypass.getActiveStrategy()));

        if (descriptor == null || descriptor.isEmpty()) {
            return Outcome.of("target_exception", data,
                    JsonUtil.simpleError("ERR_NO_DESCRIPTOR",
                            "Target binder returned null interface descriptor; pass interface_name explicitly"));
        }

        Class<?> stubCls = loadClass(descriptor + "$Stub", binder);
        if (stubCls == null) {
            return Outcome.of("not_found", data,
                    JsonUtil.simpleError("ERR_STUB_NOT_FOUND",
                            "No Java AIDL Stub class found for " + descriptor));
        }
        Class<?> ifaceCls = loadClass(descriptor, binder);

        Object proxy;
        try {
            Method asInterface = stubCls.getDeclaredMethod("asInterface", IBinder.class);
            asInterface.setAccessible(true);
            proxy = asInterface.invoke(null, binder);
            if (proxy == null) {
                return Outcome.of("not_found", data,
                        JsonUtil.simpleError("ERR_STUB_AS_INTERFACE_NULL",
                                stubCls.getName() + ".asInterface(binder) returned null"));
            }
        } catch (Throwable t) {
            Throwable root = unwrap(t);
            return Outcome.of("target_exception", data, JsonUtil.errorObject(root));
        }

        JSONArray rawArgs = params.optJSONArray("args");
        if (rawArgs == null) {
            rawArgs = new JSONArray();
        }
        JSONArray paramTypes = params.optJSONArray("param_types");

        Class<?> searchCls = ifaceCls != null ? ifaceCls : proxy.getClass();
        Method targetMethod = selectMethod(searchCls, methodName, rawArgs, paramTypes);
        targetMethod.setAccessible(true);
        data.put("signature", formatSignature(targetMethod));
        data.put("return_type", targetMethod.getReturnType().getName());

        List<Closeable> closeables = new ArrayList<>();
        try {
            Object[] converted = coerceArgs(
                    targetMethod, rawArgs, runtime.getAppContext(), runtime.getHandleRegistry(), closeables);
            Object ret = targetMethod.invoke(proxy, converted);
            String source = "binder:" + params.optString("service", descriptor) + "#" + methodName;
            Object serialized = serializeResultValue(ret, runtime.getHandleRegistry(), source, 0);
            data.put("value_type", ret != null ? ret.getClass().getName() : JSONObject.NULL);
            data.put("value", serialized);
            return Outcome.allowed(data);
        } catch (InvocationTargetException e) {
            Throwable cause = unwrap(e);
            if (cause instanceof SecurityException) {
                return Outcome.of("denied", data, JsonUtil.errorObject(cause));
            }
            if (cause instanceof DeadObjectException) {
                return Outcome.of("target_died", data, JsonUtil.errorObject(cause));
            }
            if (cause instanceof RemoteException) {
                String msg = cause.getMessage() != null ? cause.getMessage().toLowerCase(Locale.ROOT) : "";
                String outcome = msg.contains("dead") || msg.contains("died") ? "target_died" : "target_exception";
                return Outcome.of(outcome, data, JsonUtil.errorObject(cause));
            }
            return Outcome.of("target_exception", data, JsonUtil.errorObject(cause));
        } catch (SecurityException e) {
            return Outcome.of("denied", data, JsonUtil.errorObject(e));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Throwable t) {
            return Outcome.of("target_exception", data, JsonUtil.errorObject(unwrap(t)));
        } finally {
            ParcelCodec.closeAll(closeables);
        }
    }

    // ------------------------------------------------------------------ Stub & method reflection

    private static Class<?> loadClass(String name, IBinder binder) {
        if (name == null || name.isEmpty()) {
            return null;
        }
        try {
            return Class.forName(name);
        } catch (Throwable ignored) {
        }
        if (binder != null) {
            ClassLoader cl = binder.getClass().getClassLoader();
            if (cl != null) {
                try {
                    return cl.loadClass(name);
                } catch (Throwable ignored) {
                }
            }
        }
        return null;
    }

    private static Map<String, Integer> scanStubTransactions(Class<?> stubCls) {
        Map<String, Integer> map = new LinkedHashMap<>();
        for (Field f : stubCls.getDeclaredFields()) {
            String fname = f.getName();
            if (!fname.startsWith("TRANSACTION_") || f.getType() != int.class
                    || !Modifier.isStatic(f.getModifiers())) {
                continue;
            }
            try {
                f.setAccessible(true);
                int code = f.getInt(null);
                map.put(fname.substring("TRANSACTION_".length()), code);
            } catch (Throwable ignored) {
            }
        }
        try {
            Method nameFn = stubCls.getDeclaredMethod("getDefaultTransactionName", int.class);
            nameFn.setAccessible(true);
            for (int code = 1; code <= 256; code++) {
                Object res = nameFn.invoke(null, code);
                if (res instanceof String) {
                    String txName = ((String) res).trim();
                    if (!txName.isEmpty()) {
                        map.putIfAbsent(txName, code);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return map;
    }

    private static boolean isSkippedInterfaceMethod(Method m) {
        return m.isSynthetic() || m.isBridge() || Modifier.isStatic(m.getModifiers())
                || "asBinder".equals(m.getName());
    }

    private static Integer matchTransactionCode(
            String methodName, Map<String, Integer> txCodes, Set<String> matchedKeys) {
        Integer exact = txCodes.get(methodName);
        if (exact != null) {
            matchedKeys.add(methodName);
            return exact;
        }
        String prefix = methodName + "_";
        for (Map.Entry<String, Integer> e : txCodes.entrySet()) {
            if (!matchedKeys.contains(e.getKey()) && e.getKey().startsWith(prefix)) {
                matchedKeys.add(e.getKey());
                return e.getValue();
            }
        }
        return null;
    }

    private static Method selectMethod(
            Class<?> cls, String methodName, JSONArray rawArgs, JSONArray paramTypes) {
        int arity = rawArgs.length();
        List<Method> sameName = new ArrayList<>();
        List<Method> sameArity = new ArrayList<>();
        for (Method m : cls.getDeclaredMethods()) {
            if (isSkippedInterfaceMethod(m) || !m.getName().equals(methodName)) {
                continue;
            }
            sameName.add(m);
            if (m.getParameterCount() == arity) {
                sameArity.add(m);
            }
        }
        if (sameName.isEmpty()) {
            throw new IllegalArgumentException(
                    "Method '" + methodName + "' not found on " + cls.getName());
        }
        if (sameArity.isEmpty()) {
            StringBuilder arities = new StringBuilder();
            for (int i = 0; i < sameName.size(); i++) {
                if (i > 0) {
                    arities.append(", ");
                }
                arities.append(sameName.get(i).getParameterCount());
            }
            throw new IllegalArgumentException(
                    "Method '" + methodName + "' on " + cls.getName()
                            + " expects arity [" + arities + "] but got " + arity + " arg(s)");
        }
        if (paramTypes != null && paramTypes.length() > 0) {
            if (paramTypes.length() != arity) {
                throw new IllegalArgumentException(
                        "param_types length (" + paramTypes.length() + ") must match args length (" + arity + ")");
            }
            List<Method> filtered = new ArrayList<>();
            for (Method m : sameArity) {
                if (matchesParamTypes(m.getParameterTypes(), paramTypes)) {
                    filtered.add(m);
                }
            }
            if (filtered.isEmpty()) {
                throw new IllegalArgumentException(
                        "No overload of " + methodName + " matches param_types " + paramTypes);
            }
            if (filtered.size() == 1) {
                return filtered.get(0);
            }
            sameArity = filtered;
        }
        if (sameArity.size() == 1) {
            return sameArity.get(0);
        }

        // Score overloaded candidates against supplied JSON argument values.
        int bestScore = Integer.MIN_VALUE;
        List<Method> best = new ArrayList<>();
        for (Method m : sameArity) {
            int score = scoreCandidate(m.getParameterTypes(), rawArgs);
            if (score > bestScore) {
                bestScore = score;
                best.clear();
                best.add(m);
            } else if (score == bestScore) {
                best.add(m);
            }
        }
        if (best.size() == 1) {
            return best.get(0);
        }
        StringBuilder sigs = new StringBuilder();
        for (int i = 0; i < best.size(); i++) {
            if (i > 0) {
                sigs.append("; ");
            }
            sigs.append(formatSignature(best.get(i)));
        }
        throw new IllegalArgumentException(
                "Ambiguous overload for '" + methodName + "'; pass param_types. Candidates: " + sigs);
    }

    private static boolean matchesParamTypes(Class<?>[] actual, JSONArray spec) {
        for (int i = 0; i < actual.length; i++) {
            String wanted = spec.optString(i, "").trim();
            if (!matchesTypeName(wanted, actual[i])) {
                return false;
            }
        }
        return true;
    }

    private static boolean matchesTypeName(String wanted, Class<?> actual) {
        if (wanted.isEmpty()) {
            return false;
        }
        String norm = wanted.toLowerCase(Locale.ROOT);
        if ("i32".equals(norm)) {
            return actual == int.class || actual == Integer.class;
        }
        if ("i64".equals(norm)) {
            return actual == long.class || actual == Long.class;
        }
        if ("bool".equals(norm)) {
            return actual == boolean.class || actual == Boolean.class;
        }
        if ("str".equals(norm)) {
            return actual == String.class;
        }
        if ("bytes".equals(norm) || "b64".equals(norm)) {
            return actual == byte[].class;
        }
        return actual.getName().equals(wanted)
                || actual.getSimpleName().equalsIgnoreCase(wanted)
                || actual.getCanonicalName().equals(wanted);
    }

    private static int scoreCandidate(Class<?>[] paramTypes, JSONArray rawArgs) {
        int score = 0;
        for (int i = 0; i < paramTypes.length; i++) {
            Class<?> t = paramTypes[i];
            Object v = rawArgs.opt(i);
            if (v == null || v == JSONObject.NULL) {
                if (t.isPrimitive()) {
                    return -10000;
                }
                score += 1;
                continue;
            }
            if (v instanceof Boolean) {
                score += (t == boolean.class || t == Boolean.class) ? 10 : -50;
            } else if (v instanceof Number) {
                if (t == int.class || t == Integer.class) {
                    score += 10;
                } else if (t == long.class || t == Long.class) {
                    score += 9;
                } else if (t.isPrimitive() && t != boolean.class) {
                    score += 7;
                } else {
                    score -= 30;
                }
            } else if (v instanceof String) {
                if (t == String.class) {
                    score += 10;
                } else if (CharSequence.class.isAssignableFrom(t)
                        || t == Uri.class || t == ComponentName.class
                        || t == IBinder.class || IInterface.class.isAssignableFrom(t)) {
                    score += 6;
                } else {
                    score -= 10;
                }
            } else if (v instanceof JSONArray) {
                if (t.isArray() || List.class.isAssignableFrom(t)) {
                    score += 10;
                } else {
                    score -= 50;
                }
            } else if (v instanceof JSONObject) {
                JSONObject obj = (JSONObject) v;
                String tag = obj.optString("t", "");
                if (isTypedTag(tag)) {
                    score += matchesTypedTag(tag, t) ? 12 : -40;
                } else if (t == Intent.class || t == Bundle.class || Map.class.isAssignableFrom(t)) {
                    score += 8;
                }
            }
        }
        return score;
    }

    private static boolean matchesTypedTag(String tag, Class<?> t) {
        String low = tag.toLowerCase(Locale.ROOT);
        if ("i32".equals(low) || "int".equals(low)) {
            return t == int.class || t == Integer.class;
        }
        if ("i64".equals(low) || "long".equals(low)) {
            return t == long.class || t == Long.class;
        }
        if ("bool".equals(low) || "boolean".equals(low)) {
            return t == boolean.class || t == Boolean.class;
        }
        if ("str".equals(low) || "str8".equals(low) || "string".equals(low)) {
            return t == String.class || CharSequence.class.isAssignableFrom(t);
        }
        if ("binder".equals(low)) {
            return t == IBinder.class || IInterface.class.isAssignableFrom(t);
        }
        if ("parcelable:intent".equals(low)) {
            return t == Intent.class;
        }
        if ("parcelable:bundle".equals(low)) {
            return t == Bundle.class;
        }
        if ("parcelable:uri".equals(low)) {
            return t == Uri.class;
        }
        if ("parcelable:component".equals(low)) {
            return t == ComponentName.class;
        }
        if ("parcelable:clip_data".equals(low)) {
            return t == ClipData.class;
        }
        if ("parcelable:pending_intent".equals(low)) {
            return t == PendingIntent.class;
        }
        if ("parcelable:pfd".equals(low)) {
            return t == ParcelFileDescriptor.class;
        }
        if ("parcelable:user_handle".equals(low)) {
            return "android.os.UserHandle".equals(t.getName());
        }
        if ("parcelable:attribution_source".equals(low)) {
            return "android.content.AttributionSource".equals(t.getName());
        }
        return false;
    }

    // ------------------------------------------------------------------ Arg coercion

    private static Object[] coerceArgs(
            Method method,
            JSONArray rawArgs,
            Context ctx,
            HandleRegistry registry,
            List<Closeable> closeables
    ) throws JSONException {
        Class<?>[] paramTypes = method.getParameterTypes();
        Type[] genericTypes = method.getGenericParameterTypes();
        Object[] out = new Object[paramTypes.length];
        for (int i = 0; i < paramTypes.length; i++) {
            Object raw = rawArgs.opt(i);
            Type generic = i < genericTypes.length ? genericTypes[i] : paramTypes[i];
            out[i] = coerceOne(raw, paramTypes[i], generic, ctx, registry, closeables);
        }
        return out;
    }

    private static Object coerceOne(
            Object raw,
            Class<?> targetType,
            Type genericType,
            Context ctx,
            HandleRegistry registry,
            List<Closeable> closeables
    ) throws JSONException {
        if (raw instanceof JSONObject) {
            JSONObject obj = (JSONObject) raw;
            Object tField = obj.opt("t");
            if (tField instanceof String && isTypedTag((String) tField)) {
                String tag = ((String) tField).toLowerCase(Locale.ROOT);
                if ("null".equals(tag) || "binder_null".equals(tag)) {
                    raw = null;
                } else {
                    raw = obj.has("v") ? obj.opt("v") : obj;
                    if ("parcelable:intent".equals(tag) && targetType == Intent.class) {
                        return raw == null || raw == JSONObject.NULL ? null
                                : TypedValueCodec.buildIntent(ctx, registry, asJsonObject(raw, "intent"));
                    }
                    if ("parcelable:bundle".equals(tag) && targetType == Bundle.class) {
                        return raw == null || raw == JSONObject.NULL ? null
                                : TypedValueCodec.buildBundle(ctx, registry, asJsonObject(raw, "bundle"));
                    }
                    if ("parcelable:clip_data".equals(tag) && targetType == ClipData.class) {
                        return raw == null || raw == JSONObject.NULL ? null : ParcelCodec.buildClipData(ctx, raw);
                    }
                    if ("parcelable:pending_intent".equals(tag) && targetType == PendingIntent.class) {
                        return raw == null || raw == JSONObject.NULL ? null
                                : ParcelCodec.buildPendingIntent(ctx, registry, raw);
                    }
                    if ("parcelable:pfd".equals(tag) && targetType == ParcelFileDescriptor.class) {
                        return raw == null || raw == JSONObject.NULL ? null : ParcelCodec.openPipe(raw, closeables);
                    }
                    if ("parcelable:user_handle".equals(tag) && "android.os.UserHandle".equals(targetType.getName())) {
                        return raw == null || raw == JSONObject.NULL ? null : ParcelCodec.buildUserHandle(raw);
                    }
                    if ("parcelable:attribution_source".equals(tag)
                            && "android.content.AttributionSource".equals(targetType.getName())) {
                        return ParcelCodec.buildAttributionSource(raw, ctx);
                    }
                }
            }
        }

        if (raw == null || raw == JSONObject.NULL) {
            if (targetType.isPrimitive()) {
                throw new IllegalArgumentException(
                        "Cannot pass null to primitive parameter " + targetType.getName());
            }
            return null;
        }
        if (targetType.isInstance(raw)) {
            return raw;
        }
        if (targetType == boolean.class || targetType == Boolean.class) {
            if (raw instanceof Boolean) {
                return raw;
            }
            if (raw instanceof String) {
                return Boolean.parseBoolean(((String) raw).trim());
            }
            if (raw instanceof Number) {
                return ((Number) raw).intValue() != 0;
            }
            throw new IllegalArgumentException("Expected boolean, got " + raw);
        }
        if (targetType == byte.class || targetType == Byte.class) {
            return (byte) parseInt(raw);
        }
        if (targetType == short.class || targetType == Short.class) {
            return (short) parseInt(raw);
        }
        if (targetType == int.class || targetType == Integer.class) {
            return parseInt(raw);
        }
        if (targetType == long.class || targetType == Long.class) {
            return parseLong(raw);
        }
        if (targetType == float.class || targetType == Float.class) {
            return (float) parseDouble(raw);
        }
        if (targetType == double.class || targetType == Double.class) {
            return parseDouble(raw);
        }
        if (targetType == char.class || targetType == Character.class) {
            String s = String.valueOf(raw);
            if (s.length() == 1) {
                return s.charAt(0);
            }
            return (char) parseInt(raw);
        }
        if (targetType == String.class || targetType == CharSequence.class) {
            return String.valueOf(raw);
        }
        if (targetType == byte[].class) {
            return coerceByteArray(raw);
        }
        if (targetType == int[].class) {
            JSONArray arr = asJsonArray(raw, "int[]");
            int[] res = new int[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                res[i] = parseInt(arr.opt(i));
            }
            return res;
        }
        if (targetType == long[].class) {
            JSONArray arr = asJsonArray(raw, "long[]");
            long[] res = new long[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                res[i] = parseLong(arr.opt(i));
            }
            return res;
        }
        if (targetType == boolean[].class) {
            JSONArray arr = asJsonArray(raw, "boolean[]");
            boolean[] res = new boolean[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                res[i] = Boolean.TRUE.equals(coerceOne(arr.opt(i), boolean.class, boolean.class, ctx, registry, closeables));
            }
            return res;
        }
        if (targetType.isArray()) {
            Class<?> elemType = targetType.getComponentType();
            JSONArray arr = asJsonArray(raw, targetType.getSimpleName());
            Object array = Array.newInstance(elemType, arr.length());
            for (int i = 0; i < arr.length(); i++) {
                Array.set(array, i, coerceOne(arr.opt(i), elemType, elemType, ctx, registry, closeables));
            }
            return array;
        }
        if (List.class.isAssignableFrom(targetType)) {
            JSONArray arr = asJsonArray(raw, "List");
            Class<?> elemType = resolveListElementType(genericType);
            List<Object> list = new ArrayList<>(arr.length());
            for (int i = 0; i < arr.length(); i++) {
                list.add(coerceOne(arr.opt(i), elemType, elemType, ctx, registry, closeables));
            }
            return list;
        }
        if (targetType == Uri.class) {
            return Uri.parse(String.valueOf(raw));
        }
        if (targetType == ComponentName.class) {
            if (raw instanceof JSONObject) {
                JSONObject o = (JSONObject) raw;
                return new ComponentName(o.optString("package", ""), o.optString("class", ""));
            }
            ComponentName cn = ComponentName.unflattenFromString(String.valueOf(raw));
            if (cn == null) {
                throw new IllegalArgumentException("Invalid ComponentName: " + raw);
            }
            return cn;
        }
        if (targetType == Intent.class) {
            return TypedValueCodec.buildIntent(ctx, registry, asJsonObject(raw, "Intent"));
        }
        if (targetType == Bundle.class) {
            return TypedValueCodec.buildBundle(ctx, registry, asJsonObject(raw, "Bundle"));
        }
        if (targetType == ClipData.class) {
            return ParcelCodec.buildClipData(ctx, raw);
        }
        if (targetType == PendingIntent.class) {
            return ParcelCodec.buildPendingIntent(ctx, registry, raw);
        }
        if (targetType == ParcelFileDescriptor.class) {
            return ParcelCodec.openPipe(raw, closeables);
        }
        if ("android.os.UserHandle".equals(targetType.getName())) {
            return ParcelCodec.buildUserHandle(raw);
        }
        if ("android.content.AttributionSource".equals(targetType.getName())) {
            return ParcelCodec.buildAttributionSource(raw, ctx);
        }
        if (targetType == IBinder.class) {
            return resolveBinderArg(raw, registry);
        }
        if (IInterface.class.isAssignableFrom(targetType)) {
            IBinder subBinder = resolveBinderArg(raw, registry);
            Class<?> subStub = loadClass(targetType.getName() + "$Stub", subBinder);
            if (subStub == null) {
                throw new IllegalArgumentException("No Stub class found for " + targetType.getName());
            }
            try {
                Method asIface = subStub.getDeclaredMethod("asInterface", IBinder.class);
                asIface.setAccessible(true);
                return asIface.invoke(null, subBinder);
            } catch (Throwable t) {
                throw new IllegalArgumentException("Failed to wrap IInterface " + targetType.getName() + ": " + unwrap(t));
            }
        }
        if (targetType == Object.class) {
            return raw;
        }
        throw new IllegalArgumentException(
                "Unsupported AIDL parameter type " + targetType.getName() + " for arg " + raw);
    }

    private static Class<?> resolveListElementType(Type genericType) {
        if (genericType instanceof ParameterizedType) {
            Type[] args = ((ParameterizedType) genericType).getActualTypeArguments();
            if (args.length == 1 && args[0] instanceof Class<?>) {
                return (Class<?>) args[0];
            }
        }
        return Object.class;
    }

    private static IBinder resolveBinderArg(Object raw, HandleRegistry registry) {
        String s = String.valueOf(raw).trim();
        if (s.startsWith("service:")) {
            String svc = s.substring("service:".length()).trim();
            IBinder b = ServiceManagerBridge.checkService(svc);
            if (b == null) {
                throw new IllegalArgumentException("Service not reachable: " + svc);
            }
            return b;
        }
        return registry.resolveBinder(s);
    }

    private static byte[] coerceByteArray(Object raw) {
        if (raw instanceof String) {
            return Base64.decode((String) raw, Base64.DEFAULT);
        }
        if (raw instanceof JSONArray) {
            JSONArray arr = (JSONArray) raw;
            byte[] out = new byte[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                out[i] = (byte) parseInt(arr.opt(i));
            }
            return out;
        }
        throw new IllegalArgumentException("Expected base64 string or byte array, got " + raw);
    }

    private static boolean isTypedTag(String tag) {
        String low = tag.toLowerCase(Locale.ROOT);
        return "i32".equals(low) || "int".equals(low) || "i64".equals(low) || "long".equals(low)
                || "f32".equals(low) || "float".equals(low) || "f64".equals(low) || "double".equals(low)
                || "bool".equals(low) || "boolean".equals(low) || "byte".equals(low)
                || "str".equals(low) || "str8".equals(low) || "string".equals(low)
                || "bytes".equals(low) || "b64".equals(low) || "binder".equals(low)
                || "null".equals(low) || "binder_null".equals(low) || low.startsWith("parcelable:");
    }

    // ------------------------------------------------------------------ Return serialization

    private static Object serializeResultValue(
            Object val, HandleRegistry registry, String source, int depth) throws JSONException {
        if (val == null || val == JSONObject.NULL) {
            return JSONObject.NULL;
        }
        if (val instanceof Boolean || val instanceof Number || val instanceof String
                || val instanceof JSONObject || val instanceof JSONArray) {
            return val;
        }
        if (val instanceof Character) {
            return val.toString();
        }
        if (depth >= MAX_RESULT_DEPTH) {
            return String.valueOf(val);
        }
        if (val instanceof byte[]) {
            byte[] bytes = (byte[]) val;
            JSONObject out = new JSONObject();
            out.put("t", "b64");
            out.put("v", Base64.encodeToString(bytes, Base64.NO_WRAP));
            out.put("length", bytes.length);
            out.put("sha256", TypedValueCodec.sha256Hex(bytes));
            return out;
        }
        if (val instanceof IBinder) {
            JSONObject out = ParcelCodec.binderJson((IBinder) val, registry, source, -1);
            return out != null ? out : String.valueOf(val);
        }
        if (val instanceof IInterface) {
            IBinder b = ((IInterface) val).asBinder();
            JSONObject out = ParcelCodec.binderJson(b, registry, source, -1);
            if (out != null) {
                out.put("iinterface_class", val.getClass().getName());
                return out;
            }
            return String.valueOf(val);
        }
        if (val instanceof Intent) {
            return TypedValueCodec.serializeIntent((Intent) val, null, false, 0);
        }
        if (val instanceof Bundle) {
            return TypedValueCodec.serializeBundle((Bundle) val, null, registry);
        }
        if (val instanceof Uri) {
            return val.toString();
        }
        if (val instanceof ComponentName) {
            return ((ComponentName) val).flattenToString();
        }
        if (val instanceof ClipData) {
            return ParcelCodec.clipDataJson((ClipData) val);
        }
        if (val instanceof PendingIntent) {
            return ParcelCodec.pendingIntentJson((PendingIntent) val, source, -1);
        }
        if (isParceledListSlice(val)) {
            try {
                Method getList = val.getClass().getMethod("getList");
                getList.setAccessible(true);
                Object inner = getList.invoke(val);
                return serializeResultValue(inner, registry, source, depth + 1);
            } catch (Throwable ignored) {
            }
        }
        if (val instanceof Map) {
            JSONObject out = new JSONObject();
            int count = 0;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) val).entrySet()) {
                if (count++ >= MAX_COLLECTION_ITEMS) {
                    out.put("_truncated", true);
                    break;
                }
                out.put(String.valueOf(entry.getKey()),
                        serializeResultValue(entry.getValue(), registry, source, depth + 1));
            }
            return out;
        }
        if (val instanceof Collection) {
            JSONArray out = new JSONArray();
            int count = 0;
            for (Object item : (Collection<?>) val) {
                if (count++ >= MAX_COLLECTION_ITEMS) {
                    break;
                }
                out.put(serializeResultValue(item, registry, source, depth + 1));
            }
            return out;
        }
        if (val.getClass().isArray()) {
            int len = Array.getLength(val);
            int limit = Math.min(len, MAX_COLLECTION_ITEMS);
            JSONArray out = new JSONArray();
            for (int i = 0; i < limit; i++) {
                out.put(serializeResultValue(Array.get(val, i), registry, source, depth + 1));
            }
            return out;
        }
        return String.valueOf(val);
    }

    private static boolean isParceledListSlice(Object val) {
        for (Class<?> c = val.getClass(); c != null; c = c.getSuperclass()) {
            if (c.getName().endsWith("ParceledListSlice")) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ Small utils

    private static final class MethodEntry {
        final Method method;
        final Integer code;

        MethodEntry(Method method, Integer code) {
            this.method = method;
            this.code = code;
        }

        JSONObject toJson() throws JSONException {
            JSONObject obj = new JSONObject();
            obj.put("name", method.getName());
            obj.put("code", code != null ? code : JSONObject.NULL);
            obj.put("return_type", method.getReturnType().getSimpleName());
            JSONArray pts = new JSONArray();
            for (Class<?> p : method.getParameterTypes()) {
                pts.put(p.getName());
            }
            obj.put("param_types", pts);
            obj.put("signature", formatSignature(method));
            return obj;
        }
    }

    private static String formatSignature(Method m) {
        StringBuilder sb = new StringBuilder();
        sb.append(m.getReturnType().getSimpleName()).append(' ').append(m.getName()).append('(');
        Class<?>[] pts = m.getParameterTypes();
        for (int i = 0; i < pts.length; i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(pts[i].getSimpleName());
        }
        return sb.append(')').toString();
    }

    private static int clampLimit(int limit) {
        if (limit <= 0) {
            return 200;
        }
        return Math.min(limit, MAX_INSPECT_LIMIT);
    }

    private static Object nonNullStr(String s) {
        return s != null && !s.isEmpty() ? s : JSONObject.NULL;
    }

    private static int parseInt(Object val) {
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        if (val instanceof String) {
            return Integer.decode(((String) val).trim());
        }
        throw new IllegalArgumentException("Expected int value, got " + val);
    }

    private static long parseLong(Object val) {
        if (val instanceof Number) {
            return ((Number) val).longValue();
        }
        if (val instanceof String) {
            return Long.decode(((String) val).trim());
        }
        throw new IllegalArgumentException("Expected long value, got " + val);
    }

    private static double parseDouble(Object val) {
        if (val instanceof Number) {
            return ((Number) val).doubleValue();
        }
        if (val instanceof String) {
            return Double.parseDouble(((String) val).trim());
        }
        throw new IllegalArgumentException("Expected floating-point value, got " + val);
    }

    private static JSONObject asJsonObject(Object val, String label) {
        if (val instanceof JSONObject) {
            return (JSONObject) val;
        }
        throw new IllegalArgumentException("Expected JSON object for " + label + ", got " + val);
    }

    private static JSONArray asJsonArray(Object val, String label) {
        if (val instanceof JSONArray) {
            return (JSONArray) val;
        }
        throw new IllegalArgumentException("Expected JSON array for " + label + ", got " + val);
    }

    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null && cur.getCause() != cur
                && (cur instanceof InvocationTargetException)) {
            cur = cur.getCause();
        }
        return cur;
    }
}
