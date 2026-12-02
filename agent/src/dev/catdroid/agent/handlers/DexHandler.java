package dev.catdroid.agent.handlers;

import android.content.Context;
import android.os.IBinder;
import android.util.Base64;

import dalvik.system.InMemoryDexClassLoader;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.api.ProbeContext;
import dev.catdroid.agent.binder.HiddenApiBypass;
import dev.catdroid.agent.binder.ParcelCodec;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Map;

/** Executes an in-memory DEX entrypoint with per-thread stdout/stderr capture. */
public final class DexHandler {

    private static final int MAX_DEX_BYTES = 8 * 1024 * 1024;
    private static final int MAX_CAPTURE_BYTES = 64 * 1024;

    private static final ThreadLocal<ByteArrayOutputStream> OUT_CAPTURE = new ThreadLocal<>();
    private static final ThreadLocal<ByteArrayOutputStream> ERR_CAPTURE = new ThreadLocal<>();
    private static final Object TEE_LOCK = new Object();
    private static boolean teeInstalled;

    private DexHandler() {
    }

    /** Result allows {@code ok:false} for compile/runtime contract failures. */
    public static final class Result {
        public final boolean ok;
        public final String outcome;
        public final JSONObject data;
        public final JSONObject error;

        private Result(boolean ok, String outcome, JSONObject data, JSONObject error) {
            this.ok = ok;
            this.outcome = outcome;
            this.data = data;
            this.error = error;
        }

        public static Result allowed(JSONObject data) {
            return new Result(true, "allowed", data, null);
        }

        public static Result of(String outcome, JSONObject data, JSONObject error) {
            return new Result(true, outcome, data, error);
        }

        public static Result fail(String code, String message, JSONObject data) {
            return new Result(false, "error", data, JsonUtil.simpleError(code, message));
        }
    }

    public static Result run(AgentRuntime runtime, JSONObject params) throws JSONException {
        String dexB64 = params.optString("dex_b64", "");
        if (dexB64.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'dex_b64' parameter");
        }
        byte[] dexBytes;
        try {
            dexBytes = Base64.decode(dexB64, Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid dex_b64 payload: " + e.getMessage());
        }
        if (dexBytes.length == 0) {
            throw new IllegalArgumentException("dex_b64 decoded to zero bytes");
        }
        if (dexBytes.length > MAX_DEX_BYTES) {
            throw new IllegalArgumentException("DEX exceeds maximum size of " + MAX_DEX_BYTES + " bytes");
        }

        String className = params.optString("class_name", "").trim();
        if (className.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'class_name' parameter");
        }
        String methodName = params.optString("method_name", "run").trim();
        if (methodName.isEmpty()) {
            methodName = "run";
        }
        boolean capture = params.optBoolean("capture_stdout", true);
        boolean exempt = params.optBoolean("exempt_hidden_api", true);
        JSONObject args = params.optJSONObject("args");
        if (args == null) {
            args = new JSONObject();
        }

        JSONObject data = new JSONObject();
        data.put("class_name", className);
        data.put("method_name", methodName);
        data.put("dex_size", dexBytes.length);
        data.put("dex_sha256", TypedValueCodec.sha256Hex(dexBytes));
        data.put("capture_stdout", capture);
        data.put("args", args);

        ProbeContext probeContext = new ProbeContext(runtime, args);
        ByteArrayOutputStream outBuffer = null;
        ByteArrayOutputStream errBuffer = null;
        ByteArrayOutputStream previousOut = null;
        ByteArrayOutputStream previousErr = null;
        Result result;

        if (capture) {
            ensureTee();
            previousOut = OUT_CAPTURE.get();
            previousErr = ERR_CAPTURE.get();
            outBuffer = new ByteArrayOutputStream();
            errBuffer = new ByteArrayOutputStream();
            OUT_CAPTURE.set(outBuffer);
            ERR_CAPTURE.set(errBuffer);
        }

        long startNs = System.nanoTime();
        try {
            if (exempt) {
                data.put("hidden_api_exempt", HiddenApiBypass.exemptAll(null));
                String strategy = HiddenApiBypass.getActiveStrategy();
                if (strategy != null) {
                    data.put("hidden_api_strategy", strategy);
                }
            }

            ClassLoader parent = DexHandler.class.getClassLoader();
            InMemoryDexClassLoader loader =
                    new InMemoryDexClassLoader(ByteBuffer.wrap(dexBytes), parent);
            Class<?> target;
            try {
                target = Class.forName(className, true, loader);
            } catch (ClassNotFoundException e) {
                result = Result.fail("ERR_ENTRYPOINT_NOT_FOUND",
                        "Class not found in DEX: " + className, data);
                return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
            }

            Method method = findEntrypoint(target, methodName);
            if (method == null) {
                result = Result.fail("ERR_ENTRYPOINT_NOT_FOUND",
                        "No supported static entrypoint " + methodName
                                + " found in " + className
                                + " (tried ProbeContext, Context+JSONObject, Context, empty)",
                        data);
                return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
            }
            data.put("entrypoint", signature(method));
            method.setAccessible(true);

            Object[] invokeArgs = buildArgs(method, runtime.getAppContext(), probeContext, args);
            Object value = method.invoke(null, invokeArgs);
            data.put("value", toJson(value, runtime.getHandleRegistry(),
                    "dex:" + className + "#" + methodName));
            result = Result.allowed(data);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            result = exceptionResult(cause, data);
        } catch (SecurityException e) {
            result = Result.of("denied", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            result = Result.of("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            if (capture) {
                restore(OUT_CAPTURE, previousOut);
                restore(ERR_CAPTURE, previousErr);
            }
        }
        return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
    }

    private static Result finish(Result result, JSONObject data, ProbeContext probeContext,
                                 ByteArrayOutputStream outBuffer, ByteArrayOutputStream errBuffer,
                                 long startNs) {
        try {
            data.put("stdout", outBuffer != null
                    ? new String(outBuffer.toByteArray(), StandardCharsets.UTF_8) : "");
            data.put("stderr", errBuffer != null
                    ? new String(errBuffer.toByteArray(), StandardCharsets.UTF_8) : "");
            JSONArray logs = new JSONArray();
            for (String line : probeContext.logs()) {
                logs.put(line);
            }
            data.put("logs", logs);
            data.put("duration_ms", Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L));
        } catch (JSONException ignored) {
        }
        return result;
    }

    private static Result exceptionResult(Throwable cause, JSONObject data) {
        if (cause instanceof SecurityException) {
            return Result.of("denied", data, JsonUtil.errorObject(cause));
        }
        return Result.of("target_exception", data, JsonUtil.errorObject(cause));
    }

    private static Method findEntrypoint(Class<?> target, String methodName) {
        Class<?>[][] candidates = new Class<?>[][]{
                {ProbeContext.class},
                {Context.class, JSONObject.class},
                {Context.class},
                {},
        };
        for (Class<?>[] parameterTypes : candidates) {
            try {
                Method method = target.getDeclaredMethod(methodName, parameterTypes);
                if (Modifier.isStatic(method.getModifiers())) {
                    return method;
                }
            } catch (NoSuchMethodException ignored) {
            }
        }
        return null;
    }

    private static Object[] buildArgs(Method method, Context context, ProbeContext probeContext,
                                      JSONObject args) {
        Class<?>[] types = method.getParameterTypes();
        if (types.length == 1 && types[0] == ProbeContext.class) {
            return new Object[]{probeContext};
        }
        if (types.length == 2) {
            return new Object[]{context, args};
        }
        if (types.length == 1) {
            return new Object[]{context};
        }
        return new Object[0];
    }

    private static String signature(Method method) {
        StringBuilder sb = new StringBuilder(method.getDeclaringClass().getName())
                .append('#').append(method.getName()).append('(');
        Class<?>[] types = method.getParameterTypes();
        for (int i = 0; i < types.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(types[i].getSimpleName());
        }
        return sb.append(')').toString();
    }

    // ---------------------------------------------------------------- serialization

    private static Object toJson(Object value, HandleRegistry registry, String source) {
        if (value == null) {
            return JSONObject.NULL;
        }
        if (value instanceof JSONObject || value instanceof JSONArray
                || value instanceof String || value instanceof Number
                || value instanceof Boolean) {
            return value;
        }
        if (value instanceof Character) {
            return value.toString();
        }
        if (value instanceof byte[]) {
            byte[] bytes = (byte[]) value;
            JSONObject out = new JSONObject();
            try {
                out.put("t", "b64");
                out.put("v", Base64.encodeToString(bytes, Base64.NO_WRAP));
                out.put("length", bytes.length);
                out.put("sha256", TypedValueCodec.sha256Hex(bytes));
            } catch (JSONException ignored) {
            }
            return out;
        }
        if (value instanceof IBinder) {
            JSONObject binder = ParcelCodec.binderJson((IBinder) value, registry, source, -1);
            return binder != null ? binder : String.valueOf(value);
        }
        if (value instanceof Map) {
            JSONObject out = new JSONObject();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                try {
                    out.put(String.valueOf(entry.getKey()), toJson(entry.getValue(), registry, source));
                } catch (JSONException ignored) {
                }
            }
            return out;
        }
        if (value instanceof Collection) {
            JSONArray out = new JSONArray();
            for (Object item : (Collection<?>) value) {
                out.put(toJson(item, registry, source));
            }
            return out;
        }
        if (value.getClass().isArray()) {
            int length = Array.getLength(value);
            JSONArray out = new JSONArray();
            for (int i = 0; i < length; i++) {
                out.put(toJson(Array.get(value, i), registry, source));
            }
            return out;
        }
        return String.valueOf(value);
    }

    // ---------------------------------------------------------------- stdout tee

    private static void ensureTee() {
        if (teeInstalled) {
            return;
        }
        synchronized (TEE_LOCK) {
            if (teeInstalled) {
                return;
            }
            System.setOut(new PrintStream(new TeeStream(System.out, OUT_CAPTURE), true));
            System.setErr(new PrintStream(new TeeStream(System.err, ERR_CAPTURE), true));
            teeInstalled = true;
        }
    }

    private static void restore(ThreadLocal<ByteArrayOutputStream> local, ByteArrayOutputStream previous) {
        if (previous != null) {
            local.set(previous);
        } else {
            local.remove();
        }
    }

    private static final class TeeStream extends OutputStream {
        private final OutputStream original;
        private final ThreadLocal<ByteArrayOutputStream> capture;

        TeeStream(OutputStream original, ThreadLocal<ByteArrayOutputStream> capture) {
            this.original = original;
            this.capture = capture;
        }

        @Override
        public void write(int b) throws IOException {
            original.write(b);
            ByteArrayOutputStream buffer = capture.get();
            if (buffer != null && buffer.size() < MAX_CAPTURE_BYTES) {
                buffer.write(b);
            }
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            original.write(b, off, len);
            ByteArrayOutputStream buffer = capture.get();
            if (buffer != null) {
                int room = MAX_CAPTURE_BYTES - buffer.size();
                if (room > 0) {
                    buffer.write(b, off, Math.min(len, room));
                }
            }
        }

        @Override
        public void flush() throws IOException {
            original.flush();
        }
    }
}