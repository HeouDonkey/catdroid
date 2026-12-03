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
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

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
        String sessionName = params.optString("session", "").trim();
        boolean resetSession = params.optBoolean("reset_session", false);
        String dexB64 = params.optString("dex_b64", "");
        byte[] dexBytes = null;
        if (dexB64.isEmpty()) {
            if (sessionName.isEmpty()) {
                throw new IllegalArgumentException("Missing required 'dex_b64' parameter");
            }
        } else {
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
        data.put("capture_stdout", capture);
        data.put("args", args);
        if (!sessionName.isEmpty()) {
            data.put("session", sessionName);
        }

        final InMemoryDexClassLoader loader;
        AgentRuntime.DexSession sessionObj = null;
        if (!sessionName.isEmpty()) {
            AgentRuntime.DexSession existing = runtime.getDexSession(sessionName);
            boolean sessionReused = false;
            boolean sessionReplaced = false;
            if (dexBytes == null) {
                if (resetSession || existing == null || existing.loader == null) {
                    return Result.fail("ERR_SESSION_NOT_FOUND",
                            "DEX session '" + sessionName + "' not found; supply code/file/dex first", data);
                }
                sessionObj = existing;
                loader = existing.loader;
                sessionReused = true;
                data.put("dex_size", existing.dexSize);
                data.put("dex_sha256", existing.dexSha256);
            } else {
                String dexSha = TypedValueCodec.sha256Hex(dexBytes);
                data.put("dex_size", dexBytes.length);
                data.put("dex_sha256", dexSha);
                if (existing != null && !resetSession && dexSha.equals(existing.dexSha256) && existing.loader != null) {
                    sessionObj = existing;
                    loader = existing.loader;
                    sessionReused = true;
                } else {
                    loader = new InMemoryDexClassLoader(
                            ByteBuffer.wrap(dexBytes), DexHandler.class.getClassLoader());
                    sessionObj = runtime.putDexSession(sessionName, loader, dexSha, dexBytes.length);
                    sessionReplaced = (existing != null);
                }
            }
            sessionObj.lastUsedMs = System.currentTimeMillis();
            sessionObj.invokeCount.incrementAndGet();
            sessionObj.classes.add(className);
            data.put("session_reused", sessionReused);
            if (sessionReplaced) {
                data.put("session_replaced", true);
            }
        } else {
            data.put("dex_size", dexBytes.length);
            data.put("dex_sha256", TypedValueCodec.sha256Hex(dexBytes));
            loader = new InMemoryDexClassLoader(
                    ByteBuffer.wrap(dexBytes), DexHandler.class.getClassLoader());
        }

        final ProbeContext probeContext = new ProbeContext(runtime, args);
        final ByteArrayOutputStream outBuffer = capture ? new ByteArrayOutputStream() : null;
        final ByteArrayOutputStream errBuffer = capture ? new ByteArrayOutputStream() : null;
        if (capture) {
            ensureTee();
        }

        final long startNs = System.nanoTime();
        if (exempt) {
            data.put("hidden_api_exempt", HiddenApiBypass.exemptAll(null));
            String strategy = HiddenApiBypass.getActiveStrategy();
            if (strategy != null) {
                data.put("hidden_api_strategy", strategy);
            }
        }

        final String finalClassName = className;
        final String finalMethodName = methodName;
        final JSONObject finalArgs = args;
        final ClassNotFoundException[] classNotFound = new ClassNotFoundException[1];
        final String[] missingMethodMsg = new String[1];
        final Method[] resolvedMethod = new Method[1];
        final Object[] invokeResult = new Object[1];
        final Throwable[] invokeError = new Throwable[1];
        final boolean[] completed = new boolean[1];

        ThreadGroup targetGroup = sessionObj != null ? sessionObj.threadGroup : runtime.getDexRootThreadGroup();
        Set<Long> beforeThreadIds = new HashSet<>();
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            beforeThreadIds.add(t.getId());
        }

        Thread runner = new Thread(targetGroup, () -> {
            ByteArrayOutputStream previousOut = null;
            ByteArrayOutputStream previousErr = null;
            if (capture) {
                previousOut = OUT_CAPTURE.get();
                previousErr = ERR_CAPTURE.get();
                OUT_CAPTURE.set(outBuffer);
                ERR_CAPTURE.set(errBuffer);
            }
            try {
                Class<?> target;
                try {
                    target = Class.forName(finalClassName, true, loader);
                } catch (ClassNotFoundException e) {
                    classNotFound[0] = e;
                    return;
                }
                Method method = findEntrypoint(target, finalMethodName);
                if (method == null) {
                    missingMethodMsg[0] = "No supported static entrypoint " + finalMethodName
                            + " found in " + finalClassName
                            + " (tried ProbeContext, Context+JSONObject, Context, empty)";
                    return;
                }
                resolvedMethod[0] = method;
                method.setAccessible(true);
                Object[] invokeArgs = buildArgs(method, runtime.getAppContext(), probeContext, finalArgs);
                invokeResult[0] = method.invoke(null, invokeArgs);
                completed[0] = true;
            } catch (Throwable t) {
                invokeError[0] = t;
            } finally {
                if (capture) {
                    restore(OUT_CAPTURE, previousOut);
                    restore(ERR_CAPTURE, previousErr);
                }
            }
        }, sessionName.isEmpty() ? "catdroid-dex-exec" : "catdroid-dex-exec:" + sessionName);

        Result result;
        try {
            runner.start();
            runner.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            result = Result.of("target_exception", data, JsonUtil.errorObject(e));
            return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
        }

        JSONArray spawnedArr = new JSONArray();
        Map<Thread, StackTraceElement[]> afterTraces = Thread.getAllStackTraces();
        for (Thread t : afterTraces.keySet()) {
            if (t == runner || !t.isAlive() || beforeThreadIds.contains(t.getId())) {
                continue;
            }
            if (isDexSpawnedThread(runtime, t)) {
                runtime.trackDexThread(t, sessionName);
                spawnedArr.put(threadSummaryJson(t, sessionName));
            }
        }
        data.put("spawned_threads", spawnedArr);
        data.put("alive_dex_threads", countAliveDexThreads(runtime));

        if (classNotFound[0] != null) {
            result = Result.fail("ERR_ENTRYPOINT_NOT_FOUND",
                    "Class not found in DEX: " + className, data);
            return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
        }
        if (missingMethodMsg[0] != null) {
            result = Result.fail("ERR_ENTRYPOINT_NOT_FOUND", missingMethodMsg[0], data);
            return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
        }
        if (resolvedMethod[0] != null) {
            data.put("entrypoint", signature(resolvedMethod[0]));
        }
        if (invokeError[0] != null) {
            Throwable err = invokeError[0];
            if (err instanceof InvocationTargetException && err.getCause() != null) {
                err = err.getCause();
            }
            result = exceptionResult(err, data);
        } else if (completed[0]) {
            data.put("value", toJson(invokeResult[0], runtime.getHandleRegistry(),
                    "dex:" + className + "#" + methodName));
            result = Result.allowed(data);
        } else {
            result = Result.fail("ERR_DEX_ABORTED", "DEX runner thread exited without completing", data);
        }
        return finish(result, data, probeContext, outBuffer, errBuffer, startNs);
    }

    public static Outcome status(AgentRuntime runtime, JSONObject params) throws JSONException {
        String sessionFilter = params.optString("session", "").trim();
        boolean allThreads = params.optBoolean("all_threads", false);
        boolean includeStack = params.optBoolean("include_stack", false);
        String nameFilter = params.optString("name_filter", "").trim().toLowerCase(Locale.ROOT);

        Map<Long, AgentRuntime.TrackedDexThread> trackedMap = runtime.snapshotDexThreads();
        Map<Thread, StackTraceElement[]> allTraces = Thread.getAllStackTraces();
        Map<String, Integer> perSessionAlive = new ConcurrentHashMap<>();
        int aliveDexThreads = 0;

        JSONArray threadsArr = new JSONArray();
        List<Thread> sortedThreads = new ArrayList<>(allTraces.keySet());
        Collections.sort(sortedThreads, (a, b) -> Long.compare(a.getId(), b.getId()));
        for (Thread t : sortedThreads) {
            if (!t.isAlive()) {
                continue;
            }
            AgentRuntime.TrackedDexThread tracked = trackedMap.get(t.getId());
            boolean inDexGroup = isInGroupHierarchy(t.getThreadGroup(), runtime.getDexRootThreadGroup());
            boolean dexSpawned = (tracked != null) || inDexGroup;
            String tSession = tracked != null ? tracked.session : sessionFromGroup(t.getThreadGroup());
            if (dexSpawned) {
                aliveDexThreads++;
                if (tSession != null && !tSession.isEmpty()) {
                    perSessionAlive.merge(tSession, 1, Integer::sum);
                }
            }
            if (!allThreads && !dexSpawned) {
                continue;
            }
            if (!sessionFilter.isEmpty() && !sessionFilter.equals(tSession)) {
                continue;
            }
            String tName = t.getName() != null ? t.getName() : "";
            if (!nameFilter.isEmpty() && !tName.toLowerCase(Locale.ROOT).contains(nameFilter)) {
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("id", t.getId());
            item.put("name", tName);
            item.put("state", t.getState().name());
            item.put("alive", t.isAlive());
            item.put("daemon", t.isDaemon());
            ThreadGroup tg = t.getThreadGroup();
            item.put("group", tg != null ? tg.getName() : JSONObject.NULL);
            item.put("session", (tSession != null && !tSession.isEmpty()) ? tSession : JSONObject.NULL);
            item.put("dex_spawned", dexSpawned);
            if (tracked != null) {
                item.put("started_at_ms", tracked.startedAtMs);
            }
            if (includeStack) {
                StackTraceElement[] frames = allTraces.get(t);
                JSONArray stackArr = new JSONArray();
                if (frames != null) {
                    int limit = Math.min(frames.length, 24);
                    for (int i = 0; i < limit; i++) {
                        stackArr.put(frames[i].toString());
                    }
                }
                item.put("stack", stackArr);
            }
            threadsArr.put(item);
        }

        JSONArray sessionsArr = new JSONArray();
        List<AgentRuntime.DexSession> sessions = runtime.listDexSessions();
        Collections.sort(sessions, (a, b) -> a.name.compareTo(b.name));
        for (AgentRuntime.DexSession s : sessions) {
            if (!sessionFilter.isEmpty() && !sessionFilter.equals(s.name)) {
                continue;
            }
            JSONObject so = new JSONObject();
            so.put("name", s.name);
            so.put("dex_sha256", s.dexSha256);
            so.put("dex_size", s.dexSize);
            so.put("invoke_count", s.invokeCount.get());
            so.put("created_at_ms", s.createdAtMs);
            so.put("last_used_ms", s.lastUsedMs);
            JSONArray clsArr = new JSONArray();
            synchronized (s.classes) {
                for (String c : s.classes) {
                    clsArr.put(c);
                }
            }
            so.put("classes", clsArr);
            so.put("alive_threads", perSessionAlive.getOrDefault(s.name, 0));
            sessionsArr.put(so);
        }

        List<String> stateKeys = new ArrayList<>(runtime.getDexState().keySet());
        Collections.sort(stateKeys);
        JSONArray stateKeysArr = new JSONArray();
        for (String k : stateKeys) {
            stateKeysArr.put(k);
        }

        JSONObject data = new JSONObject();
        data.put("epoch", runtime.getEpoch());
        data.put("sessions", sessionsArr);
        data.put("session_count", sessionsArr.length());
        data.put("state_keys", stateKeysArr);
        data.put("state_size", stateKeys.size());
        data.put("threads", threadsArr);
        data.put("thread_count", threadsArr.length());
        data.put("alive_dex_threads", aliveDexThreads);
        return Outcome.allowed(data);
    }

    public static Outcome reset(AgentRuntime runtime, JSONObject params) throws JSONException {
        String sessionFilter = params.optString("session", "").trim();
        boolean resetAll = params.optBoolean("all", false);
        boolean clearState = params.optBoolean("clear_state", false) || resetAll;
        boolean interruptAll = params.optBoolean("interrupt_all", false);
        long targetThreadId = params.optLong("interrupt_thread_id", -1L);
        String targetThreadName = params.optString("interrupt_name", "").trim().toLowerCase(Locale.ROOT);

        JSONArray interruptedIds = new JSONArray();
        if (interruptAll || targetThreadId > 0 || !targetThreadName.isEmpty()) {
            Map<Long, AgentRuntime.TrackedDexThread> trackedMap = runtime.snapshotDexThreads();
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (!t.isAlive()) {
                    continue;
                }
                AgentRuntime.TrackedDexThread tracked = trackedMap.get(t.getId());
                boolean dexSpawned = (tracked != null)
                        || isInGroupHierarchy(t.getThreadGroup(), runtime.getDexRootThreadGroup());
                if (!dexSpawned) {
                    continue;
                }
                String tSession = tracked != null ? tracked.session : sessionFromGroup(t.getThreadGroup());
                if (!sessionFilter.isEmpty() && !sessionFilter.equals(tSession)) {
                    continue;
                }
                boolean match = interruptAll
                        || (targetThreadId > 0 && t.getId() == targetThreadId)
                        || (!targetThreadName.isEmpty()
                            && (t.getName() != null && t.getName().toLowerCase(Locale.ROOT).contains(targetThreadName)));
                if (match) {
                    t.interrupt();
                    interruptedIds.put(t.getId());
                }
            }
        }

        int removedSessions = 0;
        if (resetAll) {
            removedSessions = runtime.clearDexSessions();
        } else if (!sessionFilter.isEmpty()) {
            if (runtime.removeDexSession(sessionFilter) != null) {
                removedSessions = 1;
            }
        }

        int clearedStateKeys = 0;
        if (clearState) {
            clearedStateKeys = runtime.getDexState().size();
            runtime.getDexState().clear();
        }

        JSONObject data = new JSONObject();
        data.put("removed_sessions", removedSessions);
        data.put("interrupted_threads", interruptedIds.length());
        data.put("interrupted_thread_ids", interruptedIds);
        data.put("cleared_state_keys", clearedStateKeys);
        data.put("remaining_sessions", runtime.listDexSessions().size());
        data.put("alive_dex_threads", countAliveDexThreads(runtime));
        return Outcome.allowed(data);
    }

    private static boolean isDexSpawnedThread(AgentRuntime runtime, Thread t) {
        if (isInGroupHierarchy(t.getThreadGroup(), runtime.getDexRootThreadGroup())) {
            return true;
        }
        String name = t.getName();
        if (name == null) {
            return true;
        }
        if (name.startsWith("catdroid-worker")
                || name.startsWith("catdroid-control")
                || name.startsWith("catdroid-bait-")
                || name.startsWith("Binder:")
                || name.startsWith("Finalizer")
                || name.startsWith("ReferenceQueue")
                || name.equals("HeapTaskDaemon")
                || name.equals("Profile Saver")
                || name.equals("Jit thread pool")
                || name.equals("Signal Catcher")
                || name.equals("RenderThread")
                || name.startsWith("hwuiTask")
                || name.startsWith("QueuedWork")
                || name.equals("ConnectivityThread")) {
            return false;
        }
        ThreadGroup tg = t.getThreadGroup();
        return tg == null || !"system".equals(tg.getName());
    }

    private static boolean isInGroupHierarchy(ThreadGroup group, ThreadGroup root) {
        ThreadGroup cur = group;
        while (cur != null) {
            if (cur == root) {
                return true;
            }
            cur = cur.getParent();
        }
        return false;
    }

    private static String sessionFromGroup(ThreadGroup group) {
        ThreadGroup cur = group;
        while (cur != null) {
            String name = cur.getName();
            if (name != null && name.startsWith("catdroid-dex-session:")) {
                return name.substring("catdroid-dex-session:".length());
            }
            cur = cur.getParent();
        }
        return "";
    }

    private static int countAliveDexThreads(AgentRuntime runtime) {
        Map<Long, AgentRuntime.TrackedDexThread> trackedMap = runtime.snapshotDexThreads();
        int count = 0;
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (!t.isAlive()) {
                continue;
            }
            if (trackedMap.containsKey(t.getId())
                    || isInGroupHierarchy(t.getThreadGroup(), runtime.getDexRootThreadGroup())) {
                count++;
            }
        }
        return count;
    }

    private static JSONObject threadSummaryJson(Thread t, String sessionName) throws JSONException {
        JSONObject item = new JSONObject();
        item.put("id", t.getId());
        item.put("name", t.getName());
        item.put("daemon", t.isDaemon());
        item.put("state", t.getState().name());
        ThreadGroup tg = t.getThreadGroup();
        item.put("group", tg != null ? tg.getName() : JSONObject.NULL);
        String resolvedSession = !sessionName.isEmpty() ? sessionName : sessionFromGroup(tg);
        item.put("session", !resolvedSession.isEmpty() ? resolvedSession : JSONObject.NULL);
        return item;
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