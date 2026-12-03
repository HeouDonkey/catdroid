package dev.catdroid.agent.api;

import android.content.Context;
import android.os.IBinder;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.binder.HiddenApiBypass;
import dev.catdroid.agent.binder.ServiceManagerBridge;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Stable, in-memory API exposed to DEX snippets loaded by {@code dex.run}.
 *
 * <p>This class is packaged standalone in {@code catdroid-api.jar} so host-side Java sources can
 * compile against it. The runtime instance is supplied by {@code DexHandler}; snippet entrypoints
 * may declare a single {@code ProbeContext} parameter.</p>
 */
public final class ProbeContext {

    private final AgentRuntime runtime;
    private final JSONObject args;
    private final List<String> logs = Collections.synchronizedList(new ArrayList<String>());

    public ProbeContext(AgentRuntime runtime, JSONObject args) {
        if (runtime == null) {
            throw new IllegalArgumentException("AgentRuntime is required");
        }
        this.runtime = runtime;
        this.args = args != null ? args : new JSONObject();
    }

    /** Android application context of the CatDroid agent. */
    public Context context() {
        return runtime.getAppContext();
    }

    /** JSON object supplied through {@code dex.run --args-json / --arg}. Never null. */
    public JSONObject args() {
        return args;
    }

    public String packageName() {
        return runtime.getPackageName();
    }

    public String epoch() {
        return runtime.getEpoch();
    }

    /** Resolve an existing {@code b_*} / {@code sc_*} handle. Throws when stale or unknown. */
    public IBinder getHandle(String handleId) {
        return runtime.getHandleRegistry().resolveBinder(handleId);
    }

    /** Register a binder as {@code b_001}, {@code b_002}, ... and return its handle id. */
    public String registerBinder(IBinder binder, String source) {
        return runtime.getHandleRegistry().registerBinder(binder,
                source != null ? source : "dex");
    }

    /** Non-blocking ServiceManager lookup; null when absent or not findable. */
    public IBinder getService(String name) {
        return ServiceManagerBridge.checkService(name);
    }

    /** Apply the hidden-API exemption policy. Returns true when the bypass ran. */
    public boolean ensureHiddenApiExempt() {
        return HiddenApiBypass.exemptAll(null);
    }

    /** Append a diagnostic line returned under {@code logs} by {@code dex.run}. */
    public void log(String message) {
        if (message != null && logs.size() < 2000) {
            logs.add(message);
        }
    }

    /** Process-wide shared state map preserved across {@code dex.run} calls in this epoch. */
    public Map<String, Object> state() {
        return runtime.getDexState();
    }

    /** Read a shared state value persisted across {@code dex.run} calls in this process epoch. */
    public Object getState(String key) {
        return key != null ? runtime.getDexState().get(key) : null;
    }

    /** Store (or remove when null) a shared state value across {@code dex.run} calls in this epoch. */
    public Object putState(String key, Object value) {
        if (key == null) {
            throw new IllegalArgumentException("State key must not be null");
        }
        return value == null
                ? runtime.getDexState().remove(key)
                : runtime.getDexState().put(key, value);
    }

    /** Remove and return a shared state value from the epoch-scoped dex state map. */
    public Object removeState(String key) {
        return key != null ? runtime.getDexState().remove(key) : null;
    }

    /** Internal accessor used by {@code DexHandler} to return collected log lines. */
    public List<String> logs() {
        synchronized (logs) {
            return new ArrayList<>(logs);
        }
    }

    /** Internal accessor for handlers that need the full runtime. */
    public AgentRuntime runtime() {
        return runtime;
    }

    /** Internal helper: whether the registry contains the given handle id. */
    public boolean hasHandle(String handleId) {
        return handleId != null && runtime.getHandleRegistry().peek(handleId) != null;
    }

    /** Internal helper: release one handle. */
    public boolean releaseHandle(String handleId) {
        return runtime.getHandleRegistry().release(handleId, runtime.getAppContext());
    }

    public String idleTtlDescription() {
        long ttl = runtime.getHandleRegistry().getIdleTtlMs();
        return (ttl / 1000L) + "s";
    }
}