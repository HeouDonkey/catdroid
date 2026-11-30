package dev.catdroid.agent.state;

import android.content.Context;
import android.content.ServiceConnection;
import android.os.IBinder;

import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * Epoch-scoped registry of live Binder and ServiceConnection handles.
 *
 * <p>Handles are named {@code b_001} (raw IBinder) and {@code sc_001} (ServiceConnection + Binder).
 * Entries auto-expire after an idle TTL, are removed when their Binder dies, and are released
 * deterministically via {@code handle.release}.</p>
 */
public final class HandleRegistry {

    public static final long DEFAULT_IDLE_TTL_MS = 5 * 60 * 1000L;

    public static final class StaleHandleException extends RuntimeException {
        public final String handleId;

        public StaleHandleException(String handleId, String message) {
            super(message);
            this.handleId = handleId;
        }
    }

    public static final class Entry {
        public final String id;
        public final String kind;
        public final IBinder binder;
        public final ServiceConnection connection;
        public final String component;
        public final String source;
        public final long createdAtMs;
        public volatile long lastUsedMs;
        public volatile boolean dead;
        public volatile IBinder.DeathRecipient deathRecipient;

        Entry(String id, String kind, IBinder binder, ServiceConnection connection, String component) {
            this(id, kind, binder, connection, component, null);
        }

        Entry(String id, String kind, IBinder binder, ServiceConnection connection, String component,
              String source) {
            this.id = id;
            this.kind = kind;
            this.binder = binder;
            this.connection = connection;
            this.component = component;
            this.source = source;
            this.createdAtMs = System.currentTimeMillis();
            this.lastUsedMs = this.createdAtMs;
        }
    }

    private final Object lock = new Object();
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();
    private final String epoch;
    private final long idleTtlMs;
    private int connectionSeq;
    private int binderSeq;

    public HandleRegistry(String epoch) {
        this(epoch, DEFAULT_IDLE_TTL_MS);
    }

    public HandleRegistry(String epoch, long idleTtlMs) {
        this.epoch = epoch;
        this.idleTtlMs = idleTtlMs > 0 ? idleTtlMs : DEFAULT_IDLE_TTL_MS;
    }

    public String getEpoch() {
        return epoch;
    }

    public long getIdleTtlMs() {
        return idleTtlMs;
    }

    public String registerServiceConnection(ServiceConnection connection, IBinder binder, String component) {
        if (connection == null || binder == null) {
            throw new IllegalArgumentException("ServiceConnection and IBinder are required");
        }
        synchronized (lock) {
            String id = String.format("sc_%03d", ++connectionSeq);
            Entry entry = new Entry(id, "service", binder, connection, component);
            entries.put(id, entry);
            linkDeath(entry);
            return id;
        }
    }

    /** Register a raw IBinder (framework service, sub-binder, DEX result) as {@code b_001}. */
    public String registerBinder(IBinder binder, String source) {
        if (binder == null) {
            throw new IllegalArgumentException("IBinder is required");
        }
        synchronized (lock) {
            String id = String.format("b_%03d", ++binderSeq);
            Entry entry = new Entry(id, "binder", binder, null, null, source);
            entries.put(id, entry);
            linkDeath(entry);
            return id;
        }
    }

    private void linkDeath(final Entry entry) {
        try {
            IBinder.DeathRecipient recipient = () -> {
                entry.dead = true;
                synchronized (lock) {
                    entries.remove(entry.id);
                }
            };
            entry.deathRecipient = recipient;
            entry.binder.linkToDeath(recipient, 0);
        } catch (Throwable ignored) {
            // Binder may already be dead; the entry stays visible but flagged by liveness checks.
        }
    }

    public Entry peek(String id) {
        synchronized (lock) {
            Entry entry = entries.get(id);
            if (entry == null || entry.dead) {
                return null;
            }
            return entry;
        }
    }

    public Entry require(String id) {
        Entry entry = peek(id);
        if (entry == null) {
            throw new StaleHandleException(id,
                    "ERR_STALE_HANDLE: handle " + id + " is unknown, released, or from a previous epoch " + epoch);
        }
        entry.lastUsedMs = System.currentTimeMillis();
        return entry;
    }

    public IBinder resolveBinder(String id) {
        Entry entry = require(id);
        if (!entry.binder.pingBinder()) {
            entry.dead = true;
            synchronized (lock) {
                entries.remove(id);
            }
            throw new StaleHandleException(id, "ERR_STALE_HANDLE: binder " + id + " is no longer alive");
        }
        return entry.binder;
    }

    public boolean release(String id, Context ctx) {
        Entry entry;
        synchronized (lock) {
            entry = entries.remove(id);
        }
        if (entry == null) {
            return false;
        }
        return destroy(entry, ctx);
    }


    /** Release every live handle. Returns the number of handles destroyed. */
    public int releaseAll(Context ctx) {
        List<Entry> removed = new ArrayList<>();
        synchronized (lock) {
            removed.addAll(entries.values());
            entries.clear();
        }
        for (Entry entry : removed) {
            destroy(entry, ctx);
        }
        return removed.size();
    }

    public int sweepIdle(Context ctx) {
        long now = System.currentTimeMillis();
        List<Entry> expired = new ArrayList<>();
        synchronized (lock) {
            Iterator<Entry> it = entries.values().iterator();
            while (it.hasNext()) {
                Entry entry = it.next();
                if (entry.dead || now - entry.lastUsedMs > idleTtlMs) {
                    it.remove();
                    expired.add(entry);
                }
            }
        }
        for (Entry entry : expired) {
            destroy(entry, ctx);
        }
        return expired.size();
    }

    private boolean destroy(Entry entry, Context ctx) {
        if (entry.deathRecipient != null) {
            try {
                entry.binder.unlinkToDeath(entry.deathRecipient, 0);
            } catch (Throwable ignored) {
            }
        }
        if (entry.connection != null && ctx != null) {
            try {
                ctx.unbindService(entry.connection);
            } catch (Throwable ignored) {
                // Already unbound / target process gone.
            }
        }
        return true;
    }

    public JSONArray list() {
        JSONArray arr = new JSONArray();
        long now = System.currentTimeMillis();
        synchronized (lock) {
            for (Entry entry : entries.values()) {
                if (entry.dead) {
                    continue;
                }
                try {
                    JSONObject item = new JSONObject();
                    item.put("handle_id", entry.id);
                    item.put("kind", entry.kind);
                    item.put("component", entry.component != null ? entry.component : JSONObject.NULL);
                    item.put("source", entry.source != null ? entry.source : JSONObject.NULL);
                    item.put("alive", entry.binder.pingBinder());
                    item.put("epoch", epoch);
                    item.put("age_ms", now - entry.createdAtMs);
                    item.put("idle_ms", now - entry.lastUsedMs);
                    item.put("interface_descriptor", safeDescriptor(entry.binder));
                    arr.put(item);
                } catch (JSONException ignored) {
                }
            }
        }
        return arr;
    }

    public int size() {
        synchronized (lock) {
            return entries.size();
        }
    }

    public static String safeDescriptor(IBinder binder) {
        try {
            return binder.getInterfaceDescriptor();
        } catch (Throwable t) {
            return null;
        }
    }

    public static JSONObject errorFor(StaleHandleException e) {
        JSONObject err = JsonUtil.simpleError("ERR_STALE_HANDLE", e.getMessage());
        try {
            err.put("handle_id", e.handleId);
        } catch (JSONException ignored) {
        }
        return err;
    }
}