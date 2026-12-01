package dev.catdroid.agent.sink;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;

import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Passive ring buffer of probe hits plus the mutable active {@code bait} configuration served by
 * {@link ProbeProvider} and {@link ProbeActivity}.
 *
 * <p>Also keeps an epoch-scoped registry of {@link PendingIntent}s handed to the probe components
 * (via Intent extras, result Intents, or Messenger payloads) so they can be audited and fired
 * on demand through {@code sink.fire_pending_intent}.</p>
 */
public final class SinkStore {

    public static final int MAX_EVENTS = 200;
    public static final int MAX_PENDING_INTENTS = 64;
    public static final int MAX_EXTRA_SCAN_DEPTH = 3;

    public static final class ProviderRoute {
        public String path = "*";
        public List<String> columns = new ArrayList<>();
        public List<JSONObject> rows = new ArrayList<>();
        public String mimeType;
        public byte[] payload = new byte[0];
        public long delayMs;
        public JSONObject callReply = new JSONObject();
    }

    public static final class ActivityReply {
        public int resultCode = 0;
        public boolean autoReadUri = true;
        public JSONObject intentSpec = new JSONObject();
    }

    /** One captured {@link PendingIntent}: identity, creator, provenance, and API 31+ type flags. */
    public static final class PendingIntentEntry {
        public String id;
        public PendingIntent pendingIntent;
        public String creatorPackage;
        public int creatorUid;
        public String source;
        public long capturedAtMs;
        public boolean isImmutable;
        public boolean isActivity;
        public boolean isBroadcast;
        public boolean isService;

        public JSONObject toJson() throws JSONException {
            JSONObject out = new JSONObject();
            out.put("id", id);
            out.put("creator_package", creatorPackage != null ? creatorPackage : JSONObject.NULL);
            out.put("creator_uid", creatorUid);
            out.put("source", source != null ? source : JSONObject.NULL);
            out.put("captured_at_ms", capturedAtMs);
            out.put("immutable", isImmutable);
            out.put("activity", isActivity);
            out.put("broadcast", isBroadcast);
            out.put("service", isService);
            return out;
        }
    }

    private final Object lock = new Object();
    private final Context appContext;
    private final ArrayDeque<JSONObject> events = new ArrayDeque<>();
    private final LinkedHashMap<String, ProviderRoute> providerRoutes = new LinkedHashMap<>();
    private final LinkedHashMap<String, PendingIntentEntry> pendingIntents = new LinkedHashMap<>();
    private volatile ActivityReply activityReply;
    private long nextSeq = 1;
    private long nextPendingIntentSeq = 1;

    public SinkStore(Context appContext) {
        this.appContext = appContext;
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------

    /**
     * Renders {@code dev.catdroid.agent.sink.ProbeProvider} as
     * {@code <package>/dev.catdroid.agent.sink.ProbeProvider} so events can be matched against the
     * component names the CLI accepts.
     */
    private Object localComponent(String component) {
        if (component == null) {
            return JSONObject.NULL;
        }
        String pkg = appContext != null ? appContext.getPackageName() : null;
        if (pkg == null || pkg.isEmpty() || component.startsWith(pkg + "/")) {
            return component;
        }
        return pkg + "/" + component;
    }

    public JSONObject record(String component, String op) {
        JSONObject event = new JSONObject();
        int callingUid = Binder.getCallingUid();
        try {
            event.put("component", localComponent(component));
            event.put("op", op != null ? op : JSONObject.NULL);
            event.put("calling_uid", callingUid);
            event.put("calling_package", resolveCallingPackage(callingUid));
            event.put("uri", JSONObject.NULL);
            event.put("intent", JSONObject.NULL);
            event.put("args", JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        synchronized (lock) {
            try {
                event.put("seq", nextSeq++);
                event.put("ts", System.currentTimeMillis());
            } catch (JSONException ignored) {
            }
            events.addLast(event);
            while (events.size() > MAX_EVENTS) {
                events.removeFirst();
            }
        }
        return event;
    }

    public static void setUri(JSONObject event, Uri uri) {
        if (event == null) {
            return;
        }
        try {
            event.put("uri", uri != null ? uri.toString() : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
    }

    public static void setIntent(JSONObject event, JSONObject intent) {
        if (event == null) {
            return;
        }
        try {
            event.put("intent", intent != null ? intent : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
    }

    public static void setArgs(JSONObject event, JSONObject args) {
        if (event == null) {
            return;
        }
        try {
            event.put("args", args != null ? args : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
    }

    public JSONArray events(int limit, long sinceSeq, String component) {
        int cap = Math.max(1, Math.min(limit, MAX_EVENTS));
        JSONArray out = new JSONArray();
        synchronized (lock) {
            List<JSONObject> snapshot = new ArrayList<>(events);
            int start = snapshot.size();
            for (int i = 0; i < snapshot.size(); i++) {
                if (snapshot.get(i).optLong("seq", 0L) > sinceSeq) {
                    start = i;
                    break;
                }
            }
            for (int i = start; i < snapshot.size() && out.length() < cap; i++) {
                JSONObject event = snapshot.get(i);
                if (component != null && !component.isEmpty()
                        && !component.equals(event.optString("component", ""))) {
                    continue;
                }
                try {
                    out.put(new JSONObject(event.toString()));
                } catch (JSONException ignored) {
                }
            }
        }
        return out;
    }

    public long nextSeq() {
        synchronized (lock) {
            return nextSeq;
        }
    }

    public int eventCount() {
        synchronized (lock) {
            return events.size();
        }
    }

    public int clearEvents() {
        synchronized (lock) {
            int n = events.size();
            events.clear();
            return n;
        }
    }

    private String resolveCallingPackage(int uid) {
        try {
            PackageManager pm = appContext.getPackageManager();
            String[] pkgs = pm.getPackagesForUid(uid);
            if (pkgs != null && pkgs.length > 0) {
                return pkgs[0];
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    // ------------------------------------------------------------------
    // PendingIntent registry
    // ------------------------------------------------------------------

    /**
     * Registers a {@link PendingIntent} under a fresh {@code pi_NNN} id (or returns the existing id
     * when the same token was captured before). The registry is bounded ({@link #MAX_PENDING_INTENTS},
     * oldest evicted first) and lives only for this agent epoch.
     */
    public String registerPendingIntent(PendingIntent pi, String source) {
        if (pi == null) {
            return null;
        }
        synchronized (lock) {
            for (PendingIntentEntry existing : pendingIntents.values()) {
                if (existing.pendingIntent.equals(pi)) {
                    return existing.id;
                }
            }
            PendingIntentEntry entry = new PendingIntentEntry();
            entry.id = String.format(Locale.ROOT, "pi_%03d", nextPendingIntentSeq++);
            entry.source = source;
            describePendingIntent(entry, pi);
            pendingIntents.put(entry.id, entry);
            while (pendingIntents.size() > MAX_PENDING_INTENTS) {
                Iterator<String> it = pendingIntents.keySet().iterator();
                if (!it.hasNext()) {
                    break;
                }
                it.next();
                it.remove();
            }
            return entry.id;
        }
    }

    /** Fills {@code entry} with the creator identity and API 31+ type flags of {@code pi}. */
    public static void describePendingIntent(PendingIntentEntry entry, PendingIntent pi) {
        entry.pendingIntent = pi;
        entry.capturedAtMs = System.currentTimeMillis();
        try {
            entry.creatorPackage = pi.getCreatorPackage();
            entry.creatorUid = pi.getCreatorUid();
        } catch (Throwable ignored) {
        }
        // isImmutable()/isActivity()/... only exist on API 31+; the guard keeps minSdk 29 safe.
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                entry.isImmutable = pi.isImmutable();
                entry.isActivity = pi.isActivity();
                entry.isBroadcast = pi.isBroadcast();
                entry.isService = pi.isService();
            } catch (Throwable ignored) {
            }
        }
    }

    /** Summary of a registered {@link PendingIntent} in the {@code sink.pending_intents} entry format. */
    public static JSONObject pendingIntentSummaryJson(PendingIntentEntry entry) throws JSONException {
        if (entry == null) {
            return null;
        }
        JSONObject out = entry.toJson();
        out.put("pi_id", entry.id != null ? entry.id : JSONObject.NULL);
        return out;
    }

    /** Registers every {@link PendingIntent} found in {@code intent}'s extras (nested up to depth 3). */
    public int captureIntentPendingIntents(Intent intent, String source) {
        if (intent == null) {
            return 0;
        }
        try {
            return captureBundlePendingIntents(intent.getExtras(), source);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    /** Registers every {@link PendingIntent} found in {@code bundle} (nested Bundle/Intent up to depth 3). */
    public int captureBundlePendingIntents(Bundle bundle, String source) {
        int[] count = new int[1];
        scanBundleForPendingIntents(bundle, source, 1, count);
        return count[0];
    }

    private void scanBundleForPendingIntents(Bundle bundle, String source, int depth, int[] count) {
        if (bundle == null) {
            return;
        }
        try {
            for (String key : bundle.keySet()) {
                Object value;
                try {
                    value = bundle.get(key);
                } catch (Throwable ignored) {
                    continue;
                }
                if (value instanceof PendingIntent) {
                    registerPendingIntent((PendingIntent) value, source);
                    count[0]++;
                } else if (depth < MAX_EXTRA_SCAN_DEPTH) {
                    if (value instanceof Bundle) {
                        scanBundleForPendingIntents((Bundle) value, source, depth + 1, count);
                    } else if (value instanceof Intent) {
                        try {
                            scanBundleForPendingIntents(((Intent) value).getExtras(), source, depth + 1, count);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public JSONArray pendingIntentsJson() throws JSONException {
        JSONArray arr = new JSONArray();
        synchronized (lock) {
            for (PendingIntentEntry entry : pendingIntents.values()) {
                arr.put(entry.toJson());
            }
        }
        return arr;
    }

    public PendingIntentEntry getPendingIntent(String piId) {
        if (piId == null) {
            return null;
        }
        synchronized (lock) {
            return pendingIntents.get(piId);
        }
    }

    public void clearPendingIntents() {
        synchronized (lock) {
            pendingIntents.clear();
        }
    }

    // ------------------------------------------------------------------
    // Provider bait
    // ------------------------------------------------------------------

    public static String normalizeRouteKey(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "*";
        }
        String key = raw.trim();
        if ("*".equals(key)) {
            return key;
        }
        if (!key.startsWith("/")) {
            key = "/" + key;
        }
        return key;
    }

    public ProviderRoute setProviderRoute(String path, JSONObject params) throws JSONException {
        ProviderRoute route = new ProviderRoute();
        route.path = normalizeRouteKey(path);

        List<String> columns = new ArrayList<>();
        JSONArray colArr = params.optJSONArray("columns");
        if (colArr != null) {
            for (int i = 0; i < colArr.length(); i++) {
                String col = colArr.optString(i, "");
                if (!col.isEmpty()) {
                    columns.add(col);
                }
            }
        }

        List<JSONObject> rows = new ArrayList<>();
        JSONArray rowArr = params.optJSONArray("rows");
        if (rowArr != null) {
            for (int i = 0; i < rowArr.length(); i++) {
                JSONObject row = rowArr.optJSONObject(i);
                if (row != null) {
                    rows.add(row);
                }
            }
        } else if (params.has("display_name") || params.has("size") || params.has("text")
                || params.has("payload_b64")) {
            JSONObject row = new JSONObject();
            String text = params.optString("text", "");
            row.put("_id", 1);
            row.put("_display_name", params.optString("display_name", "bait.bin"));
            row.put("_size",
                    params.has("size") ? params.optLong("size") : text.getBytes(StandardCharsets.UTF_8).length);
            row.put("data", text);
            rows.add(row);
        }

        if (columns.isEmpty()) {
            columns.add("_id");
            columns.add("_display_name");
            columns.add("_size");
            columns.add("data");
        }

        route.columns = columns;
        route.rows = rows;
        route.mimeType = params.has("mime_type") ? params.optString("mime_type", "") : null;
        route.delayMs = Math.max(0L, params.optLong("delay_ms", 0L));

        byte[] payload = params.optString("payload_b64", "").isEmpty()
                ? params.optString("text", "").getBytes(StandardCharsets.UTF_8)
                : Base64.decode(params.optString("payload_b64", ""), Base64.DEFAULT);
        route.payload = payload;
        route.callReply = params.optJSONObject("call_reply") != null
                ? params.optJSONObject("call_reply")
                : new JSONObject();

        synchronized (lock) {
            providerRoutes.remove(route.path);
            providerRoutes.put(route.path, route);
        }
        return route;
    }

    public ProviderRoute resolveProviderRoute(Uri uri) {
        String path = uri != null ? uri.getPath() : null;
        synchronized (lock) {
            ProviderRoute best = null;
            int bestLen = -1;
            for (Map.Entry<String, ProviderRoute> entry : providerRoutes.entrySet()) {
                String key = entry.getKey();
                if ("*".equals(key)) {
                    if (best == null) {
                        best = entry.getValue();
                    }
                    continue;
                }
                if (path != null && path.startsWith(key) && key.length() > bestLen) {
                    best = entry.getValue();
                    bestLen = key.length();
                }
            }
            return best;
        }
    }

    public JSONArray providerRoutesJson() throws JSONException {
        JSONArray arr = new JSONArray();
        synchronized (lock) {
            for (ProviderRoute route : providerRoutes.values()) {
                JSONObject item = new JSONObject();
                item.put("path", route.path);
                item.put("columns", new JSONArray(route.columns));
                JSONArray rows = new JSONArray();
                for (JSONObject row : route.rows) {
                    rows.put(new JSONObject(row.toString()));
                }
                item.put("rows", rows);
                item.put("mime_type", route.mimeType != null ? route.mimeType : JSONObject.NULL);
                item.put("payload_bytes", route.payload.length);
                item.put("payload_sha256", TypedValueCodec.sha256Hex(route.payload));
                item.put("payload_text_preview", TypedValueCodec.toSafePreview(route.payload));
                item.put("delay_ms", route.delayMs);
                item.put("call_reply", new JSONObject(route.callReply.toString()));
                arr.put(item);
            }
        }
        return arr;
    }

    public void clearProviderRoutes() {
        synchronized (lock) {
            providerRoutes.clear();
        }
    }

    // ------------------------------------------------------------------
    // Activity bait
    // ------------------------------------------------------------------

    public void setActivityReply(JSONObject params) throws JSONException {
        ActivityReply reply = new ActivityReply();
        reply.resultCode = params.optInt("result_code", 0);
        reply.autoReadUri = params.optBoolean("auto_read_uri", true);
        JSONObject spec = params.optJSONObject("intent");
        if (spec == null) {
            spec = new JSONObject();
            Iterator<String> keys = params.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                if ("result_code".equals(key) || "auto_read_uri".equals(key) || "intent".equals(key)) {
                    continue;
                }
                spec.put(key, params.opt(key));
            }
        }
        reply.intentSpec = spec;
        this.activityReply = reply;
    }

    public ActivityReply getActivityReply() {
        return activityReply;
    }

    public void clearActivityReply() {
        this.activityReply = null;
    }

    public JSONObject activityReplyJson() throws JSONException {
        ActivityReply reply = activityReply;
        if (reply == null) {
            return null;
        }
        JSONObject out = new JSONObject();
        out.put("result_code", reply.resultCode);
        out.put("auto_read_uri", reply.autoReadUri);
        out.put("intent", new JSONObject(reply.intentSpec.toString()));
        return out;
    }
}