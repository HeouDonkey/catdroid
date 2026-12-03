package dev.catdroid.agent.sink;

import android.app.PendingIntent;
import android.content.ContentValues;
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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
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
    private static final String EVENTS_FILE = "catdroid_sink_events.json";
    private static final String BAIT_FILE = "catdroid_bait_routes.json";

    public static final class ProviderRoute {
        public String path = "*";
        public List<String> columns = new ArrayList<>();
        public List<JSONObject> rows = new ArrayList<>();
        public String mimeType;
        public byte[] payload = new byte[0];
        public long delayMs;
        public JSONObject callReply = new JSONObject();
        public boolean applyUpdates;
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
        loadPersistedState();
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
            saveEventsLocked();
        }
        return event;
    }

    public void flushEvents() {
        synchronized (lock) {
            saveEventsLocked();
        }
    }

    public static void setUri(JSONObject event, Uri uri) {
        if (event == null) {
            return;
        }
        synchronized (event) {
            try {
                event.put("uri", uri != null ? uri.toString() : JSONObject.NULL);
            } catch (JSONException ignored) {
            }
        }
    }

    public static void setIntent(JSONObject event, JSONObject intent) {
        if (event == null) {
            return;
        }
        synchronized (event) {
            try {
                event.put("intent", intent != null ? intent : JSONObject.NULL);
            } catch (JSONException ignored) {
            }
        }
    }

    public static void setArgs(JSONObject event, JSONObject args) {
        if (event == null) {
            return;
        }
        synchronized (event) {
            try {
                event.put("args", args != null ? args : JSONObject.NULL);
            } catch (JSONException ignored) {
            }
        }
    }

    public JSONArray events(int limit, long sinceSeq, String component) {
        int cap = Math.max(1, Math.min(limit, MAX_EVENTS));
        JSONArray out = new JSONArray();
        synchronized (lock) {
            List<JSONObject> snapshot = new ArrayList<>(events);
            int start = snapshot.size();
            for (int i = 0; i < snapshot.size(); i++) {
                JSONObject ev = snapshot.get(i);
                long seq;
                synchronized (ev) {
                    seq = ev.optLong("seq", 0L);
                }
                if (seq > sinceSeq) {
                    start = i;
                    break;
                }
            }
            for (int i = start; i < snapshot.size() && out.length() < cap; i++) {
                JSONObject event = snapshot.get(i);
                String serialized;
                synchronized (event) {
                    if (component != null && !component.isEmpty()
                            && !component.equals(event.optString("component", ""))) {
                        continue;
                    }
                    serialized = event.toString();
                }
                try {
                    out.put(new JSONObject(serialized));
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
            saveEventsLocked();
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
        route.applyUpdates = params.optBoolean("apply_updates", false);

        synchronized (lock) {
            providerRoutes.remove(route.path);
            providerRoutes.put(route.path, route);
            saveBaitLocked();
        }
        return route;
    }

    public ProviderRoute resolveProviderRoute(Uri uri) {
        synchronized (lock) {
            return resolveProviderRouteLocked(uri);
        }
    }

    /** Returns a thread-safe detached copy of the resolved route (columns and rows cloned). */
    public ProviderRoute snapshotProviderRoute(Uri uri) {
        synchronized (lock) {
            ProviderRoute route = resolveProviderRouteLocked(uri);
            if (route == null) {
                return null;
            }
            ProviderRoute copy = new ProviderRoute();
            copy.path = route.path;
            copy.columns = new ArrayList<>(route.columns);
            copy.rows = new ArrayList<>(route.rows.size());
            for (JSONObject row : route.rows) {
                try {
                    copy.rows.add(new JSONObject(row.toString()));
                } catch (JSONException ignored) {
                }
            }
            copy.mimeType = route.mimeType;
            copy.payload = route.payload;
            copy.delayMs = route.delayMs;
            copy.applyUpdates = route.applyUpdates;
            try {
                copy.callReply = new JSONObject(route.callReply.toString());
            } catch (JSONException ignored) {
                copy.callReply = new JSONObject();
            }
            return copy;
        }
    }

    private ProviderRoute resolveProviderRouteLocked(Uri uri) {
        String path = uri != null ? uri.getPath() : null;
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

    public int applyProviderUpdate(
            Uri uri,
            ContentValues values,
            String selection,
            String[] selectionArgs,
            JSONObject args
    ) {
        synchronized (lock) {
            ProviderRoute route = resolveProviderRouteLocked(uri);
            if (route == null || !route.applyUpdates) {
                try {
                    if (args != null) {
                        args.put("applied", false);
                    }
                } catch (JSONException ignored) {
                }
                return 1;
            }
            if (values == null || values.size() == 0) {
                try {
                    if (args != null) {
                        args.put("applied", true);
                        args.put("updated_rows", 0);
                    }
                } catch (JSONException ignored) {
                }
                return 0;
            }
            int updated = 0;
            for (JSONObject row : route.rows) {
                if (!matchesSelection(row, selection, selectionArgs)) {
                    continue;
                }
                for (String col : values.keySet()) {
                    Object val = values.get(col);
                    Object jsonVal;
                    if (val == null) {
                        jsonVal = JSONObject.NULL;
                    } else if (val instanceof byte[]) {
                        JSONObject blob = new JSONObject();
                        try {
                            blob.put("t", "b64");
                            blob.put("v", Base64.encodeToString((byte[]) val, Base64.NO_WRAP));
                        } catch (JSONException ignored) {
                        }
                        jsonVal = blob;
                    } else if (val instanceof Number || val instanceof Boolean || val instanceof String) {
                        jsonVal = val;
                    } else {
                        jsonVal = String.valueOf(val);
                    }
                    try {
                        row.put(col, jsonVal);
                    } catch (JSONException ignored) {
                    }
                    if (!route.columns.contains(col)) {
                        route.columns.add(col);
                    }
                }
                updated++;
            }
            if (updated > 0) {
                saveBaitLocked();
            }
            try {
                if (args != null) {
                    args.put("applied", true);
                    args.put("updated_rows", updated);
                }
            } catch (JSONException ignored) {
            }
            return updated;
        }
    }

    private static boolean matchesSelection(
            JSONObject row,
            String selection,
            String[] selectionArgs
    ) {
        if (selection == null || selection.trim().isEmpty()) {
            return true;
        }
        List<String> clauses = splitTopLevelAnd(selection);
        int argIdx = 0;
        for (String rawClause : clauses) {
            String clause = stripOuterParens(rawClause.trim());
            if (clause.isEmpty()) {
                continue;
            }
            String upper = clause.toUpperCase(Locale.ROOT);
            if (upper.endsWith(" IS NOT NULL")) {
                String col = normalizeColumnName(clause.substring(0, clause.length() - 12));
                if (col.isEmpty() || !row.has(col) || row.isNull(col)) {
                    return false;
                }
                continue;
            }
            if (upper.endsWith(" IS NULL")) {
                String col = normalizeColumnName(clause.substring(0, clause.length() - 8));
                if (col.isEmpty() || (row.has(col) && !row.isNull(col))) {
                    return false;
                }
                continue;
            }
            int neq = findNotEqualsOperator(clause);
            int eq = neq >= 0 ? -1 : findEqualsOperator(clause);
            if (neq <= 0 && eq <= 0) {
                return false;
            }
            boolean negate = neq > 0;
            String col = normalizeColumnName(clause.substring(0, negate ? neq : eq));
            String rhs = clause.substring(negate ? neq + 2 : eq + 1).trim();
            if (col.isEmpty() || rhs.isEmpty()) {
                return false;
            }
            String targetVal;
            if ("?".equals(rhs)) {
                if (selectionArgs == null || argIdx >= selectionArgs.length || selectionArgs[argIdx] == null) {
                    return false;
                }
                targetVal = selectionArgs[argIdx++];
            } else {
                targetVal = unquoteSqlLiteral(rhs);
            }
            if (!row.has(col) || row.isNull(col)) {
                return false;
            }
            boolean equals = String.valueOf(row.opt(col)).equals(targetVal);
            if (negate ? equals : !equals) {
                return false;
            }
        }
        return true;
    }

    private static List<String> splitTopLevelAnd(String sql) {
        List<String> parts = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        int depth = 0;
        boolean inSingle = false;
        boolean inDouble = false;
        int len = sql.length();
        for (int i = 0; i < len; i++) {
            char c = sql.charAt(i);
            if (c == '\'' && !inDouble) {
                if (inSingle && i + 1 < len && sql.charAt(i + 1) == '\'') {
                    cur.append("''");
                    i++;
                    continue;
                }
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (!inSingle && !inDouble) {
                if (c == '(') {
                    depth++;
                } else if (c == ')' && depth > 0) {
                    depth--;
                } else if (depth == 0 && i + 5 <= len) {
                    String slice = sql.substring(i, i + 5);
                    if (" AND ".equalsIgnoreCase(slice) || "\tAND ".equalsIgnoreCase(slice)) {
                        parts.add(cur.toString());
                        cur.setLength(0);
                        i += 4;
                        continue;
                    }
                }
            }
            cur.append(c);
        }
        parts.add(cur.toString());
        return parts;
    }

    private static String stripOuterParens(String s) {
        String out = s;
        while (out.startsWith("(") && out.endsWith(")") && out.length() >= 2) {
            out = out.substring(1, out.length() - 1).trim();
        }
        return out;
    }

    private static int findNotEqualsOperator(String clause) {
        boolean inSingle = false;
        boolean inDouble = false;
        for (int i = 0; i + 1 < clause.length(); i++) {
            char c = clause.charAt(i);
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (!inSingle && !inDouble) {
                char next = clause.charAt(i + 1);
                if ((c == '!' && next == '=') || (c == '<' && next == '>')) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static int findEqualsOperator(String clause) {
        boolean inSingle = false;
        boolean inDouble = false;
        for (int i = 0; i < clause.length(); i++) {
            char c = clause.charAt(i);
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (!inSingle && !inDouble && c == '=') {
                char prev = i > 0 ? clause.charAt(i - 1) : '\0';
                if (prev != '!' && prev != '<' && prev != '>') {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String normalizeColumnName(String raw) {
        String col = raw.trim();
        int dot = col.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < col.length()) {
            col = col.substring(dot + 1).trim();
        }
        if ((col.startsWith("`") && col.endsWith("`")) || (col.startsWith("\"") && col.endsWith("\""))) {
            if (col.length() >= 2) {
                col = col.substring(1, col.length() - 1);
            }
        }
        return col.trim();
    }

    private static String unquoteSqlLiteral(String rhs) {
        if ((rhs.startsWith("'") && rhs.endsWith("'")) || (rhs.startsWith("\"") && rhs.endsWith("\""))) {
            if (rhs.length() >= 2) {
                String inner = rhs.substring(1, rhs.length() - 1);
                return rhs.startsWith("'") ? inner.replace("''", "'") : inner;
            }
        }
        return rhs;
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
                item.put("apply_updates", route.applyUpdates);
                item.put("call_reply", new JSONObject(route.callReply.toString()));
                arr.put(item);
            }
        }
        return arr;
    }

    public void clearProviderRoutes() {
        synchronized (lock) {
            providerRoutes.clear();
            saveBaitLocked();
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
        synchronized (lock) {
            this.activityReply = reply;
            saveBaitLocked();
        }
    }

    public ActivityReply getActivityReply() {
        return activityReply;
    }

    public void clearActivityReply() {
        synchronized (lock) {
            this.activityReply = null;
            saveBaitLocked();
        }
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

    // ------------------------------------------------------------------
    // Atomic disk persistence (survives LMK / am force-stop restarts)
    // ------------------------------------------------------------------

    private File stateFile(String name) {
        if (appContext == null) {
            return null;
        }
        File dir = appContext.getFilesDir();
        if (dir == null) {
            return null;
        }
        return new File(dir, name);
    }

    private void saveEventsLocked() {
        File target = stateFile(EVENTS_FILE);
        if (target == null) {
            return;
        }
        try {
            JSONObject root = new JSONObject();
            root.put("version", 1);
            root.put("next_seq", nextSeq);
            JSONArray arr = new JSONArray();
            for (JSONObject ev : events) {
                String serialized;
                synchronized (ev) {
                    serialized = ev.toString();
                }
                arr.put(new JSONObject(serialized));
            }
            root.put("events", arr);
            writeAtomic(target, root.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    private void saveBaitLocked() {
        File target = stateFile(BAIT_FILE);
        if (target == null) {
            return;
        }
        try {
            JSONObject root = new JSONObject();
            root.put("version", 1);
            JSONArray routesArr = new JSONArray();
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
                item.put("payload_b64", Base64.encodeToString(route.payload, Base64.NO_WRAP));
                item.put("delay_ms", route.delayMs);
                item.put("apply_updates", route.applyUpdates);
                item.put("call_reply", new JSONObject(route.callReply.toString()));
                routesArr.put(item);
            }
            root.put("routes", routesArr);
            JSONObject replyJson = activityReplyJson();
            root.put("activity_reply", replyJson != null ? replyJson : JSONObject.NULL);
            writeAtomic(target, root.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    private void loadPersistedState() {
        synchronized (lock) {
            loadBaitLocked();
            loadEventsLocked();
        }
    }

    private void loadEventsLocked() {
        File file = stateFile(EVENTS_FILE);
        if (file == null || !file.isFile()) {
            return;
        }
        try {
            byte[] raw = readFileBytes(file);
            if (raw.length == 0) {
                return;
            }
            JSONObject root = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            long savedNextSeq = root.optLong("next_seq", 1L);
            long maxSeenSeq = 0L;
            JSONArray arr = root.optJSONArray("events");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject ev = arr.optJSONObject(i);
                    if (ev != null) {
                        events.addLast(ev);
                        long seq = ev.optLong("seq", 0L);
                        if (seq > maxSeenSeq) {
                            maxSeenSeq = seq;
                        }
                    }
                }
                while (events.size() > MAX_EVENTS) {
                    events.removeFirst();
                }
            }
            nextSeq = Math.max(nextSeq, Math.max(savedNextSeq, maxSeenSeq + 1L));
        } catch (Throwable ignored) {
        }
    }

    private void loadBaitLocked() {
        File file = stateFile(BAIT_FILE);
        if (file == null || !file.isFile()) {
            return;
        }
        try {
            byte[] raw = readFileBytes(file);
            if (raw.length == 0) {
                return;
            }
            JSONObject root = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            JSONArray routesArr = root.optJSONArray("routes");
            if (routesArr != null) {
                for (int i = 0; i < routesArr.length(); i++) {
                    JSONObject item = routesArr.optJSONObject(i);
                    if (item == null) {
                        continue;
                    }
                    ProviderRoute route = new ProviderRoute();
                    route.path = normalizeRouteKey(item.optString("path", "*"));
                    JSONArray colArr = item.optJSONArray("columns");
                    if (colArr != null) {
                        for (int c = 0; c < colArr.length(); c++) {
                            String col = colArr.optString(c, "");
                            if (!col.isEmpty()) {
                                route.columns.add(col);
                            }
                        }
                    }
                    JSONArray rowArr = item.optJSONArray("rows");
                    if (rowArr != null) {
                        for (int r = 0; r < rowArr.length(); r++) {
                            JSONObject row = rowArr.optJSONObject(r);
                            if (row != null) {
                                route.rows.add(row);
                            }
                        }
                    }
                    route.mimeType = item.isNull("mime_type") ? null : item.optString("mime_type", null);
                    String payloadB64 = item.optString("payload_b64", "");
                    route.payload = payloadB64.isEmpty()
                            ? new byte[0]
                            : Base64.decode(payloadB64, Base64.DEFAULT);
                    route.delayMs = Math.max(0L, item.optLong("delay_ms", 0L));
                    route.applyUpdates = item.optBoolean("apply_updates", false);
                    route.callReply = item.optJSONObject("call_reply") != null
                            ? item.optJSONObject("call_reply")
                            : new JSONObject();
                    providerRoutes.put(route.path, route);
                }
            }
            JSONObject replyObj = root.optJSONObject("activity_reply");
            if (replyObj != null) {
                ActivityReply reply = new ActivityReply();
                reply.resultCode = replyObj.optInt("result_code", 0);
                reply.autoReadUri = replyObj.optBoolean("auto_read_uri", true);
                reply.intentSpec = replyObj.optJSONObject("intent") != null
                        ? replyObj.optJSONObject("intent")
                        : new JSONObject();
                this.activityReply = reply;
            }
        } catch (Throwable ignored) {
        }
    }

    private static void writeAtomic(File target, byte[] data) throws IOException {
        File dir = target.getParentFile();
        if (dir == null || (!dir.exists() && !dir.mkdirs())) {
            return;
        }
        File tmp = new File(dir, target.getName() + ".tmp." + System.nanoTime());
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(data);
            fos.getFD().sync();
        } catch (IOException e) {
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            throw e;
        }
        if (!tmp.renameTo(target)) {
            if (target.exists()) {
                //noinspection ResultOfMethodCallIgnored
                target.delete();
            }
            if (!tmp.renameTo(target) && tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private static byte[] readFileBytes(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }
}