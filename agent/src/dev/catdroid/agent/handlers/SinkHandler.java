package dev.catdroid.agent.handlers;

import android.app.PendingIntent;
import android.content.Intent;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.sink.SinkStore;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Sink (passive event ring buffer) and bait (active provider/activity configuration) operations.
 */
public final class SinkHandler {

    public static final int DEFAULT_EVENT_LIMIT = 50;

    private SinkHandler() {
    }

    public static JSONObject events(AgentRuntime runtime, JSONObject params) throws JSONException {
        SinkStore store = runtime.getSinkStore();
        int limit = Math.max(1, Math.min(params.optInt("limit", DEFAULT_EVENT_LIMIT), SinkStore.MAX_EVENTS));
        long sinceSeq = params.optLong("since_seq", 0L);
        String component = params.optString("component", "");
        JSONArray events = store.events(limit, sinceSeq, component);

        JSONObject data = new JSONObject();
        data.put("events", events);
        data.put("count", events.length());
        data.put("since_seq", sinceSeq);
        data.put("limit", limit);
        data.put("next_seq", store.nextSeq());
        data.put("buffered", store.eventCount());
        data.put("max_buffered", SinkStore.MAX_EVENTS);
        return data;
    }

    public static JSONObject clearEvents(AgentRuntime runtime) throws JSONException {
        JSONObject data = new JSONObject();
        data.put("cleared", runtime.getSinkStore().clearEvents());
        return data;
    }

    /** Lists the PendingIntents captured by the probe components during this epoch. */
    public static JSONObject pendingIntents(AgentRuntime runtime) throws JSONException {
        SinkStore store = runtime.getSinkStore();
        JSONArray entries = store.pendingIntentsJson();
        JSONObject data = new JSONObject();
        data.put("pending_intents", entries);
        data.put("count", entries.length());
        data.put("max_buffered", SinkStore.MAX_PENDING_INTENTS);
        return data;
    }

    /** Fires a previously captured PendingIntent (optionally with a fill-in Intent) from the probe. */
    public static Outcome firePendingIntent(AgentRuntime runtime, JSONObject params) throws JSONException {
        String piId = params.optString("pi_id", "").trim();
        if (piId.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'pi_id' parameter");
        }
        JSONObject data = new JSONObject();
        data.put("pi_id", piId);
        SinkStore.PendingIntentEntry entry = runtime.getSinkStore().getPendingIntent(piId);
        if (entry == null) {
            data.put("sent", false);
            return new Outcome("not_found", data, JsonUtil.simpleError("ERR_STALE_HANDLE",
                    "PendingIntent " + piId + " is unknown, evicted, or from a previous epoch"));
        }
        int code = params.optInt("code", 0);
        JSONObject fillSpec = params.optJSONObject("fill_in_intent");
        Intent fillIn = fillSpec != null
                ? TypedValueCodec.buildIntent(runtime.getAppContext(), runtime.getHandleRegistry(), fillSpec)
                : null;
        data.put("code", code);
        data.put("fill_in", fillSpec != null);
        try {
            entry.pendingIntent.send(runtime.getAppContext(), code, fillIn);
            data.put("sent", true);
            return Outcome.allowed(data);
        } catch (PendingIntent.CanceledException e) {
            data.put("sent", false);
            return new Outcome("not_found", data, JsonUtil.errorObject(e));
        } catch (SecurityException e) {
            data.put("sent", false);
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            data.put("sent", false);
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        }
    }

    public static JSONObject setProvider(AgentRuntime runtime, JSONObject params) throws JSONException {
        String path = SinkStore.normalizeRouteKey(params.optString("path", "*"));
        SinkStore.ProviderRoute route = runtime.getSinkStore().setProviderRoute(path, params);

        JSONObject data = new JSONObject();
        data.put("path", route.path);
        data.put("columns", new JSONArray(route.columns));
        data.put("row_count", route.rows.size());
        data.put("mime_type", route.mimeType != null ? route.mimeType : JSONObject.NULL);
        data.put("payload_bytes", route.payload.length);
        data.put("delay_ms", route.delayMs);
        data.put("apply_updates", route.applyUpdates);
        data.put("call_reply", new JSONObject(route.callReply.toString()));
        return data;
    }

    public static JSONObject setActivity(AgentRuntime runtime, JSONObject params) throws JSONException {
        runtime.getSinkStore().setActivityReply(params);
        JSONObject data = new JSONObject();
        data.put("activity", runtime.getSinkStore().activityReplyJson());
        return data;
    }

    public static JSONObject get(AgentRuntime runtime) throws JSONException {
        SinkStore store = runtime.getSinkStore();
        JSONObject data = new JSONObject();
        data.put("provider_routes", store.providerRoutesJson());
        data.put("activity", store.activityReplyJson() != null
                ? store.activityReplyJson() : JSONObject.NULL);
        data.put("buffered_events", store.eventCount());
        data.put("next_seq", store.nextSeq());
        return data;
    }

    public static JSONObject clear(AgentRuntime runtime, JSONObject params) throws JSONException {
        SinkStore store = runtime.getSinkStore();
        String target = params.optString("target", "all").toLowerCase(java.util.Locale.ROOT);
        JSONObject data = new JSONObject();
        boolean provider = "all".equals(target) || "provider".equals(target);
        boolean activity = "all".equals(target) || "activity".equals(target);
        if (provider) {
            store.clearProviderRoutes();
        }
        if (activity) {
            store.clearActivityReply();
        }
        data.put("cleared_provider", provider);
        data.put("cleared_activity", activity);
        return data;
    }
}