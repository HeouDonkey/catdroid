package dev.catdroid.agent.sink;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Passive sink receiver: records every delivery (action, data URI, serialized Intent).
 */
public final class ProbeReceiver extends BroadcastReceiver {

    public static final String TAG_COMPONENT = "dev.catdroid.agent.sink.ProbeReceiver";

    @Override
    public void onReceive(Context context, Intent intent) {
        AgentRuntime runtime = AgentRuntime.ensureStarted(context);
        SinkStore store = runtime.getSinkStore();
        JSONObject event = store.record(TAG_COMPONENT, "onReceive");
        if (intent == null) {
            store.flushEvents();
            return;
        }
        store.captureIntentPendingIntents(intent, TAG_COMPONENT);
        SinkStore.setUri(event, intent.getData());
        try {
            SinkStore.setIntent(event, TypedValueCodec.serializeIntent(
                    intent, context, false, TypedValueCodec.DEFAULT_MAX_URI_BYTES));
        } catch (Throwable t) {
            try {
                event.put("intent_error", String.valueOf(t.getMessage()));
            } catch (JSONException ignored) {
            }
        }
        store.flushEvents();
    }
}