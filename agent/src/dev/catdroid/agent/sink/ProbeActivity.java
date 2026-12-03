package dev.catdroid.agent.sink;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Bait Activity: records the incoming Intent (including any granted URI reads) and returns the
 * configured result code/Intent to the caller.
 */
public final class ProbeActivity extends Activity {

    public static final String TAG_COMPONENT = "dev.catdroid.agent.sink.ProbeActivity";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        AgentRuntime runtime = AgentRuntime.ensureStarted(this);
        SinkStore store = runtime.getSinkStore();
        JSONObject event = store.record(TAG_COMPONENT, "onCreate");

        SinkStore.ActivityReply reply = store.getActivityReply();
        boolean autoRead = reply == null || reply.autoReadUri;
        Intent incoming = getIntent();
        if (incoming != null) {
            store.captureIntentPendingIntents(incoming, TAG_COMPONENT);
            SinkStore.setUri(event, incoming.getData());
            try {
                SinkStore.setIntent(event, TypedValueCodec.serializeIntent(
                        incoming, this, autoRead, TypedValueCodec.DEFAULT_MAX_URI_BYTES));
            } catch (Throwable t) {
                try {
                    event.put("intent_error", JsonUtil.errorObject(t));
                } catch (JSONException ignored) {
                }
            }
        }

        if (reply != null) {
            try {
                Intent result = TypedValueCodec.buildIntent(
                        this, runtime.getHandleRegistry(), reply.intentSpec);
                setResult(reply.resultCode, result);
            } catch (Throwable t) {
                try {
                    event.put("result_error", JsonUtil.errorObject(t));
                } catch (JSONException ignored) {
                }
            }
        }
        store.flushEvents();
        finish();
    }
}