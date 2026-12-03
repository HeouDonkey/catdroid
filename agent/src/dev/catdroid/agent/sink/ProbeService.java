package dev.catdroid.agent.sink;

import android.app.Service;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Bait Service: records start/bind/message hits and echoes Messenger replies back to
 * {@code msg.replyTo}.
 */
public final class ProbeService extends Service {

    public static final String TAG_COMPONENT = "dev.catdroid.agent.sink.ProbeService";

    private AgentRuntime runtime;
    private SinkStore store;
    private HandlerThread thread;
    private Messenger messenger;

    @Override
    public void onCreate() {
        super.onCreate();
        runtime = AgentRuntime.ensureStarted(this);
        store = runtime.getSinkStore();
        thread = new HandlerThread("catdroid-probe-service");
        thread.start();
        messenger = new Messenger(new IncomingHandler(thread.getLooper()));
        store.record(TAG_COMPONENT, "onCreate");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (store == null) {
            store = AgentRuntime.ensureStarted(this).getSinkStore();
        }
        JSONObject event = store.record(TAG_COMPONENT, "onStartCommand");
        store.captureIntentPendingIntents(intent, TAG_COMPONENT);
        JSONObject args = new JSONObject();
        try {
            args.put("start_id", startId);
            args.put("flags", flags);
            args.put("intent", intent != null
                    ? TypedValueCodec.serializeIntent(intent, this, false, 0) : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        store.flushEvents();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        if (store == null) {
            store = AgentRuntime.ensureStarted(this).getSinkStore();
        }
        JSONObject event = store.record(TAG_COMPONENT, "onBind");
        store.captureIntentPendingIntents(intent, TAG_COMPONENT);
        try {
            SinkStore.setIntent(event, intent != null
                    ? TypedValueCodec.serializeIntent(intent, this, false, 0) : null);
        } catch (JSONException ignored) {
        }
        store.flushEvents();
        return messenger != null ? messenger.getBinder() : null;
    }

    @Override
    public void onDestroy() {
        if (store != null) {
            store.record(TAG_COMPONENT, "onDestroy");
            store.flushEvents();
        }
        if (thread != null) {
            thread.quitSafely();
        }
        super.onDestroy();
    }

    private final class IncomingHandler extends Handler {
        IncomingHandler(android.os.Looper looper) {
            super(looper);
        }

        @Override
        public void handleMessage(Message msg) {
            if (store == null) {
                store = AgentRuntime.get().getSinkStore();
            }
            JSONObject event = store.record(TAG_COMPONENT, "msg");
            store.captureBundlePendingIntents(msg.getData(), TAG_COMPONENT + "#msg");
            JSONObject args = new JSONObject();
            try {
                args.put("what", msg.what);
                args.put("arg1", msg.arg1);
                args.put("arg2", msg.arg2);
                Bundle data = msg.getData();
                args.put("data", data != null ? TypedValueCodec.serializeBundle(data) : JSONObject.NULL);
                args.put("has_reply_to", msg.replyTo != null);
            } catch (JSONException ignored) {
            }
            SinkStore.setArgs(event, args);

            if (msg.replyTo != null) {
                Message reply = Message.obtain();
                reply.what = msg.what;
                reply.arg1 = msg.arg1;
                reply.arg2 = msg.arg2;
                Bundle payload = new Bundle();
                try {
                    Bundle incoming = msg.getData();
                    if (incoming != null) {
                        payload.putAll(incoming);
                    }
                    payload.putInt("catdroid_echo_what", msg.what);
                    payload.putString("catdroid_probe", "service_echo");
                } catch (Throwable t) {
                    payload.putString("error", String.valueOf(t.getMessage()));
                }
                reply.setData(payload);
                try {
                    msg.replyTo.send(reply);
                    args.put("replied", true);
                } catch (RemoteException e) {
                    try {
                        args.put("replied", false);
                        args.put("reply_error", JsonUtil.errorObject(e));
                    } catch (JSONException ignored) {
                    }
                } catch (JSONException ignored) {
                }
            }
            store.flushEvents();
        }
    }
}