package dev.catdroid.agent.handlers;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Bundle;
import android.os.CountDownTimer;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.server.EventEmitter;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Broadcast send/receive operations.
 *
 * <p>{@code send} supports normal and ordered broadcasts (ordered captures result code/data/extras
 * via a result receiver scheduled on a HandlerThread). {@code listen} registers a dynamic receiver
 * and streams each delivery as an NDJSON event before returning the final result.</p>
 */
public final class BroadcastHandler {

    public static final int DEFAULT_LISTEN_MS = 5000;
    public static final int MAX_LISTEN_MS = 60000;
    public static final int DEFAULT_MAX_EVENTS = 20;
    public static final int MAX_EVENTS_CAP = 200;
    public static final int DEFAULT_SEND_TIMEOUT_MS = 5000;

    private BroadcastHandler() {
    }

    public static Outcome send(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        boolean ordered = params.optBoolean("ordered", false);
        String receiverPermission = params.optString("receiver_permission", "");
        int timeoutMs = clamp(params.optInt("timeout_ms", DEFAULT_SEND_TIMEOUT_MS), 100, MAX_LISTEN_MS);

        JSONObject data = new JSONObject();
        data.put("ordered", ordered);
        data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));

        if (!ordered) {
            try {
                ctx.sendBroadcast(intent, receiverPermission.isEmpty() ? null : receiverPermission);
                data.put("sent", true);
                return Outcome.allowed(data);
            } catch (SecurityException e) {
                return new Outcome("denied", data, JsonUtil.errorObject(e));
            } catch (Throwable t) {
                return new Outcome("target_exception", data, JsonUtil.errorObject(t));
            }
        }

        HandlerThread thread = new HandlerThread("catdroid-broadcast-result");
        thread.start();
        final CountDownLatch latch = new CountDownLatch(1);
        final JSONObject captured = new JSONObject();
        final AtomicBoolean delivered = new AtomicBoolean(false);
        BroadcastReceiver resultReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent result) {
                delivered.set(true);
                runtime.getSinkStore().captureIntentPendingIntents(result, "broadcast.send#result");
                try {
                    captured.put("result_code", getResultCode());
                    String resultData = getResultData();
                    captured.put("result_data", resultData != null ? resultData : JSONObject.NULL);
                    JSONObject extras = new JSONObject();
                    try {
                        Bundle bundle = getResultExtras(false);
                        if (bundle != null) {
                            extras = TypedValueCodec.serializeBundle(bundle);
                        }
                    } catch (Throwable t) {
                        extras.put("error", JsonUtil.errorObject(t));
                    }
                    captured.put("result_extras", extras);
                } catch (JSONException ignored) {
                }
                latch.countDown();
            }
        };
        Handler handler = new Handler(thread.getLooper());
        try {
            ctx.sendOrderedBroadcast(intent,
                    receiverPermission.isEmpty() ? null : receiverPermission,
                    resultReceiver, handler, Activity.RESULT_OK, null, null);
            boolean got = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
            data.put("sent", true);
            data.put("result_received", got);
            if (got) {
                for (String key : new String[]{"result_code", "result_data", "result_extras"}) {
                    if (captured.has(key)) {
                        data.put(key, captured.opt(key));
                    }
                }
            }
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            thread.quitSafely();
        }
    }

    public static Outcome listen(AgentRuntime runtime, JSONObject params, EventEmitter emitter)
            throws JSONException {
        Context ctx = runtime.getAppContext();
        int durationMs = clamp(params.optInt("duration_ms", DEFAULT_LISTEN_MS), 100, MAX_LISTEN_MS);
        int maxEvents = clamp(params.optInt("max_events", DEFAULT_MAX_EVENTS), 1, MAX_EVENTS_CAP);
        boolean exported = params.optBoolean("exported", true);
        boolean autoRead = params.optBoolean("auto_read_uri", false);

        IntentFilter filter = new IntentFilter();
        List<String> actions = readStrings(params, "actions");
        for (String action : actions) {
            filter.addAction(action);
        }
        for (String scheme : readStrings(params, "schemes")) {
            filter.addDataScheme(scheme);
        }
        for (String category : readStrings(params, "categories")) {
            filter.addCategory(category);
        }
        if (params.has("priority")) {
            filter.setPriority(params.optInt("priority", 0));
        }
        if (actions.isEmpty() && params.optString("action", "").isEmpty()) {
            throw new IllegalArgumentException("broadcast.listen requires at least one action");
        }
        if (!params.optString("action", "").isEmpty() && actions.isEmpty()) {
            filter.addAction(params.optString("action", ""));
        }

        final CountDownLatch done = new CountDownLatch(1);
        final AtomicInteger count = new AtomicInteger();
        final List<JSONObject> received = Collections.synchronizedList(new ArrayList<>());
        final AtomicBoolean stopped = new AtomicBoolean(false);

        BroadcastReceiver receiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (stopped.get()) {
                    return;
                }
                runtime.getSinkStore().captureIntentPendingIntents(intent, "broadcast.listen");
                JSONObject event = new JSONObject();
                try {
                    event.put("action", intent.getAction() != null ? intent.getAction() : JSONObject.NULL);
                    event.put("receiver_exported", exported);
                    event.put("intent", TypedValueCodec.serializeIntent(intent, context, autoRead,
                            TypedValueCodec.DEFAULT_MAX_URI_BYTES));
                } catch (Throwable t) {
                    try {
                        event.put("error", JsonUtil.errorObject(t));
                    } catch (JSONException ignored) {
                    }
                }
                received.add(event);
                emitter.emit(event);
                if (count.incrementAndGet() >= maxEvents || emitter.isCancelled()) {
                    done.countDown();
                }
            }
        };

        JSONObject data = new JSONObject();
        data.put("duration_ms", durationMs);
        data.put("max_events", maxEvents);
        data.put("exported", exported);
        JSONArray actionArr = new JSONArray();
        for (String action : actions) {
            actionArr.put(action);
        }
        if (actionArr.length() == 0 && !params.optString("action", "").isEmpty()) {
            actionArr.put(params.optString("action", ""));
        }
        data.put("actions", actionArr);

        boolean registered = false;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ctx.registerReceiver(receiver, filter,
                        exported ? Context.RECEIVER_EXPORTED : Context.RECEIVER_NOT_EXPORTED);
            } else {
                ctx.registerReceiver(receiver, filter);
            }
            registered = true;
            done.await(durationMs, TimeUnit.MILLISECONDS);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } finally {
            stopped.set(true);
            if (registered) {
                try {
                    ctx.unregisterReceiver(receiver);
                } catch (Throwable ignored) {
                }
            }
        }

        JSONArray events = new JSONArray();
        synchronized (received) {
            for (JSONObject event : received) {
                events.put(event);
            }
        }
        data.put("count", events.length());
        data.put("truncated", events.length() >= maxEvents);
        data.put("events", events);
        return Outcome.allowed(data);
    }

    private static List<String> readStrings(JSONObject params, String key) {
        List<String> out = new ArrayList<>();
        JSONArray arr = params.optJSONArray(key);
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                String val = arr.optString(i, "").trim();
                if (!val.isEmpty()) {
                    out.add(val);
                }
            }
        } else {
            String single = params.optString(key, "").trim();
            if (!single.isEmpty()) {
                out.add(single);
            }
        }
        return out;
    }

    private static int clamp(int val, int min, int max) {
        return Math.max(min, Math.min(max, val));
    }
}