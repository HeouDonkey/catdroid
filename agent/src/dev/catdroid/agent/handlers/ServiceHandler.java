package dev.catdroid.agent.handlers;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.DeadObjectException;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Service operations: start/stop, bind (storing a live handle), and Messenger messages either via a
 * stored handle or through a one-shot bind. Replies are captured on a dedicated HandlerThread.
 */
public final class ServiceHandler {

    public static final int DEFAULT_TIMEOUT_MS = 5000;
    public static final int MAX_TIMEOUT_MS = 60000;

    private ServiceHandler() {
    }

    public static Outcome start(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        JSONObject data = new JSONObject();
        data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
        try {
            ComponentName started = ctx.startService(intent);
            data.put("started", started != null);
            data.put("component", started != null ? started.flattenToString() : JSONObject.NULL);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (IllegalStateException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        }
    }

    public static Outcome stop(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        JSONObject data = new JSONObject();
        data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
        try {
            boolean stopped = ctx.stopService(intent);
            data.put("stopped", stopped);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        }
    }

    public static Outcome bind(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        int flags = params.has("flags") ? resolveBindFlags(params.opt("flags")) : Context.BIND_AUTO_CREATE;
        int timeoutMs = clamp(params.optInt("timeout_ms", DEFAULT_TIMEOUT_MS), 100, MAX_TIMEOUT_MS);

        JSONObject data = new JSONObject();
        data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
        data.put("requested_flags", flags);

        BoundService bound = bindAwait(ctx, intent, flags, timeoutMs);
        if (bound.error != null) {
            return new Outcome(bound.outcome, data, bound.error);
        }
        ComponentName cn = bound.component;
        String component = cn != null ? cn.flattenToString()
                : (intent.getComponent() != null ? intent.getComponent().flattenToString() : null);
        HandleRegistry registry = runtime.getHandleRegistry();
        String handleId = registry.registerServiceConnection(bound.connection, bound.binder, component);
        HandleRegistry.Entry entry = registry.peek(handleId);

        data.put("bound", true);
        data.put("handle_id", handleId);
        data.put("component", component != null ? component : JSONObject.NULL);
        data.put("interface_descriptor", HandleRegistry.safeDescriptor(bound.binder));
        data.put("alive", bound.binder.pingBinder());
        data.put("epoch", registry.getEpoch());
        data.put("idle_ttl_ms", registry.getIdleTtlMs());
        if (entry != null) {
            data.put("age_ms", System.currentTimeMillis() - entry.createdAtMs);
        }
        return Outcome.allowed(data);
    }

    public static Outcome msg(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        int what = params.optInt("what", 0);
        int arg1 = params.optInt("arg1", 0);
        int arg2 = params.optInt("arg2", 0);
        boolean expectReply = params.optBoolean("expect_reply", false);
        int timeoutMs = clamp(params.optInt("timeout_ms", DEFAULT_TIMEOUT_MS), 100, MAX_TIMEOUT_MS);

        JSONObject data = new JSONObject();
        data.put("what", what);
        data.put("arg1", arg1);
        data.put("arg2", arg2);
        data.put("expect_reply", expectReply);

        String handleId = params.optString("handle_id", "").trim();
        IBinder binder;
        ServiceConnection oneShot = null;
        String component = null;
        if (!handleId.isEmpty()) {
            HandleRegistry.Entry entry = runtime.getHandleRegistry().require(handleId);
            binder = entry.binder;
            component = entry.component;
            data.put("handle_id", handleId);
        } else {
            Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
            int flags = Context.BIND_AUTO_CREATE;
            BoundService bound = bindAwait(ctx, intent, flags, timeoutMs);
            if (bound.error != null) {
                return new Outcome(bound.outcome, data, bound.error);
            }
            binder = bound.binder;
            oneShot = bound.connection;
            component = intent.getComponent() != null ? intent.getComponent().flattenToString() : null;
            data.put("handle_id", JSONObject.NULL);
            data.put("one_shot_bind", true);
        }
        data.put("component", component != null ? component : JSONObject.NULL);

        HandlerThread replyThread = null;
        final AtomicReference<Message> replyRef = new AtomicReference<>();
        try {
            Messenger messenger = new Messenger(binder);
            Message message = Message.obtain();
            message.what = what;
            message.arg1 = arg1;
            message.arg2 = arg2;
            Bundle payload = null;
            JSONObject dataSpec = params.optJSONObject("data");
            if (dataSpec != null) {
                payload = TypedValueCodec.buildBundle(ctx, runtime.getHandleRegistry(), dataSpec);
                message.setData(payload);
            }

            final CountDownLatch replyLatch = new CountDownLatch(1);
            if (expectReply) {
                replyThread = new HandlerThread("catdroid-service-reply");
                replyThread.start();
                Handler replyHandler = new Handler(replyThread.getLooper()) {
                    @Override
                    public void handleMessage(Message reply) {
                        // Copy before returning: Looper.loopOnce() recycles and zeroes `reply` immediately after dispatch.
                        Message copy = Message.obtain(reply);
                        if (!replyRef.compareAndSet(null, copy)) {
                            copy.recycle();
                        }
                        replyLatch.countDown();
                    }
                };
                message.replyTo = new Messenger(replyHandler);
            }

            messenger.send(message);
            data.put("sent", true);

            if (expectReply) {
                boolean gotReply = replyLatch.await(timeoutMs, TimeUnit.MILLISECONDS);
                data.put("reply_received", gotReply);
                Message reply = replyRef.getAndSet(null);
                if (reply != null) {
                    try {
                        JSONObject replyObj = new JSONObject();
                        replyObj.put("what", reply.what);
                        replyObj.put("arg1", reply.arg1);
                        replyObj.put("arg2", reply.arg2);
                        JSONObject replyData = new JSONObject();
                        try {
                            Bundle bundle = reply.getData();
                            if (bundle != null) {
                                replyData = TypedValueCodec.serializeBundle(bundle);
                            }
                        } catch (Throwable t) {
                            replyData.put("error", JsonUtil.errorObject(t));
                        }
                        replyObj.put("data", replyData);
                        data.put("reply", replyObj);
                    } finally {
                        reply.recycle();
                    }
                }
            }
            return Outcome.allowed(data);
        } catch (HandleRegistry.StaleHandleException e) {
            return new Outcome("target_died", data, HandleRegistry.errorFor(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            if (replyThread != null) {
                replyThread.quitSafely();
            }
            Message leftover = replyRef.getAndSet(null);
            if (leftover != null) {
                leftover.recycle();
            }
            if (oneShot != null) {
                try {
                    ctx.unbindService(oneShot);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    // ------------------------------------------------------------------

    private static final class BoundService {
        IBinder binder;
        ServiceConnection connection;
        ComponentName component;
        String outcome = "allowed";
        JSONObject error;
    }

    private static BoundService bindAwait(Context ctx, Intent intent, int flags, int timeoutMs) {
        final BoundService result = new BoundService();
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicInteger state = new AtomicInteger(0); // 0 pending, 1 connected, 2 null, 3 died
        final AtomicReference<IBinder> binderRef = new AtomicReference<>();
        final AtomicReference<ComponentName> componentRef = new AtomicReference<>();
        final AtomicReference<Throwable> errorRef = new AtomicReference<>();

        ServiceConnection connection = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder service) {
                binderRef.set(service);
                componentRef.set(name);
                state.compareAndSet(0, 1);
                latch.countDown();
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                // Binder death is observed through linkToDeath after a handle is registered.
            }

            @Override
            public void onNullBinding(ComponentName name) {
                componentRef.set(name);
                state.compareAndSet(0, 2);
                latch.countDown();
            }

            @Override
            public void onBindingDied(ComponentName name) {
                componentRef.set(name);
                state.compareAndSet(0, 3);
                latch.countDown();
            }
        };

        boolean bound;
        try {
            bound = ctx.bindService(intent, connection, flags);
        } catch (SecurityException e) {
            result.outcome = "denied";
            result.error = JsonUtil.errorObject(e);
            return result;
        } catch (Throwable t) {
            result.outcome = "target_exception";
            result.error = JsonUtil.errorObject(t);
            return result;
        }
        if (!bound) {
            result.outcome = "not_found";
            result.error = JsonUtil.simpleError("ERR_BIND_FAILED",
                    "bindService returned false (no matching service, permission, or filter)");
            return result;
        }

        boolean completed;
        try {
            completed = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            completed = false;
            errorRef.set(e);
        }

        if (!completed || state.get() == 0) {
            try {
                ctx.unbindService(connection);
            } catch (Throwable ignored) {
            }
            result.outcome = "timeout";
            result.error = errorRef.get() != null
                    ? JsonUtil.errorObject(errorRef.get())
                    : JsonUtil.simpleError("ERR_TIMEOUT", "Timed out waiting for onServiceConnected");
            return result;
        }
        if (state.get() == 2) {
            try {
                ctx.unbindService(connection);
            } catch (Throwable ignored) {
            }
            result.outcome = "not_found";
            result.error = JsonUtil.simpleError("ERR_NULL_BINDING", "Service returned a null binding");
            return result;
        }
        if (state.get() == 3) {
            try {
                ctx.unbindService(connection);
            } catch (Throwable ignored) {
            }
            result.outcome = "target_died";
            result.error = JsonUtil.simpleError("ERR_BINDING_DIED", "Service binding died");
            return result;
        }

        result.binder = binderRef.get();
        result.connection = connection;
        result.component = componentRef.get();
        if (result.binder == null) {
            try {
                ctx.unbindService(connection);
            } catch (Throwable ignored) {
            }
            result.outcome = "target_exception";
            result.error = JsonUtil.simpleError("ERR_NULL_BINDER", "onServiceConnected delivered a null binder");
        }
        return result;
    }

    public static int resolveBindFlags(Object raw) {
        if (raw == null || raw == JSONObject.NULL) {
            return Context.BIND_AUTO_CREATE;
        }
        if (raw instanceof Number) {
            return ((Number) raw).intValue();
        }
        if (raw instanceof JSONArray) {
            JSONArray arr = (JSONArray) raw;
            int flags = 0;
            for (int i = 0; i < arr.length(); i++) {
                String name = arr.optString(i, "").trim();
                if (!name.isEmpty()) {
                    flags |= lookupBindFlag(name);
                }
            }
            return flags == 0 ? Context.BIND_AUTO_CREATE : flags;
        }
        String text = String.valueOf(raw).trim();
        if (text.isEmpty()) {
            return Context.BIND_AUTO_CREATE;
        }
        if (text.matches("-?\\d+")) {
            return Integer.parseInt(text);
        }
        int flags = 0;
        for (String part : text.split("[|,]")) {
            String name = part.trim();
            if (!name.isEmpty()) {
                flags |= lookupBindFlag(name);
            }
        }
        return flags == 0 ? Context.BIND_AUTO_CREATE : flags;
    }

    private static int lookupBindFlag(String name) {
        String field = name.startsWith("BIND_") ? name : "BIND_" + name;
        try {
            Field f = Context.class.getField(field);
            if (f.getType() == int.class) {
                return f.getInt(null);
            }
        } catch (Throwable ignored) {
        }
        throw new IllegalArgumentException("Unknown bind flag: " + name);
    }

    private static int clamp(int val, int min, int max) {
        return Math.max(min, Math.min(max, val));
    }
}