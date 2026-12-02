package dev.catdroid.agent.server;

import android.os.Process;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.binder.HiddenApiBypass;
import dev.catdroid.agent.handlers.ActivityHandler;
import dev.catdroid.agent.handlers.BinderHandler;
import dev.catdroid.agent.handlers.BroadcastHandler;
import dev.catdroid.agent.handlers.DexHandler;
import dev.catdroid.agent.handlers.EnvHandler;
import dev.catdroid.agent.handlers.FsHandler;
import dev.catdroid.agent.handlers.Outcome;
import dev.catdroid.agent.handlers.PermissionHandler;
import dev.catdroid.agent.handlers.ProviderHandler;
import dev.catdroid.agent.handlers.ServiceHandler;
import dev.catdroid.agent.handlers.SinkHandler;
import dev.catdroid.agent.handlers.SocketHandler;
import dev.catdroid.agent.handlers.VisHandler;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Dispatches validated NDJSON operations to domain handlers and builds canonical result envelopes.
 *
 * <p>Streaming operations receive an {@link EventEmitter} and emit <code>type:"event"</code> frames
 * before the final <code>type:"result"</code> line.</p>
 */
public final class CommandRouter {

    private final AgentRuntime runtime;

    public CommandRouter(AgentRuntime runtime) {
        this.runtime = runtime;
    }

    public JSONObject dispatch(JSONObject req) {
        return dispatch(req, EventEmitter.NOOP);
    }

    public JSONObject dispatch(JSONObject req, EventEmitter emitter) {
        long startNs = System.nanoTime();
        String id = req.optString("id", "unknown");
        String op = req.optString("op", "");
        JSONObject params = req.optJSONObject("params");
        if (params == null) {
            params = new JSONObject();
        }
        if (op.isEmpty()) {
            return buildResult(id, false, "error", elapsedMs(startNs), null,
                    JsonUtil.simpleError("ERR_MISSING_OP", "Missing 'op' field"));
        }

        try {
            switch (op) {
                case "ping": {
                    JSONObject data = new JSONObject();
                    data.put("package", runtime.getPackageName());
                    data.put("epoch", runtime.getEpoch());
                    data.put("pid", Process.myPid());
                    data.put("uid", Process.myUid());
                    data.put("uptime_ms", System.currentTimeMillis() - runtime.getStartTimeMs());
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "env.info": {
                    JSONObject data = EnvHandler.collect(runtime);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "vis.packages": {
                    JSONObject data = VisHandler.listPackages(runtime.getAppContext(), params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "vis.package": {
                    VisHandler.OutcomeData res = VisHandler.inspectPackage(runtime.getAppContext(), params);
                    return buildResult(id, true, res.outcome, elapsedMs(startNs), res.data, res.error);
                }
                case "vis.resolve": {
                    JSONObject data = VisHandler.resolveIntent(runtime.getAppContext(), params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "fs.check": {
                    JSONObject data = FsHandler.checkPaths(params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "spike.hidden_api": {
                    JSONObject data = HiddenApiBypass.runSpike();
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }

                case "activity.start":
                    return fromOutcome(id, startNs, ActivityHandler.start(runtime, params));
                case "activity.prepare":
                    return fromOutcome(id, startNs, ActivityHandler.prepare(runtime, params));
                case "activity.await":
                    return fromOutcome(id, startNs, ActivityHandler.await(runtime, params));

                case "perm.prepare":
                    return fromOutcome(id, startNs, PermissionHandler.prepare(runtime, params));
                case "perm.await":
                    return fromOutcome(id, startNs, PermissionHandler.await(runtime, params));

                case "broadcast.send":
                    return fromOutcome(id, startNs, BroadcastHandler.send(runtime, params));
                case "broadcast.listen":
                    return fromOutcome(id, startNs, BroadcastHandler.listen(runtime, params, emitter));

                case "provider.query":
                    return fromOutcome(id, startNs, ProviderHandler.query(runtime, params));
                case "provider.insert":
                    return fromOutcome(id, startNs, ProviderHandler.insert(runtime, params));
                case "provider.update":
                    return fromOutcome(id, startNs, ProviderHandler.update(runtime, params));
                case "provider.delete":
                    return fromOutcome(id, startNs, ProviderHandler.delete(runtime, params));
                case "provider.call":
                    return fromOutcome(id, startNs, ProviderHandler.call(runtime, params));
                case "provider.read":
                    return fromOutcome(id, startNs, ProviderHandler.read(runtime, params));
                case "provider.write":
                    return fromOutcome(id, startNs, ProviderHandler.write(runtime, params));

                case "service.start":
                    return fromOutcome(id, startNs, ServiceHandler.start(runtime, params));
                case "service.stop":
                    return fromOutcome(id, startNs, ServiceHandler.stop(runtime, params));
                case "service.bind":
                    return fromOutcome(id, startNs, ServiceHandler.bind(runtime, params));
                case "service.msg":
                    return fromOutcome(id, startNs, ServiceHandler.msg(runtime, params));

                case "handle.list": {
                    HandleRegistry registry = runtime.getHandleRegistry();
                    registry.sweepIdle(runtime.getAppContext());
                    JSONArray handles = registry.list();
                    JSONObject data = new JSONObject();
                    data.put("handles", handles);
                    data.put("count", handles.length());
                    data.put("epoch", registry.getEpoch());
                    data.put("idle_ttl_ms", registry.getIdleTtlMs());
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "handle.release": {
                    if (params.optBoolean("all", false)) {
                        int released = runtime.getHandleRegistry()
                                .releaseAll(runtime.getAppContext());
                        JSONObject data = new JSONObject();
                        data.put("all", true);
                        data.put("released_count", released);
                        data.put("epoch", runtime.getHandleRegistry().getEpoch());
                        return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                    }
                    String handleId = params.optString("handle_id", "").trim();
                    if (handleId.isEmpty()) {
                        throw new IllegalArgumentException("Missing required 'handle_id' parameter");
                    }
                    boolean released = runtime.getHandleRegistry()
                            .release(handleId, runtime.getAppContext());
                    JSONObject data = new JSONObject();
                    data.put("handle_id", handleId);
                    data.put("released", released);
                    data.put("epoch", runtime.getHandleRegistry().getEpoch());
                    if (!released) {
                        return buildResult(id, true, "not_found", elapsedMs(startNs), data,
                                JsonUtil.simpleError("ERR_STALE_HANDLE",
                                        "Handle " + handleId + " is unknown, released, or from a previous epoch"));
                    }
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }

                case "sink.events": {
                    JSONObject data = SinkHandler.events(runtime, params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "sink.clear": {
                    JSONObject data = SinkHandler.clearEvents(runtime);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "sink.pending_intents": {
                    JSONObject data = SinkHandler.pendingIntents(runtime);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "sink.fire_pending_intent":
                    return fromOutcome(id, startNs, SinkHandler.firePendingIntent(runtime, params));
                case "bait.set_provider": {
                    JSONObject data = SinkHandler.setProvider(runtime, params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "bait.set_activity": {
                    JSONObject data = SinkHandler.setActivity(runtime, params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "bait.get": {
                    JSONObject data = SinkHandler.get(runtime);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }
                case "bait.clear": {
                    JSONObject data = SinkHandler.clear(runtime, params);
                    return buildResult(id, true, "allowed", elapsedMs(startNs), data, null);
                }

                case "binder.list":
                    return fromOutcome(id, startNs, BinderHandler.list(runtime, params));
                case "binder.ping":
                    return fromOutcome(id, startNs, BinderHandler.ping(runtime, params));
                case "binder.inspect":
                    return fromOutcome(id, startNs, BinderHandler.inspect(runtime, params));
                case "binder.invoke":
                    return fromOutcome(id, startNs, BinderHandler.invoke(runtime, params));
                case "binder.transact":
                    return fromOutcome(id, startNs, BinderHandler.transact(runtime, params));

                case "socket.probe":
                    return fromOutcome(id, startNs, SocketHandler.probe(runtime, params));

                case "dex.run": {
                    DexHandler.Result res = DexHandler.run(runtime, params);
                    return buildResult(id, res.ok, res.outcome, elapsedMs(startNs), res.data, res.error);
                }

                default:
                    return buildResult(id, false, "error", elapsedMs(startNs), null,
                            JsonUtil.simpleError("ERR_UNKNOWN_OP", "Unknown operation: " + op));
            }
        } catch (HandleRegistry.StaleHandleException e) {
            return buildResult(id, false, "error", elapsedMs(startNs), null,
                    HandleRegistry.errorFor(e));
        } catch (IllegalArgumentException e) {
            return buildResult(id, false, "error", elapsedMs(startNs), null,
                    JsonUtil.simpleError("ERR_INVALID_PARAMS", e.getMessage()));
        } catch (Throwable t) {
            return buildResult(id, false, "error", elapsedMs(startNs), null, JsonUtil.errorObject(t));
        }
    }

    private JSONObject fromOutcome(String id, long startNs, Outcome res) {
        return buildResult(id, true, res.outcome, elapsedMs(startNs), res.data, res.error);
    }

    public JSONObject buildResult(
            String id,
            boolean ok,
            String outcome,
            long durationMs,
            JSONObject data,
            JSONObject error
    ) {
        JSONObject res = new JSONObject();
        try {
            res.put("id", id);
            res.put("type", "result");
            res.put("ok", ok);
            res.put("outcome", outcome);
            res.put("epoch", runtime.getEpoch());
            res.put("pid", Process.myPid());
            res.put("duration_ms", durationMs);
            res.put("data", data != null ? data : JSONObject.NULL);
            res.put("error", error != null ? error : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        return res;
    }

    public JSONObject buildEvent(String id, JSONObject data) {
        JSONObject event = new JSONObject();
        try {
            event.put("id", id);
            event.put("type", "event");
            event.put("ts", System.currentTimeMillis());
            event.put("data", data != null ? data : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        return event;
    }

    private static long elapsedMs(long startNs) {
        return Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
    }
}