package dev.catdroid.agent.handlers;

import android.os.DeadObjectException;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.binder.ParcelCodec;
import dev.catdroid.agent.binder.ServiceManagerBridge;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.Closeable;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Binder enumeration, liveness probing, and declarative transact operations. */
public final class BinderHandler {

    private static final int SHELL_TRANSACTION = 0x5f434d44;
    private static final int MAX_SERVICES = 1000;

    private BinderHandler() {
    }

    public static Outcome list(AgentRuntime runtime, JSONObject params) throws JSONException {
        String filter = params.optString("filter", "").trim().toLowerCase(Locale.ROOT);
        boolean probe = params.optBoolean("probe_reachability", false);
        int limit = params.optInt("limit", 200);
        if (limit <= 0) {
            limit = 200;
        }
        limit = Math.min(limit, MAX_SERVICES);

        String[] all = ServiceManagerBridge.listServices();
        JSONArray services = new JSONArray();
        int matched = 0;
        for (String name : all) {
            if (name == null || (!filter.isEmpty() && !name.toLowerCase(Locale.ROOT).contains(filter))) {
                continue;
            }
            matched++;
            if (services.length() >= limit) {
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("name", name);
            if (probe) {
                IBinder binder = null;
                try {
                    binder = ServiceManagerBridge.checkService(name);
                } catch (Throwable t) {
                    item.put("probe_error", t.getClass().getSimpleName());
                }
                item.put("reachable", binder != null);
                if (binder != null) {
                    item.put("alive", binder.pingBinder());
                    String descriptor = ParcelCodec.safeDescriptor(binder);
                    item.put("interface_descriptor",
                            descriptor != null ? descriptor : JSONObject.NULL);
                }
            }
            services.put(item);
        }

        JSONObject data = new JSONObject();
        data.put("services", services);
        data.put("count", services.length());
        data.put("matched", matched);
        data.put("total_available", all.length);
        data.put("truncated", matched > services.length());
        data.put("limit", limit);
        data.put("filter", filter);
        data.put("probe_reachability", probe);
        return Outcome.allowed(data);
    }

    public static Outcome ping(AgentRuntime runtime, JSONObject params) throws JSONException {
        JSONObject data = new JSONObject();
        String service = params.optString("service", "").trim();
        String handleId = params.optString("handle_id", "").trim();
        if (service.isEmpty() && handleId.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'service' or 'handle_id' parameter");
        }

        IBinder binder;
        if (!handleId.isEmpty()) {
            data.put("handle_id", handleId);
            try {
                binder = runtime.getHandleRegistry().resolveBinder(handleId);
            } catch (HandleRegistry.StaleHandleException e) {
                return Outcome.of("target_died", data, HandleRegistry.errorFor(e));
            }
        } else {
            data.put("service", service);
            binder = ServiceManagerBridge.checkService(service);
            if (binder == null) {
                return Outcome.of("not_found", data,
                        JsonUtil.simpleError("ERR_SERVICE_NOT_FOUND",
                                "Service " + service + " is not registered or not findable from this SELinux domain"));
            }
        }

        data.put("alive", binder.pingBinder());
        String descriptor = ParcelCodec.safeDescriptor(binder);
        data.put("interface_descriptor", descriptor != null ? descriptor : JSONObject.NULL);
        data.put("is_binder_alive", binder.isBinderAlive());
        if (params.optBoolean("cache_handle", false)) {
            data.put("cached_handle_id",
                    runtime.getHandleRegistry().registerBinder(binder, "service:" + service));
        }
        return Outcome.allowed(data);
    }

    public static Outcome transact(AgentRuntime runtime, JSONObject params) throws JSONException {
        JSONObject data = new JSONObject();
        String service = params.optString("service", "").trim();
        String handleId = params.optString("handle_id", "").trim();
        if (service.isEmpty() && handleId.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'service' or 'handle_id' parameter");
        }

        IBinder binder;
        if (!handleId.isEmpty()) {
            data.put("handle_id", handleId);
            try {
                binder = runtime.getHandleRegistry().resolveBinder(handleId);
            } catch (HandleRegistry.StaleHandleException e) {
                return Outcome.of("target_died", data, HandleRegistry.errorFor(e));
            }
        } else {
            data.put("service", service);
            binder = ServiceManagerBridge.checkService(service);
            if (binder == null) {
                return Outcome.of("not_found", data,
                        JsonUtil.simpleError("ERR_SERVICE_NOT_FOUND",
                                "Service " + service + " is not registered or not findable from this SELinux domain"));
            }
        }

        int code = resolveCode(params);
        boolean oneway = params.optBoolean("oneway", false);
        boolean readException = params.optBoolean("read_exception", true);
        // System transactions (INTERFACE/PING/DUMP/SHELL, all >= 0x5f000000) return raw
        // payloads, not the AIDL exception header that Parcel.readException expects.
        if (code >= 0x5f000000) {
            readException = false;
        }
        boolean autoToken = params.optBoolean("auto_token", true);
        String interfaceToken = params.optString("interface_token", "");
        int maxReplyBytes = params.optInt("max_reply_bytes", 4096);
        JSONArray args = params.optJSONArray("args");
        JSONArray replySpec = params.optJSONArray("reply_spec");

        data.put("code", code);
        data.put("code_name", codeName(code));
        data.put("oneway", oneway);
        data.put("interface_token", interfaceToken.isEmpty() ? JSONObject.NULL : interfaceToken);
        data.put("read_exception", readException);

        Parcel request = Parcel.obtain();
        Parcel reply = oneway ? null : Parcel.obtain();
        List<Closeable> closeables = new ArrayList<>();
        String tokenWritten = null;
        try {
            if (!interfaceToken.isEmpty()) {
                request.writeInterfaceToken(interfaceToken);
                tokenWritten = interfaceToken;
            } else if (autoToken && code < 0x5f000000) {
                String descriptor = ParcelCodec.safeDescriptor(binder);
                if (descriptor != null && !descriptor.isEmpty()) {
                    request.writeInterfaceToken(descriptor);
                    tokenWritten = descriptor;
                }
            }
            data.put("interface_token_written",
                    tokenWritten != null ? tokenWritten : JSONObject.NULL);
            ParcelCodec.encode(request, args, runtime.getAppContext(), runtime.getHandleRegistry(), closeables);

            if (oneway) {
                boolean accepted = binder.transact(code, request, null, IBinder.FLAG_ONEWAY);
                data.put("accepted", accepted);
                data.put("values", new JSONArray());
                return Outcome.allowed(data);
            }

            binder.transact(code, request, reply, 0);
            reply.setDataPosition(0);
            ParcelCodec.Reply decoded = ParcelCodec.decodeReply(reply, replySpec, readException,
                    runtime.getAppContext(), runtime.getHandleRegistry(), "binder:" + service, code,
                    maxReplyBytes);
            data.put("values", decoded.values);
            data.put("reply_size", decoded.replySize);
            if (decoded.marshallSkipped != null) {
                data.put("marshall_skipped", decoded.marshallSkipped);
            } else {
                data.put("reply_hex", decoded.replyHex != null ? decoded.replyHex : "");
                data.put("reply_ascii", decoded.replyAscii != null ? decoded.replyAscii : "");
                data.put("reply_b64", decoded.replyB64 != null ? decoded.replyB64 : "");
            }
            return Outcome.of(decoded.outcome, data, decoded.error);
        } catch (DeadObjectException e) {
            return Outcome.of("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            String message = e.getMessage() != null ? e.getMessage().toLowerCase(Locale.ROOT) : "";
            String outcome = message.contains("dead") || message.contains("died")
                    ? "target_died" : "target_exception";
            return Outcome.of(outcome, data, JsonUtil.errorObject(e));
        } catch (SecurityException e) {
            return Outcome.of("denied", data, JsonUtil.errorObject(e));
        } finally {
            // Pipe read ends were dup'ed into the transaction (or never sent); release our copies.
            ParcelCodec.closeAll(closeables);
            request.recycle();
            if (reply != null) {
                reply.recycle();
            }
        }
    }

    private static int resolveCode(JSONObject params) {
        Object raw = params.opt("code");
        if (raw == null || raw == JSONObject.NULL) {
            return IBinder.PING_TRANSACTION;
        }
        if (raw instanceof Number) {
            return ((Number) raw).intValue();
        }
        String value = String.valueOf(raw).trim();
        try {
            return Integer.decode(value);
        } catch (NumberFormatException ignored) {
        }
        switch (value.toUpperCase(Locale.ROOT)) {
            case "PING":
                return IBinder.PING_TRANSACTION;
            case "INTERFACE":
                return IBinder.INTERFACE_TRANSACTION;
            case "DUMP":
                return IBinder.DUMP_TRANSACTION;
            case "SHELL":
                return SHELL_TRANSACTION;
            case "FIRST":
                return IBinder.FIRST_CALL_TRANSACTION;
            default:
                throw new IllegalArgumentException("Unknown transaction code: " + value);
        }
    }

    private static String codeName(int code) {
        switch (code) {
            case IBinder.PING_TRANSACTION:
                return "PING";
            case IBinder.INTERFACE_TRANSACTION:
                return "INTERFACE";
            case IBinder.DUMP_TRANSACTION:
                return "DUMP";
            case SHELL_TRANSACTION:
                return "SHELL";
            case IBinder.FIRST_CALL_TRANSACTION:
                return "FIRST";
            default:
                return Integer.toString(code);
        }
    }
}