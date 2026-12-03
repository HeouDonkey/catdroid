package dev.catdroid.agent.handlers;

import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.state.PendingLaunch;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

/**
 * Activity launch operations: direct component launches and the two-phase trampoline flow used to
 * bypass background-activity-launch restrictions and capture onActivityResult data.
 */
public final class ActivityHandler {

    public static final String EXTRA_LAUNCH_ID = "catdroid_launch_id";
    public static final int DEFAULT_AWAIT_TIMEOUT_MS = 10_000;
    public static final int MAX_AWAIT_TIMEOUT_MS = 120_000;

    private ActivityHandler() {
    }

    public static Outcome start(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        if ((intent.getFlags() & Intent.FLAG_ACTIVITY_NEW_TASK) == 0) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        boolean autoRead = params.optBoolean("auto_read_uri", false);
        int maxUriBytes = TypedValueCodec.clampMaxUriBytes(params.optInt("max_uri_bytes", 0));

        JSONObject data = new JSONObject();
        data.put("mode", "direct");
        putResolutionMetadata(ctx, intent, data);
        try {
            ctx.startActivity(intent);
            data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, autoRead, maxUriBytes));
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (ActivityNotFoundException e) {
            data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
            return new Outcome("not_found", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        }
    }

    public static Outcome prepare(AgentRuntime runtime, JSONObject params) throws JSONException {
        Context ctx = runtime.getAppContext();
        Intent intent = TypedValueCodec.buildIntent(ctx, runtime.getHandleRegistry(), params);
        // No FLAG_ACTIVITY_NEW_TASK here: the trampoline starts this Intent from a foreground
        // Activity, and a NEW_TASK launch discards the target's startActivityForResult data.
        boolean forResult = params.optBoolean("for_result", false);
        boolean persistGrant = params.optBoolean("persist_grant", false);
        boolean autoRead = params.optBoolean("auto_read_uri", false);
        int maxUriBytes = TypedValueCodec.clampMaxUriBytes(params.optInt("max_uri_bytes", 0));

        String launchId = randomLaunchId();
        PendingLaunch launch = new PendingLaunch(
                launchId, intent, forResult, autoRead, maxUriBytes, persistGrant);
        runtime.putPendingLaunch(launch);

        JSONObject data = new JSONObject();
        data.put("launch_id", launchId);
        data.put("mode", "trampoline");
        data.put("for_result", forResult);
        data.put("persist_grant", persistGrant);
        data.put("component", runtime.getPackageName() + "/dev.catdroid.agent.TrampolineActivity");
        putResolutionMetadata(ctx, intent, data);
        data.put("intent", TypedValueCodec.serializeIntent(intent, ctx, false, 0));
        return Outcome.allowed(data);
    }

    public static Outcome await(AgentRuntime runtime, JSONObject params) throws JSONException {
        String launchId = params.optString("launch_id", "").trim();
        if (launchId.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'launch_id' parameter");
        }
        int timeoutMs = Math.max(100, Math.min(
                params.optInt("timeout_ms", DEFAULT_AWAIT_TIMEOUT_MS), MAX_AWAIT_TIMEOUT_MS));

        PendingLaunch launch = runtime.getPendingLaunch(launchId);
        if (launch == null) {
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            return new Outcome("timeout", data,
                    JsonUtil.simpleError("ERR_STALE_HANDLE",
                            "launch_id " + launchId + " is unknown, expired, or already consumed"));
        }
        try {
            JSONObject raw = launch.await(timeoutMs);
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            String outcome = raw.optString("outcome", "allowed");
            copyKey(raw, data, "result_code");
            copyKey(raw, data, "persisted_grants");
            JSONObject resultIntent = raw.optJSONObject("result_intent");
            if (resultIntent != null) {
                data.put("result_intent", resultIntent);
                copyKey(resultIntent, data, "extras");
                copyKey(resultIntent, data, "granted_uri_reads");
            }
            JSONObject error = raw.optJSONObject("error");
            return new Outcome(outcome, data, error);
        } catch (TimeoutException e) {
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            data.put("timeout_ms", timeoutMs);
            return new Outcome("timeout", data,
                    JsonUtil.simpleError("ERR_TIMEOUT", "Timed out waiting for trampoline result"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            return new Outcome("timeout", data, JsonUtil.errorObject(e));
        } catch (ExecutionException e) {
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            return new Outcome("target_exception", data, JsonUtil.errorObject(cause));
        } finally {
            runtime.removePendingLaunch(launchId);
        }
    }

    private static void putResolutionMetadata(Context ctx, Intent intent, JSONObject data) {
        try {
            PackageManager pm = ctx.getPackageManager();
            ResolveInfo def = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            if (def == null) {
                def = pm.resolveActivity(intent, 0);
            }
            if (def != null && def.activityInfo != null) {
                ComponentName cn = new ComponentName(def.activityInfo.packageName, def.activityInfo.name);
                data.put("resolved_component", cn.flattenToString());
                data.put("resolved_package", def.activityInfo.packageName);
            } else {
                data.put("resolved_component", JSONObject.NULL);
                data.put("resolved_package", JSONObject.NULL);
            }
            List<ResolveInfo> all = pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY);
            JSONArray candidates = new JSONArray();
            if (all != null) {
                int cap = Math.min(all.size(), 10);
                for (int i = 0; i < cap; i++) {
                    ResolveInfo ri = all.get(i);
                    if (ri != null && ri.activityInfo != null) {
                        candidates.put(new ComponentName(
                                ri.activityInfo.packageName, ri.activityInfo.name).flattenToString());
                    }
                }
            }
            data.put("resolved_candidates", candidates);
        } catch (Throwable ignored) {
        }
    }

    private static void copyKey(JSONObject from, JSONObject to, String key) throws JSONException {
        if (from.has(key)) {
            to.put(key, from.opt(key));
        }
    }

    private static String randomLaunchId() {
        byte[] bytes = new byte[8];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder(16);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    public static int requestCode() {
        return 0x0CA7;
    }
}