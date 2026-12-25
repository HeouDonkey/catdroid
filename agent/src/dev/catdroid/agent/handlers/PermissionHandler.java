package dev.catdroid.agent.handlers;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Process;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.state.PendingLaunch;
import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

/**
 * Runtime permission request handler using the two-phase {@code TrampolineActivity} flow so
 * real Android {@code Activity.requestPermissions()} dialogs and callbacks can be tested.
 */
public final class PermissionHandler {

    public static final int DEFAULT_AWAIT_TIMEOUT_MS = 15_000;
    public static final int MAX_AWAIT_TIMEOUT_MS = 120_000;

    private PermissionHandler() {
    }

    public static int requestCode() {
        return 0x0CA8;
    }

    public static Outcome prepare(AgentRuntime runtime, JSONObject params) throws JSONException {
        JSONArray rawPerms = params.optJSONArray("permissions");
        Set<String> uniquePerms = new LinkedHashSet<>();
        if (rawPerms != null) {
            for (int i = 0; i < rawPerms.length(); i++) {
                String p = rawPerms.optString(i, "").trim();
                if (!p.isEmpty()) {
                    uniquePerms.add(p);
                }
            }
        }
        if (uniquePerms.isEmpty()) {
            throw new IllegalArgumentException("Missing required non-empty 'permissions' array");
        }

        String[] perms = uniquePerms.toArray(new String[0]);
        String launchId = randomLaunchId();
        PendingLaunch launch = PendingLaunch.forPermissions(launchId, perms);
        runtime.putPendingLaunch(launch);

        JSONArray permArray = new JSONArray();
        for (String p : perms) {
            permArray.put(p);
        }

        JSONObject data = new JSONObject();
        data.put("launch_id", launchId);
        data.put("mode", "trampoline");
        data.put("component", runtime.getPackageName() + "/dev.catdroid.agent.TrampolineActivity");
        data.put("permissions", permArray);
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
            copyKey(raw, data, "all_granted");
            copyKey(raw, data, "granted");
            copyKey(raw, data, "denied");
            copyKey(raw, data, "results");
            copyKey(raw, data, "permissions");
            copyKey(raw, data, "elapsed_ms");
            JSONObject error = raw.optJSONObject("error");
            return new Outcome(outcome, data, error);
        } catch (TimeoutException e) {
            JSONObject data = new JSONObject();
            data.put("launch_id", launchId);
            data.put("timeout_ms", timeoutMs);
            return new Outcome("timeout", data,
                    JsonUtil.simpleError("ERR_TIMEOUT", "Timed out waiting for runtime permission result"));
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

    public static Outcome revokeSelf(AgentRuntime runtime, JSONObject params) throws JSONException {
        JSONArray rawPerms = params.optJSONArray("permissions");
        Set<String> uniquePerms = new LinkedHashSet<>();
        if (rawPerms != null) {
            for (int i = 0; i < rawPerms.length(); i++) {
                String p = rawPerms.optString(i, "").trim();
                if (!p.isEmpty()) {
                    uniquePerms.add(p);
                }
            }
        }
        if (uniquePerms.isEmpty()) {
            throw new IllegalArgumentException("Missing required non-empty 'permissions' array");
        }
        int exitAfterMs = params.optInt("exit_after_ms", 0);
        if (exitAfterMs < 0) {
            exitAfterMs = 0;
        } else if (exitAfterMs > 2000) {
            exitAfterMs = 2000;
        }

        JSONObject data = new JSONObject();
        data.put("sdk_int", Build.VERSION.SDK_INT);
        data.put("pid", Process.myPid());
        JSONArray reqArr = new JSONArray();
        for (String p : uniquePerms) {
            reqArr.put(p);
        }
        data.put("requested_permissions", reqArr);

        if (Build.VERSION.SDK_INT < 33) {
            return new Outcome("denied", data,
                    JsonUtil.simpleError("ERR_API_TOO_LOW",
                            "Context.revokeSelfPermissionsOnKill requires Android 13 (API 33)+"));
        }

        Context ctx = runtime.getAppContext();
        List<String> toRevoke = new ArrayList<>();
        JSONArray alreadyDenied = new JSONArray();
        JSONArray scheduled = new JSONArray();
        for (String p : uniquePerms) {
            if (ctx.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED) {
                toRevoke.add(p);
                scheduled.put(p);
            } else {
                alreadyDenied.put(p);
            }
        }
        data.put("scheduled", scheduled);
        data.put("already_denied", alreadyDenied);
        data.put("exit_after_ms", exitAfterMs);
        data.put("requires_process_restart", !toRevoke.isEmpty());

        if (toRevoke.isEmpty()) {
            data.put("will_exit", false);
            return Outcome.allowed(data);
        }

        ctx.revokeSelfPermissionsOnKill(toRevoke);
        boolean willExit = exitAfterMs > 0;
        data.put("will_exit", willExit);
        if (willExit) {
            final int delayMs = exitAfterMs;
            final int myPid = Process.myPid();
            Thread killer = new Thread(() -> {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException ignored) {
                }
                Process.killProcess(myPid);
            }, "catdroid-self-revoke-exit");
            killer.setDaemon(true);
            killer.start();
        }
        return Outcome.allowed(data);
    }

    public static Outcome exitProcess(AgentRuntime runtime, JSONObject params) throws JSONException {
        int exitAfterMs = params.optInt("exit_after_ms", 30);
        if (exitAfterMs < 10) {
            exitAfterMs = 10;
        } else if (exitAfterMs > 2000) {
            exitAfterMs = 2000;
        }
        final int delayMs = exitAfterMs;
        final int myPid = Process.myPid();
        JSONObject data = new JSONObject();
        data.put("pid", myPid);
        data.put("exiting", true);
        data.put("exit_after_ms", delayMs);
        Thread killer = new Thread(() -> {
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException ignored) {
            }
            Process.killProcess(myPid);
        }, "catdroid-perm-exit");
        killer.setDaemon(true);
        killer.start();
        return Outcome.allowed(data);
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
}
