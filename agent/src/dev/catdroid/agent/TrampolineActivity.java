package dev.catdroid.agent;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.util.Log;

import dev.catdroid.agent.handlers.ActivityHandler;
import dev.catdroid.agent.handlers.PermissionHandler;
import dev.catdroid.agent.state.PendingLaunch;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Translucent foreground trampoline activity.
 *
 * <p>Launched via {@code am start} from the shell, it starts the attacker-chosen target from a
 * foreground activity context (BAL bypass) and captures {@code onActivityResult} data for the
 * awaiting {@code activity.await} request, or triggers real runtime {@code requestPermissions()}
 * dialogs and captures {@code onRequestPermissionsResult} for {@code perm.await}.</p>
 *
 * <p>The activity is shown over the keyguard and turns the screen on, so an unattended device that
 * is asleep or locked still resumes it and still delivers {@code onActivityResult}. Without that the
 * activity stays stopped and results are never delivered.</p>
 *
 * <p>Anti-open-proxy: a launch without a valid {@code catdroid_launch_id} known to this process
 * immediately finishes and starts nothing.</p>
 */
public final class TrampolineActivity extends Activity {

    private static final String TAG = AgentRuntime.TAG;
    private static final int REQ_CODE = ActivityHandler.requestCode();
    private static final int PERM_REQ_CODE = PermissionHandler.requestCode();

    private AgentRuntime runtime;
    private PendingLaunch launch;
    private boolean[] permGrantedBefore;
    private boolean[] permRationaleBefore;
    private long permRequestStartedMs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        runtime = AgentRuntime.ensureStarted(this);
        // Resume above a keyguard/lock screen and wake the display: a stopped trampoline never
        // receives onActivityResult, which would surface as a spurious timeout.
        try {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } catch (Throwable t) {
            Log.w(TAG, "Trampoline keyguard visibility failed", t);
        }
        handleLaunch(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        // A trampoline left over from an earlier launch can be reused by the shell; honour the new
        // launch instead of silently dropping it. Busy means a target is already in flight: leave
        // that one alone so it still gets its result.
        if (launch == null) {
            handleLaunch(intent);
        } else {
            Log.w(TAG, "Trampoline busy; ignoring new intent");
        }
    }

    @Override
    protected void onDestroy() {
        // A configuration change re-creates the activity and the launch is still redeemable; only a
        // real teardown orphans the awaiting request.
        if (launch != null && !isChangingConfigurations()) {
            PendingLaunch pending = launch;
            launch = null;
            JSONObject out = new JSONObject();
            try {
                out.put("outcome", "aborted");
                out.put("error", JsonUtil.errorObject(
                        new IllegalStateException("Trampoline destroyed before a result arrived")));
            } catch (JSONException ignored) {
            }
            pending.complete(out);
        }
        super.onDestroy();
    }

    private void handleLaunch(Intent self) {
        String launchId = null;
        try {
            if (self != null) {
                launchId = self.getStringExtra(ActivityHandler.EXTRA_LAUNCH_ID);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Trampoline launch id read failed", t);
        }
        if (launchId == null || launchId.isEmpty()) {
            Log.w(TAG, "Trampoline invoked without launch_id; refusing");
            finish();
            return;
        }
        launch = runtime.getPendingLaunch(launchId);
        if (launch == null) {
            Log.w(TAG, "Trampoline invoked with unknown launch_id=" + launchId);
            finish();
            return;
        }

        if (PendingLaunch.KIND_PERMISSION.equals(launch.kind)) {
            try {
                String[] reqPerms = launch.permissions;
                permGrantedBefore = new boolean[reqPerms.length];
                permRationaleBefore = new boolean[reqPerms.length];
                for (int i = 0; i < reqPerms.length; i++) {
                    permGrantedBefore[i] = checkSelfPermission(reqPerms[i]) == PackageManager.PERMISSION_GRANTED;
                    permRationaleBefore[i] = shouldShowRequestPermissionRationale(reqPerms[i]);
                }
                permRequestStartedMs = SystemClock.elapsedRealtime();
                requestPermissions(reqPerms, PERM_REQ_CODE);
            } catch (Throwable t) {
                completeFailure("target_exception", t);
                finish();
            }
            return;
        }

        try {
            if (launch.forResult) {
                // A NEW_TASK launch targets another task and the system drops its result.
                launch.intent.removeFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivityForResult(launch.intent, REQ_CODE);
            } else {
                startActivity(launch.intent);
                completeAllowed(null);
                finish();
            }
        } catch (SecurityException e) {
            completeFailure("denied", e);
            finish();
        } catch (ActivityNotFoundException e) {
            completeFailure("not_found", e);
            finish();
        } catch (Throwable t) {
            completeFailure("target_exception", t);
            finish();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_CODE) {
            return;
        }
        if (runtime != null) {
            runtime.getSinkStore().captureIntentPendingIntents(data, "TrampolineActivity.onActivityResult");
        }
        if (launch != null) {
            JSONObject out = new JSONObject();
            try {
                out.put("outcome", "allowed");
                out.put("result_code", resultCode);
                if (launch.persistGrant) {
                    out.put("persisted_grants", persistGrantedUris(data));
                }
                out.put("result_intent", TypedValueCodec.serializeIntent(
                        data, this, launch.autoReadUri, launch.maxUriBytes));
            } catch (Throwable t) {
                try {
                    out.put("outcome", "target_exception");
                    out.put("error", JsonUtil.errorObject(t));
                } catch (JSONException ignored) {
                }
            }
            launch.complete(out);
            launch = null;
        }
        finish();
    }

    private JSONArray persistGrantedUris(Intent data) {
        JSONArray results = new JSONArray();
        List<Uri> uris = TypedValueCodec.collectContentUris(data);
        if (uris.isEmpty()) {
            return results;
        }
        int rawFlags = data != null ? data.getFlags() : 0;
        int rwMask = Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION;
        int requestedFlags = rawFlags & rwMask;
        // Some OEM pickers return the Intent without grant flags even though READ+WRITE were
        // granted, so a zero flag set must not collapse to READ-only: try RW, then READ, then WRITE.
        int[] candidates = (requestedFlags == rwMask || requestedFlags == 0)
                ? new int[]{rwMask, Intent.FLAG_GRANT_READ_URI_PERMISSION, Intent.FLAG_GRANT_WRITE_URI_PERMISSION}
                : new int[]{requestedFlags};

        for (Uri uri : uris) {
            JSONObject entry = new JSONObject();
            try {
                entry.put("uri", uri.toString());
                entry.put("is_tree_uri", safeIsTreeUri(uri));

                int takenFlags = 0;
                SecurityException persistEx = null;
                for (int mode : candidates) {
                    try {
                        getContentResolver().takePersistableUriPermission(uri, mode);
                        takenFlags = mode;
                        persistEx = null;
                        break;
                    } catch (SecurityException se) {
                        persistEx = se;
                    }
                }

                if (takenFlags != 0) {
                    entry.put("persisted", true);
                    entry.put("method", "persistable");
                    entry.put("mode_flags", takenFlags);
                    entry.put("mode_names", modeNames(takenFlags));
                } else {
                    entry.put("persisted", false);
                    JSONObject persistErr = persistEx != null ? JsonUtil.errorObject(persistEx) : null;
                    if (persistErr != null) {
                        entry.put("persist_error", persistErr);
                    }
                    int selfGranted = 0;
                    Throwable selfEx = null;
                    for (int mode : candidates) {
                        try {
                            grantUriPermission(getPackageName(), uri, mode);
                            selfGranted = mode;
                            selfEx = null;
                            break;
                        } catch (Throwable t) {
                            selfEx = t;
                        }
                    }
                    if (selfGranted != 0) {
                        entry.put("self_granted", true);
                        entry.put("method", "self_grant");
                        entry.put("mode_flags", selfGranted);
                        entry.put("mode_names", modeNames(selfGranted));
                    } else {
                        entry.put("self_granted", false);
                        if (persistErr != null) {
                            entry.put("error", persistErr);
                        }
                        if (selfEx != null) {
                            entry.put("self_grant_error", JsonUtil.errorObject(selfEx));
                        }
                    }
                }
            } catch (Throwable t) {
                try {
                    entry.put("persisted", false);
                    entry.put("error", JsonUtil.errorObject(t));
                } catch (JSONException ignored) {
                }
            }
            results.put(entry);
        }
        return results;
    }

    private static boolean safeIsTreeUri(Uri uri) {
        try {
            return DocumentsContract.isTreeUri(uri);
        } catch (Throwable t) {
            return false;
        }
    }

    private static JSONArray modeNames(int modeFlags) {
        JSONArray names = new JSONArray();
        if ((modeFlags & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0) {
            names.put("READ");
        }
        if ((modeFlags & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) != 0) {
            names.put("WRITE");
        }
        return names;
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != PERM_REQ_CODE || launch == null) {
            return;
        }
        String[] requested = launch.permissions;
        boolean cancelled = (permissions == null || permissions.length == 0);
        Map<String, Integer> resultMap = new LinkedHashMap<>();
        if (permissions != null && grantResults != null) {
            int n = Math.min(permissions.length, grantResults.length);
            for (int i = 0; i < n; i++) {
                if (permissions[i] != null) {
                    resultMap.put(permissions[i], grantResults[i]);
                }
            }
        }

        JSONObject out = new JSONObject();
        JSONArray permArray = new JSONArray();
        JSONArray grantedArr = new JSONArray();
        JSONArray deniedArr = new JSONArray();
        JSONObject resultsObj = new JSONObject();
        try {
            for (int i = 0; i < requested.length; i++) {
                String perm = requested[i];
                permArray.put(perm);
                Integer resCode = resultMap.get(perm);
                int grantResult;
                boolean grantedNow;
                if (resCode != null) {
                    grantResult = resCode;
                    grantedNow = (resCode == PackageManager.PERMISSION_GRANTED);
                } else {
                    grantedNow = !cancelled
                            && checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
                    grantResult = grantedNow
                            ? PackageManager.PERMISSION_GRANTED
                            : PackageManager.PERMISSION_DENIED;
                }
                if (grantedNow) {
                    grantedArr.put(perm);
                } else {
                    deniedArr.put(perm);
                }
                boolean grantedBefore = permGrantedBefore != null && i < permGrantedBefore.length
                        && permGrantedBefore[i];
                boolean rationaleBefore = permRationaleBefore != null && i < permRationaleBefore.length
                        && permRationaleBefore[i];
                boolean rationaleAfter = shouldShowRequestPermissionRationale(perm);

                JSONObject entry = new JSONObject();
                entry.put("granted", grantedNow);
                entry.put("granted_before", grantedBefore);
                entry.put("rationale_before", rationaleBefore);
                entry.put("rationale_after", rationaleAfter);
                entry.put("grant_result", grantResult);
                resultsObj.put(perm, entry);
            }
            boolean allGranted = !cancelled && deniedArr.length() == 0 && requested.length > 0;
            out.put("outcome", allGranted ? "allowed" : "denied");
            out.put("all_granted", allGranted);
            out.put("permissions", permArray);
            out.put("granted", grantedArr);
            out.put("denied", deniedArr);
            out.put("results", resultsObj);
            out.put("elapsed_ms", Math.max(0L, SystemClock.elapsedRealtime() - permRequestStartedMs));
        } catch (Throwable t) {
            try {
                out.put("outcome", "target_exception");
                out.put("error", JsonUtil.errorObject(t));
            } catch (JSONException ignored) {
            }
        }
        launch.complete(out);
        launch = null;
        finish();
    }

    private void completeAllowed(Intent data) {
        if (launch == null) {
            return;
        }
        JSONObject out = new JSONObject();
        try {
            out.put("outcome", "allowed");
            if (data != null) {
                out.put("result_intent", TypedValueCodec.serializeIntent(
                        data, this, launch.autoReadUri, launch.maxUriBytes));
            }
        } catch (Throwable t) {
            try {
                out.put("error", JsonUtil.errorObject(t));
            } catch (JSONException ignored) {
            }
        }
        launch.complete(out);
        launch = null;
    }

    private void completeFailure(String outcome, Throwable t) {
        if (launch == null) {
            return;
        }
        JSONObject out = new JSONObject();
        try {
            out.put("outcome", outcome);
            out.put("error", JsonUtil.errorObject(t));
        } catch (JSONException ignored) {
        }
        launch.complete(out);
        launch = null;
    }
}