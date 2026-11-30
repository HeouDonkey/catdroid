package dev.catdroid.agent;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

import dev.catdroid.agent.handlers.ActivityHandler;
import dev.catdroid.agent.state.PendingLaunch;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Translucent foreground trampoline activity.
 *
 * <p>Launched via {@code am start} from the shell, it starts the attacker-chosen target from a
 * foreground activity context (BAL bypass) and captures {@code onActivityResult} data for the
 * awaiting {@code activity.await} request.</p>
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

    private AgentRuntime runtime;
    private PendingLaunch launch;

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
        if (launch != null) {
            JSONObject out = new JSONObject();
            try {
                out.put("outcome", "allowed");
                out.put("result_code", resultCode);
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