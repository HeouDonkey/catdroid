package dev.catdroid.agent.state;

import android.content.Intent;

import org.json.JSONObject;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * A prepared activity or permission launch awaiting completion from {@code TrampolineActivity}.
 */
public final class PendingLaunch {

    public static final String KIND_ACTIVITY = "activity";
    public static final String KIND_PERMISSION = "permission";

    public final String launchId;
    public final String kind;
    public final Intent intent;
    public final String[] permissions;
    public final boolean forResult;
    public final boolean autoReadUri;
    public final int maxUriBytes;
    public final boolean persistGrant;
    public final long createdAtMs;

    private final CompletableFuture<JSONObject> future = new CompletableFuture<>();

    public PendingLaunch(String launchId, Intent intent, boolean forResult, boolean autoReadUri, int maxUriBytes) {
        this(launchId, KIND_ACTIVITY, intent, new String[0], forResult, autoReadUri, maxUriBytes, false);
    }

    public PendingLaunch(
            String launchId,
            Intent intent,
            boolean forResult,
            boolean autoReadUri,
            int maxUriBytes,
            boolean persistGrant
    ) {
        this(launchId, KIND_ACTIVITY, intent, new String[0], forResult, autoReadUri, maxUriBytes, persistGrant);
    }

    private PendingLaunch(
            String launchId,
            String kind,
            Intent intent,
            String[] permissions,
            boolean forResult,
            boolean autoReadUri,
            int maxUriBytes,
            boolean persistGrant
    ) {
        this.launchId = launchId;
        this.kind = kind;
        this.intent = intent;
        this.permissions = permissions != null ? permissions.clone() : new String[0];
        this.forResult = forResult;
        this.autoReadUri = autoReadUri;
        this.maxUriBytes = maxUriBytes;
        this.persistGrant = persistGrant;
        this.createdAtMs = System.currentTimeMillis();
    }

    public static PendingLaunch forPermissions(String launchId, String[] permissions) {
        return new PendingLaunch(launchId, KIND_PERMISSION, null, permissions, true, false, 0, false);
    }

    public boolean complete(JSONObject value) {
        return future.complete(value);
    }

    public boolean isDone() {
        return future.isDone();
    }

    public JSONObject await(long timeoutMs)
            throws InterruptedException, ExecutionException, TimeoutException {
        return future.get(Math.max(1L, timeoutMs), TimeUnit.MILLISECONDS);
    }
}