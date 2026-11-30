package dev.catdroid.agent.state;

import android.content.Intent;

import org.json.JSONObject;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * A prepared activity launch awaiting completion from {@code TrampolineActivity}.
 */
public final class PendingLaunch {

    public final String launchId;
    public final Intent intent;
    public final boolean forResult;
    public final boolean autoReadUri;
    public final int maxUriBytes;
    public final long createdAtMs;

    private final CompletableFuture<JSONObject> future = new CompletableFuture<>();

    public PendingLaunch(String launchId, Intent intent, boolean forResult, boolean autoReadUri, int maxUriBytes) {
        this.launchId = launchId;
        this.intent = intent;
        this.forResult = forResult;
        this.autoReadUri = autoReadUri;
        this.maxUriBytes = maxUriBytes;
        this.createdAtMs = System.currentTimeMillis();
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