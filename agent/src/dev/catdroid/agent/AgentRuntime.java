package dev.catdroid.agent;

import android.content.Context;
import android.os.Process;
import android.util.Log;

import dev.catdroid.agent.server.ControlServer;
import dev.catdroid.agent.sink.SinkStore;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.state.PendingLaunch;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Process-wide singleton managing epoch identity, executor pool, handle/sink registries,
 * pending activity launches, and the local socket server.
 */
public final class AgentRuntime {

    public static final String TAG = "CatDroidAgent";
    public static final long PENDING_LAUNCH_TTL_MS = 2 * 60 * 1000L;

    private static volatile AgentRuntime sInstance;
    private static final Object LOCK = new Object();

    private final Context appContext;
    private final String packageName;
    private final String epoch;
    private final long startTimeMs;
    private final String socketName;
    private final ExecutorService executor;
    private final HandleRegistry handleRegistry;
    private final SinkStore sinkStore;
    private final ConcurrentHashMap<String, PendingLaunch> pendingLaunches = new ConcurrentHashMap<>();
    private final ControlServer controlServer;

    private AgentRuntime(Context appContext) {
        this.appContext = appContext;
        this.packageName = appContext.getPackageName();
        this.epoch = randomEpoch();
        this.startTimeMs = System.currentTimeMillis();
        this.socketName = "catdroid_" + this.packageName;
        this.executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "catdroid-worker");
            t.setDaemon(true);
            return t;
        });
        this.handleRegistry = new HandleRegistry(epoch);
        this.sinkStore = new SinkStore(appContext);
        this.controlServer = new ControlServer(this);
        this.controlServer.start();
        Log.i(TAG, "Started CatDroid runtime pkg=" + packageName + " pid=" + Process.myPid()
                + " uid=" + Process.myUid() + " epoch=" + epoch + " socket=" + socketName);
    }

    public static AgentRuntime ensureStarted(Context context) {
        AgentRuntime existing = sInstance;
        if (existing != null) {
            return existing;
        }
        synchronized (LOCK) {
            if (sInstance == null) {
                Context appCtx = context.getApplicationContext();
                if (appCtx == null) {
                    appCtx = context;
                }
                sInstance = new AgentRuntime(appCtx);
            }
            return sInstance;
        }
    }

    public static AgentRuntime get() {
        return sInstance;
    }

    private static String randomEpoch() {
        byte[] bytes = new byte[4];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder(8);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    public Context getAppContext() {
        return appContext;
    }

    public String getPackageName() {
        return packageName;
    }

    public String getEpoch() {
        return epoch;
    }

    public long getStartTimeMs() {
        return startTimeMs;
    }

    public String getSocketName() {
        return socketName;
    }

    public ExecutorService getExecutor() {
        return executor;
    }

    public HandleRegistry getHandleRegistry() {
        return handleRegistry;
    }

    public SinkStore getSinkStore() {
        return sinkStore;
    }

    public boolean isServerListening() {
        return controlServer.isListening();
    }

    public String putPendingLaunch(PendingLaunch launch) {
        sweepPendingLaunches();
        pendingLaunches.put(launch.launchId, launch);
        return launch.launchId;
    }

    public PendingLaunch getPendingLaunch(String launchId) {
        if (launchId == null) {
            return null;
        }
        return pendingLaunches.get(launchId);
    }

    public PendingLaunch removePendingLaunch(String launchId) {
        if (launchId == null) {
            return null;
        }
        return pendingLaunches.remove(launchId);
    }

    public int sweepPendingLaunches() {
        long now = System.currentTimeMillis();
        List<String> expired = new ArrayList<>();
        for (PendingLaunch launch : pendingLaunches.values()) {
            if (launch.isDone() || now - launch.createdAtMs > PENDING_LAUNCH_TTL_MS) {
                expired.add(launch.launchId);
            }
        }
        for (String id : expired) {
            pendingLaunches.remove(id);
        }
        return expired.size();
    }
}