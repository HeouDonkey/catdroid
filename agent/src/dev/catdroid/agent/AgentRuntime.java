package dev.catdroid.agent;

import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.os.Process;
import android.util.Log;

import dalvik.system.InMemoryDexClassLoader;

import dev.catdroid.agent.server.ControlServer;
import dev.catdroid.agent.sink.SinkStore;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.state.PendingLaunch;
import dev.catdroid.agent.util.JsonUtil;

import java.lang.ref.WeakReference;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Process-wide singleton managing epoch identity, executor pool, handle/sink registries,
 * pending activity launches, and the local socket server.
 */
public final class AgentRuntime {

    public static final String TAG = "CatDroidAgent";
    public static final long PENDING_LAUNCH_TTL_MS = 2 * 60 * 1000L;
    public static final int MAX_DEX_SESSIONS = 32;
    public static final int MAX_TRACKED_DEX_THREADS = 256;

    public static final class DexSession {
        public final String name;
        public volatile InMemoryDexClassLoader loader;
        public volatile String dexSha256;
        public volatile int dexSize;
        public final long createdAtMs;
        public volatile long lastUsedMs;
        public final AtomicInteger invokeCount = new AtomicInteger(0);
        public final Set<String> classes = Collections.synchronizedSet(new LinkedHashSet<String>());
        public final ThreadGroup threadGroup;

        public DexSession(
                String name,
                ThreadGroup rootGroup,
                InMemoryDexClassLoader loader,
                String dexSha256,
                int dexSize
        ) {
            this.name = name;
            this.threadGroup = new ThreadGroup(rootGroup, "catdroid-dex-session:" + name);
            this.loader = loader;
            this.dexSha256 = dexSha256;
            this.dexSize = dexSize;
            long now = System.currentTimeMillis();
            this.createdAtMs = now;
            this.lastUsedMs = now;
        }
    }

    public static final class TrackedDexThread {
        public final long threadId;
        public volatile String name;
        public final String session;
        public final long startedAtMs;
        public final WeakReference<Thread> ref;

        public TrackedDexThread(Thread thread, String session) {
            this.threadId = thread.getId();
            this.name = thread.getName();
            this.session = session != null ? session : "";
            this.startedAtMs = System.currentTimeMillis();
            this.ref = new WeakReference<>(thread);
        }
    }

    private static volatile AgentRuntime sInstance;
    private static final Object LOCK = new Object();

    private final Context appContext;
    private final String packageName;
    private final String processName;
    private final String epoch;
    private final long startTimeMs;
    private final String socketName;
    private final ExecutorService executor;
    private final HandleRegistry handleRegistry;
    private final SinkStore sinkStore;
    private final ConcurrentHashMap<String, PendingLaunch> pendingLaunches = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Object> dexState = new ConcurrentHashMap<>();
    private final ThreadGroup dexRootThreadGroup = new ThreadGroup("catdroid-dex");
    private final ConcurrentHashMap<String, DexSession> dexSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Long, TrackedDexThread> dexThreads = new ConcurrentHashMap<>();
    private final ControlServer controlServer;

    private AgentRuntime(Context appContext) {
        this.appContext = appContext;
        this.packageName = appContext.getPackageName();
        this.processName = resolveProcessName(this.packageName);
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
        Log.i(TAG, "Started CatDroid runtime pkg=" + packageName + " proc=" + processName
                + " pid=" + Process.myPid() + " uid=" + Process.myUid()
                + " epoch=" + epoch + " socket=" + socketName);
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

    private static String resolveProcessName(String fallbackPkg) {
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                String proc = Application.getProcessName();
                if (proc != null && !proc.isEmpty()) {
                    return proc;
                }
            } catch (Throwable ignored) {
            }
        }
        String cmdline = JsonUtil.cleanProcString(JsonUtil.readSmallFile("/proc/self/cmdline", 1024));
        if (cmdline != null && !cmdline.isEmpty()) {
            return cmdline;
        }
        return fallbackPkg;
    }

    public Context getAppContext() {
        return appContext;
    }

    public String getPackageName() {
        return packageName;
    }

    public String getProcessName() {
        return processName;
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

    public ConcurrentHashMap<String, Object> getDexState() {
        return dexState;
    }

    public ThreadGroup getDexRootThreadGroup() {
        return dexRootThreadGroup;
    }

    public DexSession getDexSession(String name) {
        if (name == null || name.isEmpty()) {
            return null;
        }
        return dexSessions.get(name);
    }

    public synchronized DexSession putDexSession(
            String name,
            InMemoryDexClassLoader loader,
            String dexSha256,
            int dexSize
    ) {
        if (!dexSessions.containsKey(name) && dexSessions.size() >= MAX_DEX_SESSIONS) {
            String oldestName = null;
            long oldestTs = Long.MAX_VALUE;
            for (DexSession item : dexSessions.values()) {
                if (item.lastUsedMs < oldestTs) {
                    oldestTs = item.lastUsedMs;
                    oldestName = item.name;
                }
            }
            if (oldestName != null) {
                dexSessions.remove(oldestName);
            }
        }
        DexSession session = new DexSession(name, dexRootThreadGroup, loader, dexSha256, dexSize);
        dexSessions.put(name, session);
        return session;
    }

    public DexSession removeDexSession(String name) {
        if (name == null || name.isEmpty()) {
            return null;
        }
        return dexSessions.remove(name);
    }

    public int clearDexSessions() {
        int count = dexSessions.size();
        dexSessions.clear();
        return count;
    }

    public List<DexSession> listDexSessions() {
        return new ArrayList<>(dexSessions.values());
    }

    public void trackDexThread(Thread thread, String session) {
        if (thread == null || !thread.isAlive()) {
            return;
        }
        if (dexThreads.size() >= MAX_TRACKED_DEX_THREADS) {
            pruneDeadDexThreadsLocked();
        }
        dexThreads.put(thread.getId(), new TrackedDexThread(thread, session));
    }

    public Map<Long, TrackedDexThread> snapshotDexThreads() {
        pruneDeadDexThreadsLocked();
        return new LinkedHashMap<>(dexThreads);
    }

    private void pruneDeadDexThreadsLocked() {
        Iterator<Map.Entry<Long, TrackedDexThread>> it = dexThreads.entrySet().iterator();
        while (it.hasNext()) {
            TrackedDexThread tracked = it.next().getValue();
            Thread t = tracked.ref.get();
            if (t == null || !t.isAlive()) {
                it.remove();
            } else {
                tracked.name = t.getName();
            }
        }
    }
}