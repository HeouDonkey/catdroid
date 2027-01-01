package dev.catdroid.agent;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.Process;

/**
 * Zero-permission silent wakeup endpoint invoked via `adb shell content call`.
 * Enforces caller UID in {2000 (SHELL), 0 (ROOT), Process.myUid()} on every entry point.
 */
public final class BootstrapProvider extends ContentProvider {

    private static final int SHELL_UID = 2000;
    private static final int ROOT_UID = 0;

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx != null) {
            AgentRuntime.ensureStarted(ctx);
        }
        return true;
    }

    private static void enforceCallerUid() {
        int callingUid = Binder.getCallingUid();
        if (callingUid != SHELL_UID && callingUid != ROOT_UID && callingUid != Process.myUid()) {
            throw new SecurityException("catdroid: unauthorized caller uid=" + callingUid);
        }
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        enforceCallerUid();
        Context ctx = getContext();
        if (ctx == null) {
            Bundle err = new Bundle();
            err.putBoolean("ok", false);
            err.putString("error", "provider context is null");
            return err;
        }
        AgentRuntime runtime = AgentRuntime.ensureStarted(ctx);
        Bundle result = new Bundle();
        result.putBoolean("ok", true);
        result.putString("method", method != null ? method : "");
        result.putString("package", runtime.getPackageName());
        result.putString("process_name", runtime.getProcessName());
        result.putInt("pid", Process.myPid());
        result.putInt("uid", Process.myUid());
        result.putString("epoch", runtime.getEpoch());
        result.putString("socket", runtime.getSocketName());
        result.putBoolean("listening", runtime.isServerListening());
        return result;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        enforceCallerUid();
        return null;
    }

    @Override
    public String getType(Uri uri) {
        enforceCallerUid();
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        enforceCallerUid();
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        enforceCallerUid();
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        enforceCallerUid();
        return 0;
    }
}
