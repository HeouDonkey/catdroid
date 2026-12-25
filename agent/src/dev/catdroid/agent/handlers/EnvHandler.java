package dev.catdroid.agent.handlers;

import android.content.Context;
import android.content.UriPermission;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.os.Build;
import android.os.Environment;
import android.os.Process;
import android.provider.Settings;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.util.List;

/**
 * Collects runtime sandbox identity, SELinux context, capabilities, permissions, and device info.
 */
public final class EnvHandler {

    private EnvHandler() {
    }

    public static JSONObject collect(AgentRuntime runtime) throws JSONException, PackageManager.NameNotFoundException {
        Context ctx = runtime.getAppContext();
        String pkg = runtime.getPackageName();
        PackageManager pm = ctx.getPackageManager();
        PackageInfo pkgInfo = pm.getPackageInfo(
                pkg,
                PackageManager.GET_PERMISSIONS | PackageManager.GET_PROVIDERS
        );
        ApplicationInfo appInfo = pkgInfo.applicationInfo;

        JSONObject data = new JSONObject();
        data.put("package_name", pkg);
        data.put("uid", Process.myUid());
        data.put("pid", Process.myPid());
        data.put("epoch", runtime.getEpoch());
        data.put("socket_name", runtime.getSocketName());

        String statusText = JsonUtil.readSmallFile("/proc/self/status", 16384);
        data.put("ppid", parseStatusInt(statusText, "PPid:"));
        data.put("gids", parseGroups(statusText));
        data.put("seccomp", parseStatusValue(statusText, "Seccomp:"));
        data.put("cap_eff", parseStatusValue(statusText, "CapEff:"));

        String cmdline = JsonUtil.cleanProcString(JsonUtil.readSmallFile("/proc/self/cmdline", 1024));
        data.put("process_name", cmdline != null ? cmdline : pkg);

        String selinux = JsonUtil.cleanProcString(JsonUtil.readSmallFile("/proc/self/attr/current", 1024));
        data.put("selinux_context", selinux != null ? selinux : "unavailable");

        data.put("version_code", pkgInfo.getLongVersionCode());
        data.put("version_name", pkgInfo.versionName != null ? pkgInfo.versionName : JSONObject.NULL);
        if (appInfo != null) {
            data.put("target_sdk", appInfo.targetSdkVersion);
            data.put("min_sdk", appInfo.minSdkVersion);
            data.put("debuggable", (appInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
            data.put("data_dir", appInfo.dataDir);
            data.put("code_path", appInfo.sourceDir);
        }

        File filesDir = ctx.getFilesDir();
        File cacheDir = ctx.getCacheDir();
        data.put("files_dir", filesDir != null ? filesDir.getAbsolutePath() : JSONObject.NULL);
        data.put("cache_dir", cacheDir != null ? cacheDir.getAbsolutePath() : JSONObject.NULL);

        JSONArray reqPerms = new JSONArray();
        JSONArray grantedPerms = new JSONArray();
        if (pkgInfo.requestedPermissions != null) {
            for (int i = 0; i < pkgInfo.requestedPermissions.length; i++) {
                String perm = pkgInfo.requestedPermissions[i];
                reqPerms.put(perm);
                boolean granted = ctx.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
                if (!granted && pkgInfo.requestedPermissionsFlags != null
                        && i < pkgInfo.requestedPermissionsFlags.length) {
                    granted = (pkgInfo.requestedPermissionsFlags[i]
                            & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                }
                if (granted) {
                    grantedPerms.put(perm);
                }
            }
        }
        data.put("requested_permissions", reqPerms);
        data.put("granted_permissions", grantedPerms);

        JSONObject specialEff = new JSONObject();
        try {
            specialEff.put("android.permission.SYSTEM_ALERT_WINDOW", Settings.canDrawOverlays(ctx));
        } catch (Throwable ignored) {
        }
        try {
            specialEff.put("android.permission.WRITE_SETTINGS", Settings.System.canWrite(ctx));
        } catch (Throwable ignored) {
        }
        try {
            specialEff.put("android.permission.MANAGE_EXTERNAL_STORAGE",
                    Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager());
        } catch (Throwable ignored) {
        }
        try {
            specialEff.put("android.permission.REQUEST_INSTALL_PACKAGES", pm.canRequestPackageInstalls());
        } catch (Throwable ignored) {
        }
        data.put("special_permissions_effective", specialEff);

        JSONArray authorities = new JSONArray();
        if (pkgInfo.providers != null) {
            for (ProviderInfo p : pkgInfo.providers) {
                if (p.authority != null) {
                    authorities.put(p.authority);
                }
            }
        }
        data.put("declared_authorities", authorities);

        JSONArray persistedUris = new JSONArray();
        try {
            List<UriPermission> perms = ctx.getContentResolver().getPersistedUriPermissions();
            if (perms != null) {
                for (UriPermission perm : perms) {
                    if (perm == null || perm.getUri() == null) {
                        continue;
                    }
                    JSONObject item = new JSONObject();
                    item.put("uri", perm.getUri().toString());
                    item.put("read", perm.isReadPermission());
                    item.put("write", perm.isWritePermission());
                    item.put("persisted_time", perm.getPersistedTime());
                    persistedUris.put(item);
                }
            }
        } catch (Throwable ignored) {
        }
        data.put("persisted_uri_permissions", persistedUris);

        JSONObject device = new JSONObject();
        device.put("sdk_int", Build.VERSION.SDK_INT);
        device.put("release", Build.VERSION.RELEASE);
        device.put("codename", Build.VERSION.CODENAME);
        device.put("fingerprint", Build.FINGERPRINT);
        device.put("manufacturer", Build.MANUFACTURER);
        device.put("model", Build.MODEL);
        JSONArray abis = new JSONArray();
        if (Build.SUPPORTED_ABIS != null) {
            for (String abi : Build.SUPPORTED_ABIS) {
                abis.put(abi);
            }
        }
        device.put("abis", abis);
        data.put("device", device);
        return data;
    }

    private static String parseStatusValue(String statusText, String key) {
        if (statusText == null) {
            return null;
        }
        for (String line : statusText.split("\n")) {
            if (line.startsWith(key)) {
                return line.substring(key.length()).trim();
            }
        }
        return null;
    }

    private static int parseStatusInt(String statusText, String key) {
        String val = parseStatusValue(statusText, key);
        if (val == null || val.isEmpty()) {
            return -1;
        }
        try {
            return Integer.parseInt(val);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static JSONArray parseGroups(String statusText) {
        JSONArray arr = new JSONArray();
        String val = parseStatusValue(statusText, "Groups:");
        if (val == null || val.isEmpty()) {
            return arr;
        }
        for (String tok : val.split("\\s+")) {
            if (!tok.isEmpty()) {
                try {
                    arr.put(Integer.parseInt(tok));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return arr;
    }
}
