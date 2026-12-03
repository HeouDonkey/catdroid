package dev.catdroid.agent.handlers;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.ComponentInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PathPermission;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.net.Uri;

import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Enumerates installed packages, component metadata, and intent resolution from the sandbox perspective.
 */
public final class VisHandler {

    public static final class OutcomeData {
        public final String outcome;
        public final JSONObject data;
        public final JSONObject error;

        public OutcomeData(String outcome, JSONObject data, JSONObject error) {
            this.outcome = outcome;
            this.data = data;
            this.error = error;
        }
    }

    private VisHandler() {
    }

    public static JSONObject listPackages(Context ctx, JSONObject params) throws JSONException {
        PackageManager pm = ctx.getPackageManager();
        String filter = params.optString("filter", "").toLowerCase(Locale.ROOT);
        boolean thirdPartyOnly = params.optBoolean("third_party_only", false);
        int limit = clamp(params.optInt("limit", 200), 1, 2000);

        List<PackageInfo> all = pm.getInstalledPackages(0);
        List<PackageInfo> matched = new ArrayList<>();
        for (PackageInfo pi : all) {
            if (pi.packageName == null) {
                continue;
            }
            if (!filter.isEmpty() && !pi.packageName.toLowerCase(Locale.ROOT).contains(filter)) {
                continue;
            }
            ApplicationInfo ai = pi.applicationInfo;
            boolean isSystem = ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            if (thirdPartyOnly && isSystem) {
                continue;
            }
            matched.add(pi);
        }

        Collections.sort(matched, Comparator.comparing(p -> p.packageName));

        JSONArray pkgs = new JSONArray();
        int count = Math.min(limit, matched.size());
        for (int i = 0; i < count; i++) {
            PackageInfo pi = matched.get(i);
            ApplicationInfo ai = pi.applicationInfo;
            JSONObject item = new JSONObject();
            item.put("package_name", pi.packageName);
            item.put("version_code", pi.getLongVersionCode());
            item.put("version_name", pi.versionName != null ? pi.versionName : JSONObject.NULL);
            if (ai != null) {
                item.put("uid", ai.uid);
                item.put("target_sdk", ai.targetSdkVersion);
                item.put("system", (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
                item.put("debuggable", (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
                item.put("enabled", ai.enabled);
            }
            pkgs.put(item);
        }

        JSONObject data = new JSONObject();
        data.put("total_visible", all.size());
        data.put("matched", matched.size());
        data.put("returned", count);
        data.put("truncated", matched.size() > limit);
        data.put("packages", pkgs);
        return data;
    }

    public static OutcomeData inspectPackage(Context ctx, JSONObject params) throws JSONException {
        String targetPkg = params.optString("package", "").trim();
        if (targetPkg.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'package' parameter");
        }
        PackageManager pm = ctx.getPackageManager();
        int flags = PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS
                | PackageManager.GET_PERMISSIONS
                | PackageManager.GET_META_DATA;
        PackageInfo pi;
        try {
            pi = pm.getPackageInfo(targetPkg, flags);
        } catch (PackageManager.NameNotFoundException e) {
            JSONObject data = new JSONObject();
            data.put("package_name", targetPkg);
            data.put("visible", false);
            return new OutcomeData("not_found", data, JsonUtil.errorObject(e));
        }

        JSONObject data = new JSONObject();
        data.put("package_name", pi.packageName);
        data.put("visible", true);
        data.put("version_code", pi.getLongVersionCode());
        data.put("version_name", pi.versionName != null ? pi.versionName : JSONObject.NULL);
        ApplicationInfo ai = pi.applicationInfo;
        if (ai != null) {
            data.put("uid", ai.uid);
            data.put("target_sdk", ai.targetSdkVersion);
            data.put("min_sdk", ai.minSdkVersion);
            data.put("system", (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
            data.put("debuggable", (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
            data.put("enabled", ai.enabled);
            data.put("process_name", ai.processName != null ? ai.processName : JSONObject.NULL);
        }

        data.put("activities", serializeActivities(pi.activities));
        data.put("services", serializeServices(pi.services));
        data.put("receivers", serializeActivities(pi.receivers));
        data.put("providers", serializeProviders(pi.providers));

        JSONArray reqPerms = new JSONArray();
        if (pi.requestedPermissions != null) {
            for (String p : pi.requestedPermissions) {
                reqPerms.put(p);
            }
        }
        data.put("requested_permissions", reqPerms);

        JSONArray declPerms = new JSONArray();
        if (pi.permissions != null) {
            for (PermissionInfo perm : pi.permissions) {
                JSONObject po = new JSONObject();
                po.put("name", perm.name);
                po.put("protection", perm.getProtection());
                po.put("protection_flags", perm.getProtectionFlags());
                declPerms.put(po);
            }
        }
        data.put("declared_permissions", declPerms);
        return new OutcomeData("allowed", data, null);
    }

    public static JSONObject resolveIntent(Context ctx, JSONObject params) throws JSONException {
        String kind = params.optString("kind", "activity").toLowerCase(Locale.ROOT);
        Intent intent = new Intent();

        String action = params.optString("action", "");
        if (!action.isEmpty()) {
            intent.setAction(action);
        }
        String dataUri = params.optString("data_uri", "");
        String mimeType = params.optString("mime_type", "");
        if (!dataUri.isEmpty() && !mimeType.isEmpty()) {
            intent.setDataAndType(Uri.parse(dataUri), mimeType);
        } else if (!dataUri.isEmpty()) {
            intent.setData(Uri.parse(dataUri));
        } else if (!mimeType.isEmpty()) {
            intent.setType(mimeType);
        }

        JSONArray categories = params.optJSONArray("categories");
        if (categories != null) {
            for (int i = 0; i < categories.length(); i++) {
                String cat = categories.optString(i, "");
                if (!cat.isEmpty()) {
                    intent.addCategory(cat);
                }
            }
        }

        String targetPkg = params.optString("package", "");
        if (!targetPkg.isEmpty()) {
            intent.setPackage(targetPkg);
        }
        String comp = params.optString("component", "");
        if (!comp.isEmpty()) {
            ComponentName cn = ComponentName.unflattenFromString(comp);
            if (cn == null) {
                throw new IllegalArgumentException("Invalid component name: " + comp);
            }
            intent.setComponent(cn);
        }

        int pmFlags = params.optBoolean("match_default_only", false)
                ? PackageManager.MATCH_DEFAULT_ONLY
                : 0;
        PackageManager pm = ctx.getPackageManager();
        List<ResolveInfo> resolved;
        switch (kind) {
            case "activity":
                resolved = pm.queryIntentActivities(intent, pmFlags);
                break;
            case "service":
                resolved = pm.queryIntentServices(intent, pmFlags);
                break;
            case "receiver":
            case "broadcast":
                resolved = pm.queryBroadcastReceivers(intent, pmFlags);
                break;
            case "provider":
                resolved = pm.queryIntentContentProviders(intent, pmFlags);
                break;
            default:
                throw new IllegalArgumentException("Unsupported resolve kind: " + kind);
        }

        JSONArray matches = new JSONArray();
        if (resolved != null) {
            for (ResolveInfo ri : resolved) {
                JSONObject item = new JSONObject();
                item.put("priority", ri.priority);
                item.put("is_default", ri.isDefault);
                if (ri.activityInfo != null) {
                    putComponentBase(item, ri.activityInfo);
                    item.put("permission", nonNull(ri.activityInfo.permission));
                    item.put("launch_mode", ri.activityInfo.launchMode);
                } else if (ri.serviceInfo != null) {
                    putComponentBase(item, ri.serviceInfo);
                    item.put("permission", nonNull(ri.serviceInfo.permission));
                } else if (ri.providerInfo != null) {
                    putComponentBase(item, ri.providerInfo);
                    item.put("authority", nonNull(ri.providerInfo.authority));
                    item.put("read_permission", nonNull(ri.providerInfo.readPermission));
                    item.put("write_permission", nonNull(ri.providerInfo.writePermission));
                    item.put("grant_uri_permissions", ri.providerInfo.grantUriPermissions);
                }
                matches.put(item);
            }
        }

        JSONObject data = new JSONObject();
        data.put("kind", kind);
        data.put("count", matches.length());
        data.put("matches", matches);
        if ("activity".equals(kind)) {
            ResolveInfo def = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            if (def != null && def.activityInfo != null) {
                ComponentName defCn = new ComponentName(def.activityInfo.packageName, def.activityInfo.name);
                data.put("default_component", defCn.flattenToString());
            } else {
                data.put("default_component", JSONObject.NULL);
            }
            if (comp.isEmpty()) {
                data.put("resolution_note",
                        "PackageManager resolution reflects static IntentFilter matching; OEM frameworks "
                                + "(e.g. HyperOS/MIUI/ColorOS) may still rewrite or redirect implicit intents "
                                + "at runtime — verify the actual foreground activity with activity start --observe.");
            }
        }
        return data;
    }

    private static JSONArray serializeActivities(ActivityInfo[] items) throws JSONException {
        JSONArray arr = new JSONArray();
        if (items == null) {
            return arr;
        }
        for (ActivityInfo info : items) {
            JSONObject obj = new JSONObject();
            putComponentBase(obj, info);
            obj.put("permission", nonNull(info.permission));
            obj.put("task_affinity", nonNull(info.taskAffinity));
            obj.put("launch_mode", info.launchMode);
            arr.put(obj);
        }
        return arr;
    }

    private static JSONArray serializeServices(ServiceInfo[] items) throws JSONException {
        JSONArray arr = new JSONArray();
        if (items == null) {
            return arr;
        }
        for (ServiceInfo info : items) {
            JSONObject obj = new JSONObject();
            putComponentBase(obj, info);
            obj.put("permission", nonNull(info.permission));
            arr.put(obj);
        }
        return arr;
    }

    private static JSONArray serializeProviders(ProviderInfo[] items) throws JSONException {
        JSONArray arr = new JSONArray();
        if (items == null) {
            return arr;
        }
        for (ProviderInfo info : items) {
            JSONObject obj = new JSONObject();
            putComponentBase(obj, info);
            obj.put("authority", nonNull(info.authority));
            obj.put("read_permission", nonNull(info.readPermission));
            obj.put("write_permission", nonNull(info.writePermission));
            obj.put("grant_uri_permissions", info.grantUriPermissions);
            JSONArray pathPerms = new JSONArray();
            if (info.pathPermissions != null) {
                for (PathPermission pp : info.pathPermissions) {
                    JSONObject ppo = new JSONObject();
                    ppo.put("path", pp.getPath());
                    ppo.put("type", pp.getType());
                    ppo.put("read_permission", nonNull(pp.getReadPermission()));
                    ppo.put("write_permission", nonNull(pp.getWritePermission()));
                    pathPerms.put(ppo);
                }
            }
            obj.put("path_permissions", pathPerms);
            arr.put(obj);
        }
        return arr;
    }

    private static void putComponentBase(JSONObject obj, ComponentInfo info) throws JSONException {
        obj.put("package_name", info.packageName);
        obj.put("name", info.name);
        obj.put("exported", info.exported);
        obj.put("enabled", info.enabled);
        obj.put("process_name", nonNull(info.processName));
    }

    private static Object nonNull(String s) {
        return s != null ? s : JSONObject.NULL;
    }

    private static int clamp(int val, int min, int max) {
        return Math.max(min, Math.min(max, val));
    }
}
