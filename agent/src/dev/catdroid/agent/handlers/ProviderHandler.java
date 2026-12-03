package dev.catdroid.agent.handlers;

import android.content.ContentProviderClient;
import android.content.pm.PackageManager;
import android.content.pm.PathPermission;
import android.content.pm.ProviderInfo;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.DeadObjectException;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.util.Base64;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * ContentProvider operations executed through an unstable client so that a dying target provider
 * surfaces as {@code target_died} instead of crashing the agent.
 */
public final class ProviderHandler {

    public static final int DEFAULT_QUERY_LIMIT = 50;
    public static final int MAX_QUERY_LIMIT = 1000;
    public static final int DEFAULT_READ_BYTES = 65536;
    public static final int MAX_READ_BYTES = 4 * 1024 * 1024;

    private static final int ACCESS_READ = 1;
    private static final int ACCESS_WRITE = 2;
    private static final int ACCESS_BOTH = 3;

    private ProviderHandler() {
    }

    public static Outcome query(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        String[] projection = readStringArray(params, "projection");
        String selection = params.has("selection") ? params.optString("selection", "") : null;
        String[] selectionArgs = readStringArray(params, "selection_args");
        String sortOrder = params.has("sort_order") ? params.optString("sort_order", "") : null;
        int limit = Math.max(1, Math.min(params.optInt("limit", DEFAULT_QUERY_LIMIT), MAX_QUERY_LIMIT));

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        ContentProviderClient client = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                return acquireFailedOutcome(runtime.getAppContext(), uri, ACCESS_READ, data);
            }
            Cursor cursor = client.query(uri, projection, selection, selectionArgs, sortOrder);
            if (cursor == null) {
                data.put("null_cursor", true);
                data.put("columns", new JSONArray());
                data.put("rows", new JSONArray());
                data.put("row_count", 0);
                data.put("truncated", false);
                return Outcome.allowed(data);
            }
            try {
                String[] columnNames = cursor.getColumnNames();
                JSONArray columns = new JSONArray();
                for (String col : columnNames) {
                    columns.put(col);
                }
                JSONArray rows = new JSONArray();
                int total = cursor.getCount();
                int rowCount = 0;
                while (cursor.moveToNext() && rowCount < limit) {
                    JSONObject row = new JSONObject();
                    for (int i = 0; i < columnNames.length; i++) {
                        row.put(columnNames[i], columnValue(cursor, i));
                    }
                    rows.put(row);
                    rowCount++;
                }
                boolean truncated = total > rowCount || (total < 0 && rowCount >= limit);
                data.put("null_cursor", false);
                data.put("columns", columns);
                data.put("rows", rows);
                data.put("row_count", rowCount);
                data.put("total_rows", total >= 0 ? total : JSONObject.NULL);
                data.put("limit", limit);
                data.put("truncated", truncated);
                return Outcome.allowed(data);
            } finally {
                cursor.close();
            }
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            closeQuietly(client);
        }
    }

    public static Outcome insert(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        JSONObject valuesSpec = params.optJSONObject("values");
        if (valuesSpec == null) {
            throw new IllegalArgumentException("Missing required 'values' object");
        }
        ContentValues values = TypedValueCodec.buildContentValues(
                valuesSpec, runtime.getAppContext(), runtime.getHandleRegistry());

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        data.put("values_keys", new JSONArray(values.keySet()));
        ContentProviderClient client = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                return acquireFailedOutcome(runtime.getAppContext(), uri, ACCESS_WRITE, data);
            }
            Uri inserted = client.insert(uri, values);
            data.put("inserted", inserted != null);
            data.put("result_uri", inserted != null ? inserted.toString() : JSONObject.NULL);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            closeQuietly(client);
        }
    }

    public static Outcome update(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        JSONObject valuesSpec = params.optJSONObject("values");
        if (valuesSpec == null) {
            throw new IllegalArgumentException("Missing required 'values' object");
        }
        ContentValues values = TypedValueCodec.buildContentValues(
                valuesSpec, runtime.getAppContext(), runtime.getHandleRegistry());
        String selection = params.has("selection") ? params.optString("selection", "") : null;
        String[] selectionArgs = readStringArray(params, "selection_args");

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        ContentProviderClient client = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                return acquireFailedOutcome(runtime.getAppContext(), uri, ACCESS_WRITE, data);
            }
            int count = client.update(uri, values, selection, selectionArgs);
            data.put("updated_rows", count);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            closeQuietly(client);
        }
    }

    public static Outcome delete(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        String selection = params.has("selection") ? params.optString("selection", "") : null;
        String[] selectionArgs = readStringArray(params, "selection_args");

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        ContentProviderClient client = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                return acquireFailedOutcome(runtime.getAppContext(), uri, ACCESS_WRITE, data);
            }
            int count = client.delete(uri, selection, selectionArgs);
            data.put("deleted_rows", count);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            closeQuietly(client);
        }
    }

    public static Outcome call(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUriOrAuthority(params);
        String method = params.optString("method", "").trim();
        if (method.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'method' parameter");
        }
        String arg = (params.has("arg") && !params.isNull("arg")) ? params.optString("arg", "") : null;
        Bundle extras = null;
        JSONObject extrasSpec = params.optJSONObject("extras");
        if (extrasSpec != null) {
            extras = TypedValueCodec.buildBundle(runtime.getAppContext(),
                    runtime.getHandleRegistry(), extrasSpec);
        }
        boolean hasExplicitFlag = params.has("uri_extra") && !params.isNull("uri_extra");
        boolean injectUri = hasExplicitFlag ? params.optBoolean("uri_extra", false) : hasNonTrivialPath(uri);
        boolean injectedUriExtra = false;
        if (injectUri && (extras == null || !extras.containsKey("uri"))) {
            if (extras == null) {
                extras = new Bundle();
            }
            extras.putParcelable("uri", uri);
            injectedUriExtra = true;
        }

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        data.put("method", method);
        if (injectedUriExtra) {
            data.put("injected_uri_extra", true);
        }
        ContentProviderClient client = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                return acquireFailedOutcome(runtime.getAppContext(), uri, ACCESS_BOTH, data);
            }
            Bundle result = client.call(method, arg, extras);
            data.put("result", result != null ? TypedValueCodec.serializeBundle(result) : JSONObject.NULL);
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            closeQuietly(client);
        }
    }

    public static Outcome read(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        String mode = params.optString("mode", "r");
        int maxBytes = Math.max(1, Math.min(params.optInt("max_bytes", DEFAULT_READ_BYTES), MAX_READ_BYTES));

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        data.put("mode", mode);
        ContentProviderClient client = null;
        ParcelFileDescriptor pfd = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                int accessMode = mode.contains("w") ? ACCESS_BOTH : ACCESS_READ;
                return acquireFailedOutcome(runtime.getAppContext(), uri, accessMode, data);
            }
            try {
                data.put("mime_type", client.getType(uri) != null
                        ? client.getType(uri) : JSONObject.NULL);
            } catch (Throwable ignored) {
                data.put("mime_type", JSONObject.NULL);
            }
            pfd = client.openFile(uri, mode);
            if (pfd == null) {
                data.put("readable", false);
                return new Outcome("not_found", data,
                        JsonUtil.simpleError("ERR_OPEN_NULL", "openFile returned null"));
            }
            InputStream in = new FileInputStream(pfd.getFileDescriptor());
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int remaining = maxBytes;
                while (remaining > 0) {
                    int n = in.read(buf, 0, Math.min(buf.length, remaining));
                    if (n <= 0) {
                        break;
                    }
                    bos.write(buf, 0, n);
                    remaining -= n;
                }
                boolean truncated = remaining == 0 && in.read() != -1;
                byte[] bytes = bos.toByteArray();
                data.put("readable", true);
                data.put("bytes_read", bytes.length);
                data.put("truncated", truncated);
                data.put("sha256", TypedValueCodec.sha256Hex(bytes));
                data.put("text_preview", TypedValueCodec.toSafePreview(bytes));
                data.put("data_b64", Base64.encodeToString(bytes, Base64.NO_WRAP));
                return Outcome.allowed(data);
            } finally {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (FileNotFoundException e) {
            return new Outcome("not_found", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            if (t instanceof UnsupportedOperationException && TypedValueCodec.safeIsTreeUri(uri)) {
                data.put("is_tree_uri", true);
                data.put("hint",
                        "Tree URIs represent directories; list children via "
                                + "DocumentsContract.buildChildDocumentsUriUsingTree or activity start --auto-read-uri");
            }
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Throwable ignored) {
                }
            }
            closeQuietly(client);
        }
    }

    public static Outcome write(AgentRuntime runtime, JSONObject params) throws JSONException {
        Uri uri = requireUri(params);
        String mode = params.optString("mode", "w");
        byte[] payload;
        if (params.has("data_b64")) {
            payload = Base64.decode(params.optString("data_b64", ""), Base64.DEFAULT);
        } else {
            payload = params.optString("text", "").getBytes(StandardCharsets.UTF_8);
        }

        JSONObject data = new JSONObject();
        data.put("uri", uri.toString());
        data.put("mode", mode);
        ContentProviderClient client = null;
        ParcelFileDescriptor pfd = null;
        try {
            client = acquire(runtime.getAppContext(), uri);
            if (client == null) {
                int accessMode = mode.contains("r") ? ACCESS_BOTH : ACCESS_WRITE;
                return acquireFailedOutcome(runtime.getAppContext(), uri, accessMode, data);
            }
            pfd = client.openFile(uri, mode);
            if (pfd == null) {
                data.put("writable", false);
                return new Outcome("not_found", data,
                        JsonUtil.simpleError("ERR_OPEN_NULL", "openFile returned null"));
            }
            FileOutputStream out = new FileOutputStream(pfd.getFileDescriptor());
            try {
                out.write(payload);
                out.flush();
            } finally {
                try {
                    out.close();
                } catch (Throwable ignored) {
                }
            }
            data.put("writable", true);
            data.put("bytes_written", payload.length);
            data.put("sha256", TypedValueCodec.sha256Hex(payload));
            return Outcome.allowed(data);
        } catch (SecurityException e) {
            return new Outcome("denied", data, JsonUtil.errorObject(e));
        } catch (DeadObjectException e) {
            return new Outcome("target_died", data, JsonUtil.errorObject(e));
        } catch (FileNotFoundException e) {
            return new Outcome("not_found", data, JsonUtil.errorObject(e));
        } catch (RemoteException e) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            return new Outcome("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Throwable ignored) {
                }
            }
            closeQuietly(client);
        }
    }

    // ------------------------------------------------------------------

    private static Outcome acquireFailedOutcome(Context ctx, Uri uri, int accessMode, JSONObject data) {
        String authority = uri != null ? uri.getAuthority() : null;
        if (authority != null) {
            int at = authority.indexOf('@');
            if (at >= 0) {
                authority = authority.substring(at + 1);
            }
        }
        if (authority == null || authority.isEmpty()) {
            try {
                data.put("provider_resolved", false);
            } catch (JSONException ignored) {
            }
            return new Outcome("not_found", data,
                    JsonUtil.simpleError("ERR_NO_PROVIDER", "No provider for " + uri));
        }

        PackageManager pm = ctx.getPackageManager();
        ProviderInfo info = pm.resolveContentProvider(authority, 0);
        if (info == null) {
            try {
                data.put("provider_resolved", false);
                data.put("authority", authority);
            } catch (JSONException ignored) {
            }
            return new Outcome("not_found", data,
                    JsonUtil.simpleError("ERR_NO_PROVIDER",
                            "No visible provider for " + uri + " (authority " + authority + ")"));
        }

        boolean enabled = info.enabled
                && (info.applicationInfo == null || info.applicationInfo.enabled);
        JSONObject permChecks = buildPermissionChecks(ctx, info, uri);
        try {
            data.put("provider_resolved", true);
            data.put("authority", authority);
            data.put("provider_package", info.packageName);
            data.put("provider_exported", info.exported);
            data.put("provider_enabled", enabled);
            data.put("grant_uri_permissions", info.grantUriPermissions);
            if (info.readPermission != null) {
                data.put("read_permission", info.readPermission);
            }
            if (info.writePermission != null) {
                data.put("write_permission", info.writePermission);
            }
            if (permChecks.length() > 0) {
                data.put("permission_checks", permChecks);
            }
        } catch (JSONException ignored) {
        }

        if (!enabled) {
            return new Outcome("not_found", data,
                    JsonUtil.simpleError("ERR_PROVIDER_DISABLED",
                            "Provider " + authority + " (" + info.packageName + ") is disabled"));
        }

        String callerPkg = ctx.getPackageName();
        if (!info.exported && !callerPkg.equals(info.packageName)) {
            return new Outcome("denied", data,
                    JsonUtil.simpleError("ERR_PROVIDER_NOT_EXPORTED",
                            "Provider " + authority + " (" + info.packageName + ") is not exported"));
        }

        String missingPerm = firstMissingPermission(ctx, info, uri, accessMode);
        if (missingPerm != null) {
            try {
                data.put("missing_permission", missingPerm);
            } catch (JSONException ignored) {
            }
            JSONObject err = JsonUtil.simpleError("ERR_PROVIDER_PERMISSION",
                    "Provider " + authority + " requires " + missingPerm);
            try {
                err.put("missing_permission", missingPerm);
            } catch (JSONException ignored) {
            }
            return new Outcome("denied", data, err);
        }

        return new Outcome("denied", data,
                JsonUtil.simpleError("ERR_PROVIDER_ACCESS_DENIED",
                        "Access denied acquiring provider " + authority
                                + " (" + info.packageName + ", exported=" + info.exported + ")"));
    }

    private static JSONObject buildPermissionChecks(Context ctx, ProviderInfo info, Uri uri) {
        JSONObject checks = new JSONObject();
        try {
            if (info.readPermission != null && !info.readPermission.isEmpty()) {
                JSONObject item = new JSONObject();
                item.put("permission", info.readPermission);
                item.put("granted", ctx.checkSelfPermission(info.readPermission) == PackageManager.PERMISSION_GRANTED);
                checks.put("read_permission", item);
            }
            if (info.writePermission != null && !info.writePermission.isEmpty()) {
                JSONObject item = new JSONObject();
                item.put("permission", info.writePermission);
                item.put("granted", ctx.checkSelfPermission(info.writePermission) == PackageManager.PERMISSION_GRANTED);
                checks.put("write_permission", item);
            }
            PathPermission[] pathPerms = info.pathPermissions;
            String path = uri != null ? uri.getPath() : null;
            if (pathPerms != null && path != null) {
                JSONArray matched = new JSONArray();
                for (PathPermission pp : pathPerms) {
                    if (pp == null || !pp.match(path)) {
                        continue;
                    }
                    JSONObject entry = new JSONObject();
                    entry.put("path", pp.getPath());
                    String rp = pp.getReadPermission();
                    if (rp != null && !rp.isEmpty()) {
                        entry.put("read_permission", rp);
                        entry.put("read_granted", ctx.checkSelfPermission(rp) == PackageManager.PERMISSION_GRANTED);
                    }
                    String wp = pp.getWritePermission();
                    if (wp != null && !wp.isEmpty()) {
                        entry.put("write_permission", wp);
                        entry.put("write_granted", ctx.checkSelfPermission(wp) == PackageManager.PERMISSION_GRANTED);
                    }
                    matched.put(entry);
                }
                if (matched.length() > 0) {
                    checks.put("matching_path_permissions", matched);
                }
            }
        } catch (JSONException ignored) {
        }
        return checks;
    }

    private static String firstMissingPermission(Context ctx, ProviderInfo info, Uri uri, int accessMode) {
        if (accessMode == ACCESS_WRITE) {
            String p = missingWritePermission(ctx, info, uri);
            return p != null ? p : missingReadPermission(ctx, info, uri);
        }
        if (accessMode == ACCESS_READ) {
            String p = missingReadPermission(ctx, info, uri);
            return p != null ? p : missingWritePermission(ctx, info, uri);
        }
        String p = missingReadPermission(ctx, info, uri);
        return p != null ? p : missingWritePermission(ctx, info, uri);
    }

    private static String missingReadPermission(Context ctx, ProviderInfo info, Uri uri) {
        if (info.readPermission != null && !info.readPermission.isEmpty()
                && ctx.checkSelfPermission(info.readPermission) != PackageManager.PERMISSION_GRANTED) {
            return info.readPermission;
        }
        PathPermission[] pathPerms = info.pathPermissions;
        String path = uri != null ? uri.getPath() : null;
        if (pathPerms != null && path != null) {
            for (PathPermission pp : pathPerms) {
                if (pp != null && pp.match(path)) {
                    String rp = pp.getReadPermission();
                    if (rp != null && !rp.isEmpty()
                            && ctx.checkSelfPermission(rp) != PackageManager.PERMISSION_GRANTED) {
                        return rp;
                    }
                }
            }
        }
        return null;
    }

    private static String missingWritePermission(Context ctx, ProviderInfo info, Uri uri) {
        if (info.writePermission != null && !info.writePermission.isEmpty()
                && ctx.checkSelfPermission(info.writePermission) != PackageManager.PERMISSION_GRANTED) {
            return info.writePermission;
        }
        PathPermission[] pathPerms = info.pathPermissions;
        String path = uri != null ? uri.getPath() : null;
        if (pathPerms != null && path != null) {
            for (PathPermission pp : pathPerms) {
                if (pp != null && pp.match(path)) {
                    String wp = pp.getWritePermission();
                    if (wp != null && !wp.isEmpty()
                            && ctx.checkSelfPermission(wp) != PackageManager.PERMISSION_GRANTED) {
                        return wp;
                    }
                }
            }
        }
        return null;
    }

    private static boolean hasNonTrivialPath(Uri uri) {
        if (uri == null) {
            return false;
        }
        String path = uri.getPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            return true;
        }
        String query = uri.getQuery();
        return query != null && !query.isEmpty();
    }

    private static ContentProviderClient acquire(Context ctx, Uri uri) {
        ContentResolver resolver = ctx.getContentResolver();
        return resolver.acquireUnstableContentProviderClient(uri);
    }

    private static Uri requireUri(JSONObject params) {
        String raw = params.optString("uri", "").trim();
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'uri' parameter");
        }
        Uri uri = Uri.parse(raw);
        if (uri.getScheme() == null) {
            throw new IllegalArgumentException("Provider uri requires a scheme: " + raw);
        }
        return uri;
    }

    private static Uri requireUriOrAuthority(JSONObject params) {
        String raw = params.optString("uri", "").trim();
        if (!raw.isEmpty()) {
            // A bare authority (no "://") is a common shorthand; without the scheme Uri.parse()
            // treats the authority as a path segment and hasNonTrivialPath() reports a false
            // positive, so normalize it to content://authority here.
            if (!raw.contains("://")) {
                raw = "content://" + raw;
            }
            return Uri.parse(raw);
        }
        String authority = params.optString("authority", "").trim();
        if (authority.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'uri' or 'authority' parameter");
        }
        String path = params.optString("path", "");
        return Uri.parse("content://" + authority + (path.startsWith("/") || path.isEmpty() ? path : "/" + path));
    }

    private static String[] readStringArray(JSONObject params, String key) {
        JSONArray arr = params.optJSONArray(key);
        if (arr == null) {
            String single = params.optString(key, "");
            return single.isEmpty() ? null : new String[]{single};
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            out.add(arr.optString(i, ""));
        }
        return out.toArray(new String[0]);
    }

    private static Object columnValue(Cursor cursor, int index) throws JSONException {
        switch (cursor.getType(index)) {
            case Cursor.FIELD_TYPE_NULL:
                return JSONObject.NULL;
            case Cursor.FIELD_TYPE_INTEGER:
                return cursor.getLong(index);
            case Cursor.FIELD_TYPE_FLOAT:
                return cursor.getDouble(index);
            case Cursor.FIELD_TYPE_STRING:
                return cursor.getString(index);
            case Cursor.FIELD_TYPE_BLOB:
                JSONObject blob = new JSONObject();
                blob.put("t", "b64");
                blob.put("v", Base64.encodeToString(cursor.getBlob(index), Base64.NO_WRAP));
                return blob;
            default:
                return cursor.getString(index);
        }
    }

    private static void closeQuietly(ContentProviderClient client) {
        if (client != null) {
            try {
                client.close();
            } catch (Throwable ignored) {
            }
        }
    }
}