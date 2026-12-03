package dev.catdroid.agent.sink;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.util.List;

/**
 * Bait ContentProvider: records every caller in the {@link SinkStore} ring buffer and serves the
 * currently configured provider route (cursor rows, MIME type, pipe-backed file payload, call
 * reply Bundle).
 */
public final class ProbeProvider extends ContentProvider {

    public static final String TAG_COMPONENT = "dev.catdroid.agent.sink.ProbeProvider";
    public static final int MAX_WRITE_CAPTURE = 65536;

    private AgentRuntime runtime;
    private SinkStore store;

    private void ensure() {
        if (runtime == null) {
            Context ctx = getContext();
            runtime = AgentRuntime.ensureStarted(ctx);
            store = runtime.getSinkStore();
        }
    }

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx != null) {
            runtime = AgentRuntime.ensureStarted(ctx);
            store = runtime.getSinkStore();
        }
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs,
                        String sortOrder) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "query");
        SinkStore.setUri(event, uri);
        JSONObject args = new JSONObject();
        try {
            args.put("projection", projection != null ? new JSONArray(projection) : JSONObject.NULL);
            args.put("selection", selection != null ? selection : JSONObject.NULL);
            args.put("selection_args", selectionArgs != null
                    ? new JSONArray(selectionArgs) : JSONObject.NULL);
            args.put("sort_order", sortOrder != null ? sortOrder : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        store.flushEvents();

        SinkStore.ProviderRoute route = store.snapshotProviderRoute(uri);
        List<String> columns;
        if (projection != null && projection.length > 0) {
            columns = java.util.Arrays.asList(projection);
        } else if (route != null) {
            columns = route.columns;
        } else {
            columns = java.util.Arrays.asList("_id", "_display_name", "_size", "data");
        }

        MatrixCursor cursor = new MatrixCursor(columns.toArray(new String[0]));
        if (route != null) {
            for (JSONObject row : route.rows) {
                Object[] values = new Object[columns.size()];
                for (int i = 0; i < columns.size(); i++) {
                    values[i] = matrixValue(row.opt(columns.get(i)));
                }
                cursor.addRow(values);
            }
        }
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "getType");
        SinkStore.setUri(event, uri);
        store.flushEvents();
        SinkStore.ProviderRoute route = store.snapshotProviderRoute(uri);
        if (route != null && route.mimeType != null && !route.mimeType.isEmpty()) {
            return route.mimeType;
        }
        return "application/octet-stream";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "openFile");
        SinkStore.setUri(event, uri);
        JSONObject args = new JSONObject();
        try {
            args.put("mode", mode != null ? mode : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        store.flushEvents();

        SinkStore.ProviderRoute route = store.snapshotProviderRoute(uri);
        if (route == null) {
            throw new FileNotFoundException("catdroid bait: no route configured for " + uri);
        }
        try {
            ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
            final ParcelFileDescriptor readEnd = pipe[0];
            final ParcelFileDescriptor writeEnd = pipe[1];
            if (route.delayMs > 0) {
                try {
                    Thread.sleep(route.delayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (mode != null && mode.contains("w")) {
                startReadCapture(readEnd, event);
                return writeEnd;
            }
            startWrite(writeEnd, route.payload);
            return readEnd;
        } catch (java.io.IOException e) {
            throw new FileNotFoundException("catdroid bait pipe failed: " + e.getMessage());
        }
    }

    private void startWrite(final ParcelFileDescriptor writeEnd, final byte[] payload) {
        Thread worker = new Thread(() -> {
            try (ParcelFileDescriptor.AutoCloseOutputStream out =
                         new ParcelFileDescriptor.AutoCloseOutputStream(writeEnd)) {
                out.write(payload);
                out.flush();
            } catch (Throwable ignored) {
                try {
                    writeEnd.close();
                } catch (Throwable ignoredToo) {
                }
            }
        }, "catdroid-bait-pipe");
        worker.setDaemon(true);
        worker.start();
    }

    private void startReadCapture(final ParcelFileDescriptor readEnd, final JSONObject event) {
        Thread worker = new Thread(() -> {
            try (FileInputStream in = new FileInputStream(readEnd.getFileDescriptor())) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int total = 0;
                int n;
                while (total < MAX_WRITE_CAPTURE && (n = in.read(buf)) > 0) {
                    bos.write(buf, 0, n);
                    total += n;
                }
                byte[] captured = bos.toByteArray();
                JSONObject args = new JSONObject();
                args.put("bytes_written", captured.length);
                args.put("sha256", TypedValueCodec.sha256Hex(captured));
                args.put("text_preview", TypedValueCodec.toSafePreview(captured));
                SinkStore.setArgs(event, args);
                store.flushEvents();
            } catch (Throwable ignored) {
            } finally {
                try {
                    readEnd.close();
                } catch (Throwable ignored) {
                }
            }
        }, "catdroid-bait-write");
        worker.setDaemon(true);
        worker.start();
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "call");
        JSONObject args = new JSONObject();
        try {
            args.put("method", method != null ? method : JSONObject.NULL);
            args.put("arg", arg != null ? arg : JSONObject.NULL);
            args.put("extras", extras != null
                    ? TypedValueCodec.serializeBundle(extras) : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        @SuppressWarnings("deprecation")
        Object rawUri = extras != null ? extras.get("uri") : null;
        Uri uri = rawUri instanceof Uri
                ? (Uri) rawUri
                : safeUri(rawUri instanceof String ? (String) rawUri : null);
        SinkStore.setUri(event, uri);
        store.flushEvents();

        SinkStore.ProviderRoute route = uri != null
                ? store.resolveProviderRoute(uri)
                : store.resolveProviderRoute(Uri.parse("content://catdroid/"));
        Bundle reply = new Bundle();
        if (route != null) {
            try {
                reply = TypedValueCodec.buildBundle(getContext(), runtime.getHandleRegistry(),
                        route.callReply);
            } catch (Throwable t) {
                reply.putString("error", String.valueOf(t.getMessage()));
            }
        }
        return reply;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "insert");
        SinkStore.setUri(event, uri);
        JSONObject args = new JSONObject();
        try {
            args.put("values", values != null ? values.toString() : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        store.flushEvents();
        return Uri.withAppendedPath(uri, "1");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "delete");
        SinkStore.setUri(event, uri);
        JSONObject args = new JSONObject();
        try {
            args.put("selection", selection != null ? selection : JSONObject.NULL);
            args.put("selection_args", selectionArgs != null
                    ? new JSONArray(selectionArgs) : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        SinkStore.setArgs(event, args);
        store.flushEvents();
        return 1;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        ensure();
        JSONObject event = store.record(TAG_COMPONENT, "update");
        SinkStore.setUri(event, uri);
        JSONObject args = new JSONObject();
        try {
            args.put("values", values != null ? values.toString() : JSONObject.NULL);
            args.put("selection", selection != null ? selection : JSONObject.NULL);
            args.put("selection_args", selectionArgs != null
                    ? new JSONArray(selectionArgs) : JSONObject.NULL);
        } catch (JSONException ignored) {
        }
        int updated = store.applyProviderUpdate(uri, values, selection, selectionArgs, args);
        SinkStore.setArgs(event, args);
        store.flushEvents();
        return updated;
    }

    private static Uri safeUri(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return Uri.parse(raw);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object matrixValue(Object raw) {
        if (raw == null || raw == JSONObject.NULL) {
            return null;
        }
        if (raw instanceof JSONObject) {
            JSONObject obj = (JSONObject) raw;
            String type = obj.optString("t", "");
            Object val = obj.opt("v");
            try {
                switch (type) {
                    case "b64":
                        return android.util.Base64.decode(String.valueOf(val), android.util.Base64.DEFAULT);
                    case "i":
                    case "int":
                        return ((Number) val).intValue();
                    case "l":
                    case "long":
                        return ((Number) val).longValue();
                    case "z":
                    case "bool":
                        return Boolean.TRUE.equals(val) ? 1 : 0;
                    case "s":
                    case "string":
                        return String.valueOf(val);
                    default:
                        return obj.toString();
                }
            } catch (Throwable t) {
                return String.valueOf(val);
            }
        }
        if (raw instanceof Boolean) {
            return ((Boolean) raw) ? 1 : 0;
        }
        return raw;
    }
}