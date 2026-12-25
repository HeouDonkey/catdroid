package dev.catdroid.agent.util;

import android.content.ClipData;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.app.PendingIntent;
import android.os.Parcelable;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.util.Base64;

import dev.catdroid.agent.state.HandleRegistry;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * Decodes/encodes CatDroid typed JSON values used for Intent extras, Bundles, Messenger data,
 * PendingIntents, and ContentValues.
 *
 * <p>Decoding accepts both typed envelopes <code>{"t":"s","v":"x"}</code> and plain JSON
 * scalars/arrays. Encoding keeps primitives plain and wraps only values that cannot be
 * represented in plain JSON (bytes, Uri, ComponentName, Bundle, Intent, Parcelable).</p>
 */
public final class TypedValueCodec {

    public static final int DEFAULT_MAX_URI_BYTES = 65536;
    public static final int MAX_URI_BYTES_CAP = 4 * 1024 * 1024;

    private TypedValueCodec() {
    }

    // ------------------------------------------------------------------
    // Decoding
    // ------------------------------------------------------------------

    public static Object decodeValue(Context ctx, HandleRegistry handles, Object raw) throws JSONException {
        if (raw == null || raw == JSONObject.NULL) {
            return null;
        }
        if (raw instanceof JSONObject) {
            JSONObject obj = (JSONObject) raw;
            if (obj.has("t")) {
                return decodeTyped(ctx, handles, obj);
            }
            return buildBundle(ctx, handles, obj);
        }
        if (raw instanceof JSONArray) {
            JSONArray arr = (JSONArray) raw;
            ArrayList<Object> out = new ArrayList<>(arr.length());
            for (int i = 0; i < arr.length(); i++) {
                out.add(decodeValue(ctx, handles, arr.opt(i)));
            }
            return out;
        }
        return raw;
    }

    public static Object decodeTyped(Context ctx, HandleRegistry handles, JSONObject obj) throws JSONException {
        String type = obj.optString("t", "").toLowerCase(Locale.ROOT);
        Object val = obj.opt("v");
        switch (type) {
            case "s":
            case "string":
                return val == null || val == JSONObject.NULL ? null : String.valueOf(val);
            case "i":
            case "int":
            case "integer":
                return toInt(val);
            case "l":
            case "long":
                return toLong(val);
            case "z":
            case "bool":
            case "boolean":
                return toBool(val);
            case "f":
            case "float":
                return (float) toDouble(val);
            case "d":
            case "double":
                return toDouble(val);
            case "b64":
            case "bytes":
                return Base64.decode(String.valueOf(val), Base64.DEFAULT);
            case "uri":
                return val == null || val == JSONObject.NULL ? null : Uri.parse(String.valueOf(val));
            case "comp":
            case "component":
                if (val == null || val == JSONObject.NULL) {
                    return null;
                }
                ComponentName cn = ComponentName.unflattenFromString(String.valueOf(val));
                if (cn == null) {
                    throw new IllegalArgumentException("Invalid component name: " + val);
                }
                return cn;
            case "ia":
                return toIntArray(val);
            case "la":
                return toLongArray(val);
            case "sa":
                return toStringArray(val);
            case "sal":
                return toStringList(val);
            case "ial":
                return toIntList(val);
            case "bundle":
                return buildBundle(ctx, handles, val instanceof JSONObject ? (JSONObject) val : new JSONObject());
            case "intent":
                return buildIntent(ctx, handles, val instanceof JSONObject ? (JSONObject) val : new JSONObject());
            case "binder":
                if (handles == null) {
                    throw new IllegalArgumentException("binder values require a live HandleRegistry");
                }
                return handles.resolveBinder(String.valueOf(val));
            case "pending_intent":
                return buildPendingIntent(ctx, handles, val instanceof JSONObject ? (JSONObject) val : new JSONObject());
            default:
                throw new IllegalArgumentException("Unsupported typed value: " + type);
        }
    }

    public static Intent buildIntent(Context ctx, HandleRegistry handles, JSONObject spec) throws JSONException {
        Intent intent = new Intent();
        if (spec == null) {
            return intent;
        }

        String action = spec.optString("action", "");
        if (!action.isEmpty()) {
            intent.setAction(action);
        }

        String dataUri = spec.optString("data_uri", "");
        String mimeType = spec.optString("mime_type", "");
        if (!dataUri.isEmpty() && !mimeType.isEmpty()) {
            intent.setDataAndType(Uri.parse(dataUri), mimeType);
        } else if (!dataUri.isEmpty()) {
            intent.setData(Uri.parse(dataUri));
        } else if (!mimeType.isEmpty()) {
            intent.setType(mimeType);
        }

        JSONArray categories = spec.optJSONArray("categories");
        if (categories != null) {
            for (int i = 0; i < categories.length(); i++) {
                String cat = categories.optString(i, "");
                if (!cat.isEmpty()) {
                    intent.addCategory(cat);
                }
            }
        }

        String targetPkg = spec.optString("package", "");
        if (!targetPkg.isEmpty()) {
            intent.setPackage(targetPkg);
        }

        String component = spec.optString("component", "");
        if (!component.isEmpty()) {
            ComponentName cn = ComponentName.unflattenFromString(component);
            if (cn == null) {
                throw new IllegalArgumentException("Invalid component name: " + component);
            }
            intent.setComponent(cn);
        }

        if (spec.has("flags")) {
            intent.setFlags(resolveIntentFlags(spec.opt("flags")));
        }

        JSONObject extras = spec.optJSONObject("extras");
        if (extras != null) {
            Bundle bundle = buildBundle(ctx, handles, extras);
            intent.putExtras(bundle);
        }

        JSONArray clipUris = spec.optJSONArray("clip_data_uris");
        if (clipUris != null && clipUris.length() > 0) {
            ClipData clip = null;
            for (int i = 0; i < clipUris.length(); i++) {
                String raw = clipUris.optString(i, "");
                if (raw.isEmpty()) {
                    continue;
                }
                Uri uri = Uri.parse(raw);
                if (clip == null) {
                    clip = ClipData.newRawUri(null, uri);
                } else {
                    clip.addItem(new ClipData.Item(uri));
                }
            }
            if (clip != null) {
                intent.setClipData(clip);
            }
        }

        JSONObject selector = spec.optJSONObject("selector");
        if (selector != null) {
            intent.setSelector(buildIntent(ctx, handles, selector));
        }
        return intent;
    }

    public static Bundle buildBundle(Context ctx, HandleRegistry handles, JSONObject spec) throws JSONException {
        Bundle bundle = new Bundle();
        if (spec == null) {
            return bundle;
        }
        Iterator<String> keys = spec.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            putBundleValue(bundle, key, decodeValue(ctx, handles, spec.opt(key)));
        }
        return bundle;
    }

    public static void putBundleValue(Bundle bundle, String key, Object value) {
        if (value == null) {
            bundle.putString(key, null);
        } else if (value instanceof String) {
            bundle.putString(key, (String) value);
        } else if (value instanceof Integer) {
            bundle.putInt(key, (Integer) value);
        } else if (value instanceof Long) {
            bundle.putLong(key, (Long) value);
        } else if (value instanceof Short) {
            bundle.putShort(key, (Short) value);
        } else if (value instanceof Byte) {
            bundle.putByte(key, (Byte) value);
        } else if (value instanceof Boolean) {
            bundle.putBoolean(key, (Boolean) value);
        } else if (value instanceof Float) {
            bundle.putFloat(key, (Float) value);
        } else if (value instanceof Double) {
            bundle.putDouble(key, (Double) value);
        } else if (value instanceof Character) {
            bundle.putChar(key, (Character) value);
        } else if (value instanceof byte[]) {
            bundle.putByteArray(key, (byte[]) value);
        } else if (value instanceof int[]) {
            bundle.putIntArray(key, (int[]) value);
        } else if (value instanceof long[]) {
            bundle.putLongArray(key, (long[]) value);
        } else if (value instanceof String[]) {
            bundle.putStringArray(key, (String[]) value);
        } else if (value instanceof ArrayList) {
            ArrayList<?> list = (ArrayList<?>) value;
            if (list.isEmpty() || list.get(0) instanceof String) {
                bundle.putStringArrayList(key, toStringList(list));
            } else if (list.get(0) instanceof Integer) {
                bundle.putIntegerArrayList(key, toIntList(list));
            } else {
                bundle.putSerializable(key, new ArrayList<>(list));
            }
        } else if (value instanceof Bundle) {
            bundle.putBundle(key, (Bundle) value);
        } else if (value instanceof IBinder) {
            bundle.putBinder(key, (IBinder) value);
        } else if (value instanceof Parcelable) {
            bundle.putParcelable(key, (Parcelable) value);
        } else {
            bundle.putString(key, String.valueOf(value));
        }
    }

    public static ContentValues buildContentValues(JSONObject map) throws JSONException {
        return buildContentValues(map, null, null);
    }

    public static ContentValues buildContentValues(JSONObject map, Context ctx, HandleRegistry handles)
            throws JSONException {
        ContentValues values = new ContentValues();
        if (map == null) {
            return values;
        }
        Iterator<String> keys = map.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            Object decoded = decodeValue(ctx, handles, map.opt(key));
            putContentValue(values, key, decoded);
        }
        return values;
    }

    private static void putContentValue(ContentValues values, String key, Object value) {
        if (value == null) {
            values.putNull(key);
        } else if (value instanceof String) {
            values.put(key, (String) value);
        } else if (value instanceof Integer) {
            values.put(key, (Integer) value);
        } else if (value instanceof Long) {
            values.put(key, (Long) value);
        } else if (value instanceof Short) {
            values.put(key, (Short) value);
        } else if (value instanceof Byte) {
            values.put(key, (Byte) value);
        } else if (value instanceof Boolean) {
            values.put(key, (Boolean) value);
        } else if (value instanceof Float) {
            values.put(key, (Float) value);
        } else if (value instanceof Double) {
            values.put(key, (Double) value);
        } else if (value instanceof byte[]) {
            values.put(key, (byte[]) value);
        } else {
            values.put(key, String.valueOf(value));
        }
    }

    // ------------------------------------------------------------------
    // Encoding
    // ------------------------------------------------------------------

    public static JSONObject serializeIntent(Intent intent, Context ctx, boolean autoReadUri, int maxUriBytes)
            throws JSONException {
        JSONObject out = new JSONObject();
        if (intent == null) {
            out.put("null", true);
            return out;
        }
        out.put("action", nonNull(intent.getAction()));
        Uri data = intent.getData();
        out.put("data_uri", data != null ? data.toString() : JSONObject.NULL);
        out.put("type", nonNull(intent.getType()));
        out.put("package", nonNull(intent.getPackage()));
        ComponentName cn = intent.getComponent();
        out.put("component", cn != null ? cn.flattenToString() : JSONObject.NULL);
        int flags = intent.getFlags();
        out.put("flags", flags);
        out.put("flag_names", flagNames(flags));

        JSONArray categories = new JSONArray();
        if (intent.getCategories() != null) {
            for (String cat : intent.getCategories()) {
                categories.put(cat);
            }
        }
        out.put("categories", categories);

        JSONObject extras = new JSONObject();
        Bundle bundle = null;
        try {
            bundle = intent.getExtras();
        } catch (Throwable ignored) {
            out.put("extras_error", "getExtras failed");
        }
        if (bundle != null) {
            extras = serializeBundle(bundle, ctx, null);
        }
        out.put("extras", extras);

        JSONArray clipUris = new JSONArray();
        ClipData clip = intent.getClipData();
        if (clip != null) {
            for (int i = 0; i < clip.getItemCount(); i++) {
                ClipData.Item item = clip.getItemAt(i);
                if (item.getUri() != null) {
                    clipUris.put(item.getUri().toString());
                }
            }
        }
        out.put("clip_data_uris", clipUris);

        Intent selector = intent.getSelector();
        if (selector != null) {
            out.put("selector", serializeIntent(selector, ctx, false, 0));
        }

        if (autoReadUri) {
            out.put("granted_uri_reads", readGrantedUris(ctx, intent, maxUriBytes));
        }
        return out;
    }

    public static JSONObject serializeBundle(Bundle bundle) throws JSONException {
        return serializeBundle(bundle, null, null);
    }

    public static JSONObject serializeBundle(Bundle bundle, Context ctx, HandleRegistry handles)
            throws JSONException {
        JSONObject out = new JSONObject();
        if (bundle == null) {
            return out;
        }
        for (String key : bundle.keySet()) {
            try {
                putSerializedValue(out, key, bundle.get(key), ctx, handles);
            } catch (Throwable t) {
                JSONObject err = new JSONObject();
                err.put("t", "unreadable");
                err.put("error", JsonUtil.errorObject(t));
                out.put(key, err);
            }
        }
        return out;
    }

    private static void putSerializedValue(JSONObject out, String key, Object value, Context ctx,
                                           HandleRegistry handles) throws JSONException {
        if (value == null) {
            out.put(key, JSONObject.NULL);
        } else if (value instanceof String || value instanceof Boolean || value instanceof Integer
                || value instanceof Long || value instanceof Float || value instanceof Double) {
            out.put(key, value);
        } else if (value instanceof Short) {
            out.put(key, ((Short) value).intValue());
        } else if (value instanceof Byte) {
            out.put(key, ((Byte) value).intValue());
        } else if (value instanceof Character) {
            out.put(key, String.valueOf(value));
        } else if (value instanceof byte[]) {
            JSONObject typed = new JSONObject();
            typed.put("t", "b64");
            typed.put("v", Base64.encodeToString((byte[]) value, Base64.NO_WRAP));
            out.put(key, typed);
        } else if (value instanceof Uri) {
            JSONObject typed = new JSONObject();
            typed.put("t", "uri");
            typed.put("v", value.toString());
            out.put(key, typed);
        } else if (value instanceof ComponentName) {
            JSONObject typed = new JSONObject();
            typed.put("t", "comp");
            typed.put("v", ((ComponentName) value).flattenToString());
            out.put(key, typed);
        } else if (value instanceof Bundle) {
            JSONObject typed = new JSONObject();
            typed.put("t", "bundle");
            typed.put("v", serializeBundle((Bundle) value, ctx, handles));
            out.put(key, typed);
        } else if (value instanceof Intent) {
            JSONObject typed = new JSONObject();
            typed.put("t", "intent");
            typed.put("v", serializeIntent((Intent) value, ctx, false, 0));
            out.put(key, typed);
        } else if (value instanceof int[]) {
            JSONObject typed = new JSONObject();
            typed.put("t", "ia");
            typed.put("v", intArrayToJson((int[]) value));
            out.put(key, typed);
        } else if (value instanceof long[]) {
            JSONObject typed = new JSONObject();
            typed.put("t", "la");
            typed.put("v", longArrayToJson((long[]) value));
            out.put(key, typed);
        } else if (value instanceof String[]) {
            JSONObject typed = new JSONObject();
            typed.put("t", "sa");
            typed.put("v", stringArrayToJson((String[]) value));
            out.put(key, typed);
        } else if (value instanceof ArrayList) {
            ArrayList<?> list = (ArrayList<?>) value;
            JSONArray arr = new JSONArray();
            for (Object item : list) {
                arr.put(item == null ? JSONObject.NULL : String.valueOf(item));
            }
            JSONObject typed = new JSONObject();
            typed.put("t", list.isEmpty() || list.get(0) instanceof String ? "sal" : "array");
            typed.put("v", arr);
            out.put(key, typed);
        } else if (value instanceof Parcelable) {
            JSONObject typed = new JSONObject();
            typed.put("t", "parcelable");
            typed.put("class", value.getClass().getName());
            typed.put("v", value instanceof PendingIntent
                    ? String.valueOf(((PendingIntent) value).getCreatorPackage())
                    : String.valueOf(value));
            out.put(key, typed);
        } else {
            JSONObject typed = new JSONObject();
            typed.put("t", "string");
            typed.put("class", value.getClass().getName());
            typed.put("v", String.valueOf(value));
            out.put(key, typed);
        }
    }

    // ------------------------------------------------------------------
    // Granted URI auto-read
    // ------------------------------------------------------------------

    public static final int MAX_TREE_CHILDREN = 50;

    public static List<Uri> collectContentUris(Intent intent) {
        LinkedHashSet<Uri> uris = new LinkedHashSet<>();
        if (intent == null) {
            return new ArrayList<>();
        }
        collectUri(uris, intent.getData());
        ClipData clip = null;
        try {
            clip = intent.getClipData();
        } catch (Throwable ignored) {
        }
        if (clip != null) {
            for (int i = 0; i < clip.getItemCount(); i++) {
                collectUri(uris, clip.getItemAt(i).getUri());
            }
        }
        try {
            Bundle extras = intent.getExtras();
            if (extras != null) {
                Object stream = extras.get(Intent.EXTRA_STREAM);
                if (stream instanceof Uri) {
                    collectUri(uris, (Uri) stream);
                } else if (stream instanceof ArrayList) {
                    for (Object item : (ArrayList<?>) stream) {
                        if (item instanceof Uri) {
                            collectUri(uris, (Uri) item);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return new ArrayList<>(uris);
    }

    private static JSONArray readGrantedUris(Context ctx, Intent intent, int maxUriBytes) throws JSONException {
        JSONArray out = new JSONArray();
        if (ctx == null || intent == null) {
            return out;
        }
        List<Uri> uris = collectContentUris(intent);
        int cap = clampMaxUriBytes(maxUriBytes);
        for (Uri uri : uris) {
            out.put(readOneUri(ctx, uri, cap));
        }
        return out;
    }

    private static void collectUri(LinkedHashSet<Uri> uris, Uri uri) {
        if (uri != null && "content".equals(uri.getScheme())) {
            uris.add(uri);
        }
    }

    /** {@link DocumentsContract#isTreeUri} throws on malformed URIs; never let that abort a read. */
    public static boolean safeIsTreeUri(Uri uri) {
        if (uri == null) {
            return false;
        }
        try {
            return DocumentsContract.isTreeUri(uri);
        } catch (Throwable t) {
            return false;
        }
    }

    /** {@link DocumentsContract#isDocumentUri} throws on malformed URIs; never let that abort a read. */
    public static boolean safeIsDocumentUri(Context ctx, Uri uri) {
        if (uri == null || ctx == null) {
            return false;
        }
        try {
            return DocumentsContract.isDocumentUri(ctx, uri);
        } catch (Throwable t) {
            return false;
        }
    }

    private static JSONObject readOneUri(Context ctx, Uri uri, int maxBytes) {
        JSONObject entry = new JSONObject();
        try {
            entry.put("uri", uri.toString());
            ContentResolver resolver = ctx.getContentResolver();
            boolean isTree = safeIsTreeUri(uri);
            boolean isDoc = safeIsDocumentUri(ctx, uri);

            if (isTree && !isDoc) {
                entry.put("uri_kind", "tree");
                entry.put("is_tree_uri", true);
                String treeDocId = null;
                try {
                    treeDocId = DocumentsContract.getTreeDocumentId(uri);
                } catch (Throwable t) {
                    entry.put("readable", false);
                    entry.put("listable", false);
                    entry.put("accessible", false);
                    entry.put("metadata", new JSONObject());
                    entry.put("error", JsonUtil.errorObject(t));
                    return entry;
                }
                Uri docUri = DocumentsContract.buildDocumentUriUsingTree(uri, treeDocId);
                Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(uri, treeDocId);
                entry.put("tree_document_id", treeDocId);
                entry.put("document_uri", docUri.toString());
                entry.put("children_uri", childrenUri.toString());
                entry.put("metadata", queryDocumentMetadata(resolver, docUri));
                listTreeChildren(resolver, uri, childrenUri, entry);
                return entry;
            }

            if (isDoc) {
                String docMime = queryDocumentMimeType(resolver, uri);
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(docMime)) {
                    entry.put("uri_kind", "directory");
                    entry.put("is_tree_uri", isTree);
                    entry.put("metadata", queryDocumentMetadata(resolver, uri));
                    if (isTree) {
                        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(
                                uri, DocumentsContract.getDocumentId(uri));
                        entry.put("children_uri", childrenUri.toString());
                        listTreeChildren(resolver, uri, childrenUri, entry);
                    } else {
                        entry.put("readable", false);
                        entry.put("listable", false);
                        entry.put("accessible", true);
                        entry.put("note", "Directory document URI is not openable as a byte stream");
                    }
                    return entry;
                }
            }

            entry.put("uri_kind", isDoc ? "document" : "content");
            entry.put("is_tree_uri", isTree);

            JSONObject metadata = new JSONObject();
            Cursor cursor = null;
            try {
                cursor = resolver.query(uri,
                        new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE},
                        null, null, null);
                if (cursor != null && cursor.moveToFirst()) {
                    int nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    int sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE);
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        metadata.put("display_name", cursor.getString(nameIdx));
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        metadata.put("size", cursor.getLong(sizeIdx));
                    }
                }
            } catch (Throwable t) {
                metadata.put("error", JsonUtil.errorObject(t));
            } finally {
                if (cursor != null) {
                    cursor.close();
                }
            }
            entry.put("metadata", metadata);

            InputStream in = null;
            try {
                in = resolver.openInputStream(uri);
                if (in == null) {
                    entry.put("readable", false);
                    entry.put("error", JsonUtil.simpleError("ERR_OPEN_NULL", "openInputStream returned null"));
                    return entry;
                }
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
                byte[] data = bos.toByteArray();
                entry.put("readable", true);
                entry.put("bytes_read", data.length);
                entry.put("truncated", truncated);
                entry.put("sha256", sha256Hex(data));
                entry.put("text_preview", toSafePreview(data));
                entry.put("data_b64", Base64.encodeToString(data, Base64.NO_WRAP));
            } catch (Throwable t) {
                entry.put("readable", false);
                entry.put("error", JsonUtil.errorObject(t));
                if (t instanceof UnsupportedOperationException) {
                    entry.put("non_streamable", true);
                }
            } finally {
                if (in != null) {
                    try {
                        in.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (JSONException ignored) {
        }
        return entry;
    }

    private static String queryDocumentMimeType(ContentResolver resolver, Uri docUri) {
        try {
            String type = resolver.getType(docUri);
            if (type != null && !type.isEmpty()) {
                return type;
            }
        } catch (Throwable ignored) {
        }
        Cursor cursor = null;
        try {
            cursor = resolver.query(
                    docUri,
                    new String[]{DocumentsContract.Document.COLUMN_MIME_TYPE},
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
                if (idx >= 0 && !cursor.isNull(idx)) {
                    return cursor.getString(idx);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (cursor != null) {
                cursor.close();
            }
        }
        return null;
    }

    private static JSONObject queryDocumentMetadata(ContentResolver resolver, Uri docUri) throws JSONException {
        JSONObject metadata = new JSONObject();
        Cursor cursor = null;
        try {
            cursor = resolver.query(
                    docUri,
                    new String[]{
                            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                            DocumentsContract.Document.COLUMN_MIME_TYPE,
                            DocumentsContract.Document.COLUMN_FLAGS,
                            DocumentsContract.Document.COLUMN_SIZE,
                    },
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
                int mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
                int flagsIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS);
                int sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                    metadata.put("display_name", cursor.getString(nameIdx));
                }
                if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) {
                    metadata.put("mime_type", cursor.getString(mimeIdx));
                }
                if (flagsIdx >= 0 && !cursor.isNull(flagsIdx)) {
                    metadata.put("flags", cursor.getInt(flagsIdx));
                }
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    metadata.put("size", cursor.getLong(sizeIdx));
                }
            }
        } catch (Throwable t) {
            metadata.put("error", JsonUtil.errorObject(t));
        } finally {
            if (cursor != null) {
                cursor.close();
            }
        }
        return metadata;
    }

    private static void listTreeChildren(
            ContentResolver resolver,
            Uri treeUri,
            Uri childrenUri,
            JSONObject entry
    ) throws JSONException {
        Cursor cursor = null;
        try {
            cursor = resolver.query(
                    childrenUri,
                    new String[]{
                            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                            DocumentsContract.Document.COLUMN_MIME_TYPE,
                            DocumentsContract.Document.COLUMN_SIZE,
                            DocumentsContract.Document.COLUMN_FLAGS,
                    },
                    null, null, null);
            if (cursor == null) {
                entry.put("readable", false);
                entry.put("listable", false);
                entry.put("accessible", false);
                entry.put("error", JsonUtil.simpleError("ERR_NULL_CURSOR", "Child query returned null cursor"));
                return;
            }
            JSONArray children = new JSONArray();
            int total = cursor.getCount();
            int idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
            int sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
            int flagsIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS);
            int count = 0;
            while (cursor.moveToNext() && count < MAX_TREE_CHILDREN) {
                JSONObject item = new JSONObject();
                String childId = (idIdx >= 0 && !cursor.isNull(idIdx)) ? cursor.getString(idIdx) : null;
                item.put("document_id", childId != null ? childId : JSONObject.NULL);
                item.put("display_name", (nameIdx >= 0 && !cursor.isNull(nameIdx))
                        ? cursor.getString(nameIdx) : JSONObject.NULL);
                item.put("mime_type", (mimeIdx >= 0 && !cursor.isNull(mimeIdx))
                        ? cursor.getString(mimeIdx) : JSONObject.NULL);
                item.put("size", (sizeIdx >= 0 && !cursor.isNull(sizeIdx))
                        ? cursor.getLong(sizeIdx) : JSONObject.NULL);
                item.put("flags", (flagsIdx >= 0 && !cursor.isNull(flagsIdx))
                        ? cursor.getInt(flagsIdx) : JSONObject.NULL);
                if (childId != null) {
                    item.put("document_uri", DocumentsContract.buildDocumentUriUsingTree(treeUri, childId).toString());
                } else {
                    item.put("document_uri", JSONObject.NULL);
                }
                children.put(item);
                count++;
            }
            boolean truncated = (total >= 0 && total > count) || (count >= MAX_TREE_CHILDREN && cursor.moveToNext());
            entry.put("readable", false);
            entry.put("listable", true);
            entry.put("accessible", true);
            entry.put("children", children);
            entry.put("child_count", children.length());
            entry.put("truncated", truncated);
        } catch (Throwable t) {
            entry.put("readable", false);
            entry.put("listable", false);
            entry.put("accessible", false);
            entry.put("error", JsonUtil.errorObject(t));
        } finally {
            if (cursor != null) {
                cursor.close();
            }
        }
    }

    // ------------------------------------------------------------------
    // Flags
    // ------------------------------------------------------------------

    public static int resolveIntentFlags(Object raw) {
        return resolveFlags(raw, Intent.class, Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    public static int resolvePendingIntentFlags(Object raw) {
        return resolveFlags(raw, PendingIntent.class, 0);
    }

    private static int resolveFlags(Object raw, Class<?> holder, int defaultWhenEmptyList) {
        if (raw == null || raw == JSONObject.NULL) {
            return 0;
        }
        if (raw instanceof Number) {
            return ((Number) raw).intValue();
        }
        if (raw instanceof JSONArray) {
            JSONArray arr = (JSONArray) raw;
            int flags = 0;
            for (int i = 0; i < arr.length(); i++) {
                String name = arr.optString(i, "").trim();
                if (!name.isEmpty()) {
                    flags |= lookupFlag(holder, name);
                }
            }
            return flags;
        }
        if (raw instanceof String) {
            String text = ((String) raw).trim();
            if (text.isEmpty()) {
                return defaultWhenEmptyList;
            }
            if (text.matches("-?\\d+")) {
                return Integer.parseInt(text);
            }
            int flags = 0;
            for (String part : text.split("[|,]")) {
                String name = part.trim();
                if (!name.isEmpty()) {
                    flags |= lookupFlag(holder, name);
                }
            }
            return flags;
        }
        return 0;
    }

    private static int lookupFlag(Class<?> holder, String name) {
        String field = name.startsWith("FLAG_") ? name : "FLAG_" + name;
        try {
            Field f = holder.getField(field);
            if (f.getType() == int.class) {
                return f.getInt(null);
            }
        } catch (Throwable ignored) {
        }
        throw new IllegalArgumentException("Unknown " + holder.getSimpleName() + " flag: " + name);
    }

    private static JSONArray flagNames(int flags) {
        JSONArray names = new JSONArray();
        for (Field f : Intent.class.getFields()) {
            if (f.getType() != int.class || !f.getName().startsWith("FLAG_")) {
                continue;
            }
            try {
                int val = f.getInt(null);
                if (val != 0 && (flags & val) == val) {
                    names.put(f.getName());
                }
            } catch (Throwable ignored) {
            }
        }
        return names;
    }

    // ------------------------------------------------------------------
    // PendingIntent
    // ------------------------------------------------------------------

    private static PendingIntent buildPendingIntent(Context ctx, HandleRegistry handles, JSONObject spec)
            throws JSONException {
        if (ctx == null) {
            throw new IllegalArgumentException("pending_intent requires a Context");
        }
        String rawKind = spec.has("kind") && !spec.isNull("kind")
                ? spec.optString("kind", "activity")
                : spec.optString("self", "activity");
        String kind = rawKind.trim().isEmpty() ? "activity" : rawKind.trim().toLowerCase(Locale.ROOT);
        int requestCode = spec.optInt("request_code", 0);
        int flags = spec.has("flags") ? resolvePendingIntentFlags(spec.opt("flags")) : 0;
        boolean immutable = spec.optBoolean("immutable", true);
        Intent inner = buildIntent(ctx, handles, spec.optJSONObject("intent"));
        if (Build.VERSION.SDK_INT >= 31
                && (flags & (PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_MUTABLE)) == 0) {
            flags |= immutable ? PendingIntent.FLAG_IMMUTABLE : PendingIntent.FLAG_MUTABLE;
        }
        if ((flags & PendingIntent.FLAG_MUTABLE) != 0 && Build.VERSION.SDK_INT >= 34
                && inner.getComponent() == null && inner.getPackage() == null) {
            flags |= 1 << 16;
        }
        switch (kind) {
            case "activity":
                return PendingIntent.getActivity(ctx, requestCode, inner, flags);
            case "broadcast":
            case "receiver":
                return PendingIntent.getBroadcast(ctx, requestCode, inner, flags);
            case "service":
            case "foreground_service":
                return PendingIntent.getService(ctx, requestCode, inner, flags);
            default:
                throw new IllegalArgumentException("Unsupported pending_intent kind: " + kind);
        }
    }

    // ------------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------------

    public static int clampMaxUriBytes(int value) {
        if (value <= 0) {
            return DEFAULT_MAX_URI_BYTES;
        }
        return Math.min(value, MAX_URI_BYTES_CAP);
    }

    public static String sha256Hex(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return "";
        }
    }

    public static String toSafePreview(byte[] data) {
        String s = new String(data, StandardCharsets.UTF_8);
        int limit = Math.min(s.length(), 512);
        StringBuilder sb = new StringBuilder(limit);
        for (int i = 0; i < limit; i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7f)) {
                sb.append(c);
            } else {
                sb.append('.');
            }
        }
        return sb.toString();
    }

    private static Object nonNull(String s) {
        return s != null ? s : JSONObject.NULL;
    }

    private static int toInt(Object val) {
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        return Integer.parseInt(String.valueOf(val).trim());
    }

    private static long toLong(Object val) {
        if (val instanceof Number) {
            return ((Number) val).longValue();
        }
        return Long.parseLong(String.valueOf(val).trim());
    }

    private static double toDouble(Object val) {
        if (val instanceof Number) {
            return ((Number) val).doubleValue();
        }
        return Double.parseDouble(String.valueOf(val).trim());
    }

    private static boolean toBool(Object val) {
        if (val instanceof Boolean) {
            return (Boolean) val;
        }
        if (val instanceof Number) {
            return ((Number) val).intValue() != 0;
        }
        String s = String.valueOf(val).trim().toLowerCase(Locale.ROOT);
        return "true".equals(s) || "1".equals(s) || "yes".equals(s) || "on".equals(s);
    }

    private static Object[] toArray(Object val) {
        if (val instanceof JSONArray) {
            JSONArray arr = (JSONArray) val;
            Object[] out = new Object[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                out[i] = arr.opt(i);
            }
            return out;
        }
        if (val instanceof List) {
            return ((List<?>) val).toArray();
        }
        return new Object[]{val};
    }

    private static int[] toIntArray(Object val) {
        Object[] raw = toArray(val);
        int[] out = new int[raw.length];
        for (int i = 0; i < raw.length; i++) {
            out[i] = toInt(raw[i]);
        }
        return out;
    }

    private static long[] toLongArray(Object val) {
        Object[] raw = toArray(val);
        long[] out = new long[raw.length];
        for (int i = 0; i < raw.length; i++) {
            out[i] = toLong(raw[i]);
        }
        return out;
    }

    private static String[] toStringArray(Object val) {
        Object[] raw = toArray(val);
        String[] out = new String[raw.length];
        for (int i = 0; i < raw.length; i++) {
            out[i] = raw[i] == null || raw[i] == JSONObject.NULL ? null : String.valueOf(raw[i]);
        }
        return out;
    }

    private static ArrayList<String> toStringList(Object val) {
        ArrayList<String> out = new ArrayList<>();
        for (Object item : toArray(val)) {
            out.add(item == null || item == JSONObject.NULL ? null : String.valueOf(item));
        }
        return out;
    }

    private static ArrayList<Integer> toIntList(Object val) {
        ArrayList<Integer> out = new ArrayList<>();
        for (Object item : toArray(val)) {
            out.add(toInt(item));
        }
        return out;
    }

    private static JSONArray intArrayToJson(int[] values) {
        JSONArray arr = new JSONArray();
        for (int v : values) {
            arr.put(v);
        }
        return arr;
    }

    private static JSONArray longArrayToJson(long[] values) {
        JSONArray arr = new JSONArray();
        for (long v : values) {
            arr.put(v);
        }
        return arr;
    }

    private static JSONArray stringArrayToJson(String[] values) {
        JSONArray arr = new JSONArray();
        for (String v : values) {
            arr.put(v == null ? JSONObject.NULL : v);
        }
        return arr;
    }
}