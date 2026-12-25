package dev.catdroid.agent.binder;

import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Parcelable;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.util.Base64;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.sink.SinkStore;
import dev.catdroid.agent.state.HandleRegistry;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.Closeable;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Declarative {@link Parcel} writer and reply decoder.
 *
 * <p>Arguments are a JSON array of typed operations. Each operation is either a shorthand name
 * such as {@code "i32"} or a full object produced by the Python DSL. Parcelables are written with
 * the AIDL non-null flag by default; nested sub-parcels are supported via {@code parcel_blob}.</p>
 */
public final class ParcelCodec {

    private static final int MAX_PREVIEW_BYTES = 65536;

    private ParcelCodec() {
    }

    /** Final reply state, including the raw preview when the parcel is marshallable. */
    public static final class Reply {
        public String outcome = "allowed";
        public JSONObject error;
        public JSONArray values = new JSONArray();
        public int replySize;
        public String replyHex;
        public String replyAscii;
        public String replyB64;
        public String marshallSkipped;
    }

    // ---------------------------------------------------------------- encoding

    public static void encode(Parcel parcel, JSONArray ops, Context ctx, HandleRegistry registry)
            throws JSONException {
        encode(parcel, ops, ctx, registry, null);
    }

    /**
     * Encodes {@code ops} and appends every {@link Closeable} created on behalf of the parcel (pipe
     * read ends) to {@code closeables} so the caller can release them once the transaction is sent.
     */
    public static void encode(Parcel parcel, JSONArray ops, Context ctx, HandleRegistry registry,
                              List<Closeable> closeables) throws JSONException {
        if (ops == null) {
            return;
        }
        for (int i = 0; i < ops.length(); i++) {
            JSONObject op = ops.optJSONObject(i);
            if (op == null) {
                throw new IllegalArgumentException("parcel arg " + i + " must be a typed object");
            }
            encodeOne(parcel, op, ctx, registry, closeables);
        }
    }

    /** Closes every resource collected by {@link #encode(Parcel, JSONArray, Context, HandleRegistry, List)}. */
    public static void closeAll(List<Closeable> closeables) {
        if (closeables == null) {
            return;
        }
        for (Closeable closeable : closeables) {
            try {
                closeable.close();
            } catch (Throwable ignored) {
            }
        }
        closeables.clear();
    }

    private static void encodeOne(Parcel parcel, JSONObject op, Context ctx, HandleRegistry registry,
                                  List<Closeable> closeables) throws JSONException {
        String type = op.optString("t", op.optString("type", "")).toLowerCase();
        Object raw = op.has("v") ? op.opt("v") : null;
        boolean present = raw != null && raw != JSONObject.NULL;

        switch (type) {
            case "i32":
            case "int":
                parcel.writeInt(asInt(raw));
                break;
            case "i64":
            case "long":
                parcel.writeLong(asLong(raw));
                break;
            case "f32":
            case "float":
                parcel.writeFloat((float) asDouble(raw));
                break;
            case "f64":
            case "double":
                parcel.writeDouble(asDouble(raw));
                break;
            case "bool":
            case "boolean":
                parcel.writeBoolean(asBool(raw));
                break;
            case "byte":
                parcel.writeByte((byte) asInt(raw));
                break;
            case "str":
            case "string":
                parcel.writeString(present ? String.valueOf(raw) : null);
                break;
            case "str8":
                writeString8(parcel, present ? String.valueOf(raw) : null);
                break;
            case "null":
                parcel.writeInt(0);
                break;
            case "bytes":
            case "b64":
                parcel.writeByteArray(present ? decodeBytes(raw) : null);
                break;
            case "i32a":
                parcel.writeIntArray(present ? toIntArray((JSONArray) raw) : null);
                break;
            case "i64a":
                parcel.writeLongArray(present ? toLongArray((JSONArray) raw) : null);
                break;
            case "stra":
                parcel.writeStringArray(present ? toStringArray((JSONArray) raw) : null);
                break;
            case "strl":
                parcel.writeStringList(present ? toStringList((JSONArray) raw) : null);
                break;
            case "binder":
                parcel.writeStrongBinder(present ? registry.resolveBinder(String.valueOf(raw)) : null);
                break;
            case "binder_null":
                parcel.writeStrongBinder(null);
                break;
            case "token":
                parcel.writeInterfaceToken(present ? String.valueOf(raw) : "");
                break;
            case "parcelable:intent":
                writeIntent(parcel, op, ctx, registry);
                break;
            case "parcelable:bundle":
                parcel.writeBundle(present ? TypedValueCodec.buildBundle(ctx, registry, (JSONObject) raw) : null);
                break;
            case "parcelable:uri":
                writeParcelableFlagged(parcel, op,
                        present ? Uri.parse(String.valueOf(raw)) : null);
                break;
            case "parcelable:component":
                writeParcelableFlagged(parcel, op,
                        present ? ComponentName.unflattenFromString(String.valueOf(raw)) : null);
                break;
            case "parcelable:user_handle":
                writeUserHandle(parcel, op, raw, present);
                break;
            case "parcelable:work_source":
                writeWorkSource(parcel, op, raw, present);
                break;
            case "parcelable:attribution_source":
                writeAttributionSource(parcel, op, ctx);
                break;
            case "parcelable:clip_data":
                writeParcelableFlagged(parcel, op, present ? buildClipData(ctx, raw) : null);
                break;
            case "parcelable:pending_intent":
                writeParcelableFlagged(parcel, op, present ? buildPendingIntent(ctx, registry, raw) : null);
                break;
            case "parcelable:pfd":
                writeParcelableFlagged(parcel, op, present ? openPipe(raw, closeables) : null);
                break;
            case "parcel_blob":
                writeBlob(parcel, op, ctx, registry, closeables);
                break;
            default:
                throw new IllegalArgumentException("Unsupported parcel arg type: " + type);
        }
    }

    static ClipData buildClipData(Context ctx, Object raw) {
        if (!(raw instanceof JSONObject)) {
            return newClipUri(ctx, "", Uri.parse(String.valueOf(raw)));
        }
        JSONObject spec = (JSONObject) raw;
        String label = spec.optString("label", "");
        JSONArray uris = spec.optJSONArray("uris");
        JSONArray texts = spec.optJSONArray("texts");
        JSONArray htmls = spec.optJSONArray("html_texts");
        int count = Math.max(1, Math.max(uris == null ? 0 : uris.length(),
                Math.max(texts == null ? 0 : texts.length(), htmls == null ? 0 : htmls.length())));
        ClipData clip = null;
        for (int i = 0; i < count; i++) {
            String uri = optString(uris, i);
            String text = optString(texts, i);
            String html = optString(htmls, i);
            if (clip == null) {
                if (uri != null && text == null && html == null) {
                    clip = newClipUri(ctx, label, Uri.parse(uri));
                    continue;
                }
                if (uri == null && html == null) {
                    clip = ClipData.newPlainText(label, text);
                    continue;
                }
                if (uri == null) {
                    clip = ClipData.newHtmlText(label, text, html);
                    continue;
                }
                clip = new ClipData(label, new String[]{ClipDescription.MIMETYPE_UNKNOWN},
                        new ClipData.Item(text, html, null, Uri.parse(uri)));
                continue;
            }
            clip.addItem(uri != null
                    ? new ClipData.Item(text, html, null, Uri.parse(uri))
                    : new ClipData.Item(text, html));
        }
        return clip;
    }

    private static ClipData newClipUri(Context ctx, String label, Uri uri) {
        if (ctx != null) {
            try {
                return ClipData.newUri(ctx.getContentResolver(), label, uri);
            } catch (Throwable ignored) {
            }
        }
        return ClipData.newRawUri(label, uri);
    }

    private static String optString(JSONArray array, int index) {
        if (array == null || index >= array.length()) {
            return null;
        }
        Object value = array.opt(index);
        return value == null || value == JSONObject.NULL ? null : String.valueOf(value);
    }

    static PendingIntent buildPendingIntent(Context ctx, HandleRegistry registry, Object raw)
            throws JSONException {
        if (raw instanceof String) {
            String piId = ((String) raw).trim();
            AgentRuntime runtime = AgentRuntime.get();
            SinkStore.PendingIntentEntry entry = runtime == null ? null
                    : runtime.getSinkStore().getPendingIntent(piId);
            if (entry == null) {
                throw new IllegalArgumentException(
                        "Unknown or stale PendingIntent id: " + piId);
            }
            return entry.pendingIntent;
        }
        if (!(raw instanceof JSONObject) || ctx == null) {
            throw new IllegalArgumentException(
                    "parcelable:pending_intent requires a pi_* id or an object and a Context");
        }
        JSONObject spec = (JSONObject) raw;
        String rawKind = spec.has("kind") && !spec.isNull("kind")
                ? spec.optString("kind", "activity")
                : spec.optString("self", "activity");
        String kind = rawKind.trim().isEmpty() ? "activity" : rawKind.trim().toLowerCase(Locale.ROOT);
        int requestCode = spec.optInt("request_code", 0);
        boolean immutable = spec.optBoolean("immutable", true);
        Intent intent = TypedValueCodec.buildIntent(ctx, registry, spec.optJSONObject("intent"));
        int flags = spec.has("flags")
                ? TypedValueCodec.resolvePendingIntentFlags(spec.opt("flags"))
                : PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 31
                && (flags & (PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_MUTABLE)) == 0) {
            flags |= immutable ? PendingIntent.FLAG_IMMUTABLE : PendingIntent.FLAG_MUTABLE;
        }
        // FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (API 34): mutable PendingIntents must target an explicit Intent otherwise.
        if ((flags & PendingIntent.FLAG_MUTABLE) != 0 && Build.VERSION.SDK_INT >= 34
                && intent.getComponent() == null && intent.getPackage() == null) {
            flags |= 1 << 16;
        }
        switch (kind) {
            case "activity":
                return PendingIntent.getActivity(ctx, requestCode, intent, flags);
            case "broadcast":
            case "receiver":
                return PendingIntent.getBroadcast(ctx, requestCode, intent, flags);
            case "service":
            case "foreground_service":
                return PendingIntent.getService(ctx, requestCode, intent, flags);
            default:
                throw new IllegalArgumentException("Unsupported pending_intent kind: " + kind);
        }
    }

    private static final int PIPE_SYNC_MAX_BYTES = 4096;

    static ParcelFileDescriptor openPipe(Object raw, List<Closeable> closeables) {
        JSONObject spec = raw instanceof JSONObject ? (JSONObject) raw : null;
        String mode = spec == null ? "pipe_read" : spec.optString("mode", "pipe_read");
        if (!"pipe_read".equals(mode)) {
            throw new IllegalArgumentException("Unsupported pfd mode: " + mode);
        }
        final byte[] payload = spec != null && spec.has("data_b64") && !spec.isNull("data_b64")
                ? Base64.decode(spec.optString("data_b64"), Base64.DEFAULT)
                : (spec == null ? "" : spec.optString("text", "")).getBytes(StandardCharsets.UTF_8);
        final ParcelFileDescriptor[] pipe;
        try {
            pipe = ParcelFileDescriptor.createPipe();
        } catch (IOException e) {
            throw new IllegalArgumentException("Unable to create pipe: " + e);
        }
        // A pipe buffers at least one page, so <= 4 KB never blocks; larger payloads get a daemon writer.
        Runnable writer = () -> {
            try (FileOutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                out.write(payload);
                out.flush();
            } catch (IOException ignored) {
            }
        };
        if (payload.length > PIPE_SYNC_MAX_BYTES) {
            Thread thread = new Thread(writer, "catdroid-pfd-writer");
            thread.setDaemon(true);
            thread.start();
        } else {
            writer.run();
        }
        if (closeables != null) {
            closeables.add(pipe[0]);
        }
        return pipe[0];
    }

    private static void writeIntent(Parcel parcel, JSONObject op, Context ctx, HandleRegistry registry)
            throws JSONException {
        boolean present = op.has("v") && op.opt("v") != null && op.opt("v") != JSONObject.NULL;
        Intent intent = present ? TypedValueCodec.buildIntent(ctx, registry, (JSONObject) op.opt("v")) : null;
        writeParcelableFlagged(parcel, op, intent);
    }

    private static void writeParcelableFlagged(Parcel parcel, JSONObject op, Parcelable value) {
        if (op.optBoolean("with_flag", true)) {
            parcel.writeInt(value != null ? 1 : 0);
        }
        if (value != null) {
            value.writeToParcel(parcel, 0);
        }
    }

    static Object buildUserHandle(Object raw) {
        int uid = asInt(raw);
        try {
            Class<?> cls = Class.forName("android.os.UserHandle");
            try {
                Method of = cls.getDeclaredMethod("of", int.class);
                of.setAccessible(true);
                return of.invoke(null, uid);
            } catch (Throwable ignored) {
                return cls.getMethod("getUserHandleForUid", int.class).invoke(null, uid);
            }
        } catch (Throwable t) {
            throw new IllegalArgumentException("Unable to build UserHandle: " + t);
        }
    }

    private static void writeUserHandle(Parcel parcel, JSONObject op, Object raw, boolean present) {
        if (op.optBoolean("with_flag", true)) {
            parcel.writeInt(present ? 1 : 0);
        }
        if (!present) {
            return;
        }
        Object handle = buildUserHandle(raw);
        try {
            Class.forName("android.os.UserHandle")
                    .getMethod("writeToParcel", Parcel.class, int.class)
                    .invoke(handle, parcel, 0);
        } catch (Throwable t) {
            throw new IllegalArgumentException("Unable to write user_handle: " + t);
        }
    }

    private static void writeWorkSource(Parcel parcel, JSONObject op, Object raw, boolean present) {
        if (op.optBoolean("with_flag", true)) {
            parcel.writeInt(present ? 1 : 0);
        }
        if (!present) {
            return;
        }
        String className = "android.os.WorkSource";
        try {
            Class<?> cls = Class.forName(className);
            Object source;
            JSONObject spec = raw instanceof JSONObject ? (JSONObject) raw : null;
            int uid = spec != null ? spec.optInt("uid", -1) : asInt(raw);
            if (uid >= 0) {
                try {
                    Constructor<?> ctor = cls.getDeclaredConstructor(int.class);
                    ctor.setAccessible(true);
                    source = ctor.newInstance(uid);
                } catch (Throwable ignored) {
                    source = cls.getDeclaredConstructor().newInstance();
                }
            } else {
                source = cls.getDeclaredConstructor().newInstance();
            }
            cls.getMethod("writeToParcel", Parcel.class, int.class).invoke(source, parcel, 0);
        } catch (Throwable t) {
            throw new IllegalArgumentException("Unable to write work_source: " + t);
        }
    }

    static Object buildAttributionSource(Object raw, Context ctx) {
        String tag = null;
        String pkg = ctx != null ? ctx.getPackageName() : "";
        if (raw instanceof JSONObject) {
            JSONObject spec = (JSONObject) raw;
            tag = spec.has("tag") ? spec.optString("tag", null) : null;
            pkg = spec.optString("package", pkg);
        } else if (raw instanceof String) {
            tag = (String) raw;
        }
        try {
            Class<?> builderClass = Class.forName("android.content.AttributionSource$Builder");
            Object builder = builderClass.getConstructor(int.class).newInstance(Process.myUid());
            builderClass.getMethod("setPackageName", String.class).invoke(builder, pkg);
            if (tag != null) {
                builderClass.getMethod("setAttributionTag", String.class).invoke(builder, tag);
            }
            return builderClass.getMethod("build").invoke(builder);
        } catch (Throwable t) {
            throw new IllegalArgumentException("Unable to build AttributionSource: " + t);
        }
    }

    private static void writeAttributionSource(Parcel parcel, JSONObject op, Context ctx) {
        boolean withFlag = op.optBoolean("with_flag", true);
        if (withFlag) {
            parcel.writeInt(1);
        }
        Object raw = op.has("v") ? op.opt("v") : null;
        if (raw == null && op.has("tag")) {
            raw = op.optString("tag", null);
        }
        Object source = buildAttributionSource(raw, ctx);
        try {
            Class.forName("android.content.AttributionSource")
                    .getMethod("writeToParcel", Parcel.class, int.class).invoke(source, parcel, 0);
        } catch (Throwable t) {
            throw new IllegalArgumentException("Unable to write attribution_source: " + t);
        }
    }

    private static void writeBlob(Parcel parcel, JSONObject op, Context ctx, HandleRegistry registry,
                                  List<Closeable> closeables) throws JSONException {
        JSONArray nested = op.optJSONArray("v");
        JSONObject spec = op.optJSONObject("v");
        boolean includeHeader = op.optBoolean("include_header_size", true);
        if (nested == null && spec != null) {
            nested = spec.optJSONArray("ops");
            includeHeader = spec.optBoolean("include_header_size", includeHeader);
        }
        if (nested == null) {
            throw new IllegalArgumentException("parcel_blob requires an ops array");
        }
        int headerPosition = parcel.dataPosition();
        parcel.writeInt(0);
        int payloadStart = parcel.dataPosition();
        encode(parcel, nested, ctx, registry, closeables);
        int end = parcel.dataPosition();
        int size = includeHeader ? end - headerPosition : end - payloadStart;
        parcel.setDataPosition(headerPosition);
        parcel.writeInt(size);
        parcel.setDataPosition(end);
    }

    // ---------------------------------------------------------------- decoding

    public static Reply decodeReply(Parcel reply, JSONArray spec, boolean readException, Context ctx,
                                    HandleRegistry registry, String source, int code, int maxReplyBytes)
            throws JSONException {
        Reply result = new Reply();
        capturePreview(reply, result, maxReplyBytes);

        if (readException) {
            try {
                reply.readException();
            } catch (SecurityException e) {
                result.outcome = "denied";
                result.error = JsonUtil.errorObject(e);
                return result;
            } catch (RuntimeException e) {
                result.outcome = "target_exception";
                result.error = JsonUtil.errorObject(e);
                return result;
            }
        }

        if (spec == null) {
            return result;
        }
        ClassLoader loader = ctx != null ? ctx.getClassLoader() : ParcelCodec.class.getClassLoader();
        for (int i = 0; i < spec.length(); i++) {
            Object entry = spec.opt(i);
            String type;
            if (entry instanceof JSONObject) {
                type = ((JSONObject) entry).optString("t", "").toLowerCase();
            } else {
                type = String.valueOf(entry).toLowerCase();
            }
            result.values.put(readOne(reply, type, loader, ctx, registry, source, code));
        }
        return result;
    }

    private static Object readOne(Parcel reply, String type, ClassLoader loader, Context ctx,
                                  HandleRegistry registry, String source, int code) throws JSONException {
        switch (type) {
            case "i32":
            case "int":
                return reply.readInt();
            case "i64":
            case "long":
                return reply.readLong();
            case "f32":
            case "float":
                return (double) reply.readFloat();
            case "f64":
            case "double":
                return reply.readDouble();
            case "bool":
            case "boolean":
                return reply.readBoolean();
            case "byte":
                return (int) reply.readByte();
            case "str":
            case "string":
                return orNull(reply.readString());
            case "str8":
                return orNull(readString8(reply));
            case "bytes":
                return bytesJson(reply.createByteArray());
            case "i32a": {
                int[] values = reply.createIntArray();
                return values == null ? JSONObject.NULL : new JSONArray(values);
            }
            case "i64a": {
                long[] values = reply.createLongArray();
                return values == null ? JSONObject.NULL : new JSONArray(values);
            }
            case "stra": {
                String[] values = reply.createStringArray();
                return values == null ? JSONObject.NULL : new JSONArray(Arrays.asList(values));
            }
            case "strl": {
                ArrayList<String> values = reply.createStringArrayList();
                return values == null ? JSONObject.NULL : new JSONArray(values);
            }
            case "binder":
            case "binder_null": {
                IBinder binder = reply.readStrongBinder();
                return binderJson(binder, registry, source, code);
            }
            case "intent": {
                Intent intent = reply.readParcelable(loader);
                return intent == null ? JSONObject.NULL
                        : TypedValueCodec.serializeIntent(intent, ctx, false,
                        TypedValueCodec.DEFAULT_MAX_URI_BYTES);
            }
            case "bundle": {
                Bundle bundle = reply.readBundle(loader);
                return bundle == null ? JSONObject.NULL
                        : TypedValueCodec.serializeBundle(bundle, ctx, registry);
            }
            case "uri": {
                Uri uri = reply.readParcelable(loader);
                return uri == null ? JSONObject.NULL : String.valueOf(uri);
            }
            case "component": {
                ComponentName component = reply.readParcelable(loader);
                return component == null ? JSONObject.NULL : component.flattenToString();
            }
            case "clip_data":
            case "parcelable:clip_data": {
                ClipData clip = reply.readParcelable(loader);
                return clip == null ? JSONObject.NULL : clipDataJson(clip);
            }
            case "pending_intent":
            case "parcelable:pending_intent": {
                PendingIntent pi = reply.readParcelable(loader);
                return pendingIntentJson(pi, source, code);
            }
            case "null":
                return JSONObject.NULL;
            default:
                throw new IllegalArgumentException("Unsupported reply type: " + type);
        }
    }

    static JSONObject clipDataJson(ClipData clip) throws JSONException {
        JSONObject out = new JSONObject();
        ClipDescription description = clip.getDescription();
        out.put("label", description != null && description.getLabel() != null
                ? description.getLabel().toString() : JSONObject.NULL);
        JSONArray mimeTypes = new JSONArray();
        if (description != null) {
            for (int i = 0; i < description.getMimeTypeCount(); i++) {
                mimeTypes.put(description.getMimeType(i));
            }
        }
        out.put("mime_types", mimeTypes);
        JSONArray items = new JSONArray();
        for (int i = 0; i < clip.getItemCount(); i++) {
            ClipData.Item item = clip.getItemAt(i);
            JSONObject entry = new JSONObject();
            entry.put("text", item.getText() != null ? item.getText().toString() : JSONObject.NULL);
            entry.put("html_text", item.getHtmlText() != null ? item.getHtmlText() : JSONObject.NULL);
            entry.put("uri", item.getUri() != null ? item.getUri().toString() : JSONObject.NULL);
            items.put(entry);
        }
        out.put("items", items);
        return out;
    }

    static Object pendingIntentJson(PendingIntent pi, String source, int code) throws JSONException {
        if (pi == null) {
            return JSONObject.NULL;
        }
        String origin = source + "#code=" + code;
        SinkStore.PendingIntentEntry entry = null;
        AgentRuntime runtime = AgentRuntime.get();
        if (runtime != null) {
            SinkStore store = runtime.getSinkStore();
            entry = store.getPendingIntent(store.registerPendingIntent(pi, origin));
        }
        if (entry == null) {
            entry = new SinkStore.PendingIntentEntry();
            entry.source = origin;
            SinkStore.describePendingIntent(entry, pi);
        }
        return SinkStore.pendingIntentSummaryJson(entry);
    }

    public static JSONObject binderJson(IBinder binder, HandleRegistry registry, String source, int code) {
        if (binder == null) {
            return null;
        }
        JSONObject out = new JSONObject();
        try {
            String handleId = registry.registerBinder(binder,
                    source + (code >= 0 ? "#code=" + code : ""));
            out.put("handle_id", handleId);
            out.put("kind", "binder");
            out.put("alive", binder.pingBinder());
            String descriptor = safeDescriptor(binder);
            out.put("interface_descriptor", descriptor != null ? descriptor : JSONObject.NULL);
        } catch (Throwable t) {
            return null;
        }
        return out;
    }

    public static String safeDescriptor(IBinder binder) {
        if (binder == null) {
            return null;
        }
        try {
            return binder.getInterfaceDescriptor();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void capturePreview(Parcel reply, Reply result, int maxReplyBytes) {
        int cap = maxReplyBytes <= 0 ? 4096 : Math.min(maxReplyBytes, MAX_PREVIEW_BYTES);
        try {
            byte[] raw = reply.marshall();
            if (raw == null) {
                result.marshallSkipped = "marshall returned null";
                return;
            }
            result.replySize = raw.length;
            int n = Math.min(raw.length, cap);
            byte[] slice = Arrays.copyOf(raw, n);
            result.replyB64 = Base64.encodeToString(slice, Base64.NO_WRAP);
            result.replyHex = hex(slice);
            result.replyAscii = ascii(slice);
        } catch (Throwable t) {
            // Binder objects and file descriptors make a parcel non-marshallable; report safely.
            result.marshallSkipped = t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : "");
        }
    }

    private static String hex(byte[] data) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xff;
            out[i * 2] = digits[b >>> 4];
            out[i * 2 + 1] = digits[b & 0x0f];
        }
        return new String(out);
    }

    private static String ascii(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length);
        for (byte value : data) {
            int b = value & 0xff;
            sb.append(b >= 0x20 && b < 0x7f ? (char) b : '.');
        }
        return sb.toString();
    }

    private static JSONObject bytesJson(byte[] data) {
        if (data == null) {
            return null;
        }
        JSONObject out = new JSONObject();
        try {
            out.put("t", "b64");
            out.put("v", Base64.encodeToString(data, Base64.NO_WRAP));
            out.put("length", data.length);
            out.put("sha256", TypedValueCodec.sha256Hex(data));
        } catch (JSONException ignored) {
        }
        return out;
    }

    private static Object orNull(String value) {
        return value == null ? JSONObject.NULL : value;
    }

    // ---------------------------------------------------------------- primitives

    private static int asInt(Object raw) {
        if (raw instanceof Number) {
            return ((Number) raw).intValue();
        }
        if (raw instanceof Boolean) {
            return ((Boolean) raw) ? 1 : 0;
        }
        try {
            return Integer.parseInt(String.valueOf(raw));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Expected int, got: " + raw);
        }
    }

    private static long asLong(Object raw) {
        if (raw instanceof Number) {
            return ((Number) raw).longValue();
        }
        try {
            return Long.parseLong(String.valueOf(raw));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Expected long, got: " + raw);
        }
    }

    private static double asDouble(Object raw) {
        if (raw instanceof Number) {
            return ((Number) raw).doubleValue();
        }
        try {
            return Double.parseDouble(String.valueOf(raw));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Expected double, got: " + raw);
        }
    }

    private static boolean asBool(Object raw) {
        if (raw instanceof Boolean) {
            return (Boolean) raw;
        }
        return "1".equals(String.valueOf(raw)) || "true".equalsIgnoreCase(String.valueOf(raw));
    }

    private static byte[] decodeBytes(Object raw) {
        if (raw instanceof JSONArray) {
            JSONArray array = (JSONArray) raw;
            byte[] out = new byte[array.length()];
            for (int i = 0; i < array.length(); i++) {
                out[i] = (byte) array.optInt(i);
            }
            return out;
        }
        try {
            return Base64.decode(String.valueOf(raw), Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid base64 bytes value: " + e.getMessage());
        }
    }

    private static int[] toIntArray(JSONArray array) {
        int[] out = new int[array.length()];
        for (int i = 0; i < array.length(); i++) {
            out[i] = array.optInt(i);
        }
        return out;
    }

    private static long[] toLongArray(JSONArray array) {
        long[] out = new long[array.length()];
        for (int i = 0; i < array.length(); i++) {
            out[i] = array.optLong(i);
        }
        return out;
    }

    private static String[] toStringArray(JSONArray array) {
        String[] out = new String[array.length()];
        for (int i = 0; i < array.length(); i++) {
            Object value = array.opt(i);
            out[i] = value == null || value == JSONObject.NULL ? null : String.valueOf(value);
        }
        return out;
    }

    private static ArrayList<String> toStringList(JSONArray array) {
        ArrayList<String> out = new ArrayList<>(array.length());
        for (int i = 0; i < array.length(); i++) {
            Object value = array.opt(i);
            out.add(value == null || value == JSONObject.NULL ? null : String.valueOf(value));
        }
        return out;
    }

    private static void writeString8(Parcel parcel, String value) {
        try {
            Method method = Parcel.class.getDeclaredMethod("writeString8", String.class);
            method.setAccessible(true);
            method.invoke(parcel, value);
        } catch (Throwable t) {
            parcel.writeString(value);
        }
    }

    private static String readString8(Parcel reply) {
        try {
            Method method = Parcel.class.getDeclaredMethod("readString8");
            method.setAccessible(true);
            return (String) method.invoke(reply);
        } catch (Throwable t) {
            return reply.readString();
        }
    }
}