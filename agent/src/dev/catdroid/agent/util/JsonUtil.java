package dev.catdroid.agent.util;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Helpers for constructing structured JSON payloads, error objects, and reading small procfs files.
 */
public final class JsonUtil {

    private static final Pattern PERM_REQUIRES = Pattern.compile(
            "(?:requires|Requires permission|denial[^\\n]*?permission)\\s+([a-zA-Z0-9_]+(?:\\.[a-zA-Z0-9_]+)+)"
    );

    private JsonUtil() {
    }

    public static JSONObject errorObject(Throwable t) {
        JSONObject err = new JSONObject();
        if (t == null) {
            return err;
        }
        String msg = t.getMessage();
        try {
            err.put("type", t.getClass().getName());
            err.put("message", msg != null ? msg : "");
            String missingPerm = extractMissingPermission(msg);
            if (missingPerm != null) {
                err.put("missing_permission", missingPerm);
            }
            JSONArray stack = new JSONArray();
            StackTraceElement[] frames = t.getStackTrace();
            int limit = Math.min(frames.length, 8);
            for (int i = 0; i < limit; i++) {
                stack.put(frames[i].toString());
            }
            err.put("stack", stack);
            Throwable cause = t.getCause();
            if (cause != null && cause != t) {
                JSONObject causeObj = new JSONObject();
                causeObj.put("type", cause.getClass().getName());
                causeObj.put("message", cause.getMessage() != null ? cause.getMessage() : "");
                err.put("cause", causeObj);
            }
        } catch (JSONException ignored) {
        }
        return err;
    }

    public static JSONObject simpleError(String code, String message) {
        JSONObject err = new JSONObject();
        try {
            err.put("code", code);
            err.put("message", message != null ? message : "");
        } catch (JSONException ignored) {
        }
        return err;
    }

    public static String extractMissingPermission(String msg) {
        if (msg == null || msg.isEmpty()) {
            return null;
        }
        Matcher m = PERM_REQUIRES.matcher(msg);
        if (m.find()) {
            return m.group(1);
        }
        return null;
    }

    public static String readSmallFile(String path, int maxBytes) {
        try (FileInputStream fis = new FileInputStream(path)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int remaining = maxBytes;
            while (remaining > 0) {
                int n = fis.read(buf, 0, Math.min(buf.length, remaining));
                if (n <= 0) {
                    break;
                }
                out.write(buf, 0, n);
                remaining -= n;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    public static String cleanProcString(String raw) {
        if (raw == null) {
            return null;
        }
        int nul = raw.indexOf('\0');
        if (nul >= 0) {
            raw = raw.substring(0, nul);
        }
        return raw.trim();
    }
}
