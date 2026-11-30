package dev.catdroid.examples;

import android.content.Context;
import android.os.Build;
import android.os.Process;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Standalone DEX template: only public Android APIs, no CatDroid classes.
 *
 * <pre>
 * catdroid dex run --file examples/dex_standalone_env.java \
 *   --class dev.catdroid.examples.StandaloneEnv --json
 * </pre>
 *
 * Entrypoint shape B: {@code public static JSONObject run(Context, JSONObject)}.
 */
public final class StandaloneEnv {

    private StandaloneEnv() {
    }

    public static JSONObject run(Context context, JSONObject args) throws JSONException {
        JSONObject out = new JSONObject();
        out.put("uid", Process.myUid());
        out.put("pid", Process.myPid());
        out.put("package", context.getPackageName());
        out.put("sdk", Build.VERSION.SDK_INT);
        out.put("release", Build.VERSION.RELEASE);
        out.put("device", Build.DEVICE);
        out.put("selinux", readSmallFile("/proc/self/attr/current"));
        out.put("cmdline", readSmallFile("/proc/self/cmdline"));
        out.put("data_dir", context.getDataDir().getAbsolutePath());
        out.put("args", args == null ? new JSONObject() : args);
        return out;
    }

    private static String readSmallFile(String path) {
        java.io.BufferedReader reader = null;
        try {
            reader = new java.io.BufferedReader(new java.io.FileReader(path));
            String line = reader.readLine();
            return line == null ? "" : line.trim();
        } catch (Exception e) {
            return "unavailable: " + e.getClass().getSimpleName();
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                    // best effort
                }
            }
        }
    }
}