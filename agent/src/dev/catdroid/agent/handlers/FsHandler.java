package dev.catdroid.agent.handlers;

import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Probes filesystem metadata, access permissions, symlinks, directory listings, and bounded previews
 * strictly from the untrusted_app sandbox using android.system.Os.
 */
public final class FsHandler {

    private static final int MAX_READ_BYTES = 65536;
    private static final int MAX_DIR_ENTRIES = 100;

    private FsHandler() {
    }

    public static JSONObject checkPaths(JSONObject params) throws JSONException {
        JSONArray paths = params.optJSONArray("paths");
        if (paths == null || paths.length() == 0) {
            throw new IllegalArgumentException("Missing required non-empty 'paths' array");
        }
        int readBytes = Math.max(0, Math.min(MAX_READ_BYTES, params.optInt("read_bytes", 0)));
        boolean listDir = params.optBoolean("list_dir", false);

        JSONArray results = new JSONArray();
        for (int i = 0; i < paths.length(); i++) {
            String path = paths.optString(i, "");
            if (!path.isEmpty()) {
                results.put(probeSinglePath(path, readBytes, listDir));
            }
        }
        JSONObject data = new JSONObject();
        data.put("count", results.length());
        data.put("results", results);
        return data;
    }

    private static JSONObject probeSinglePath(String path, int readBytes, boolean listDir) throws JSONException {
        JSONObject item = new JSONObject();
        item.put("path", path);

        StructStat lstat;
        try {
            lstat = Os.lstat(path);
        } catch (ErrnoException e) {
            item.put("exists", false);
            item.put("readable", checkAccess(path, OsConstants.R_OK));
            item.put("writable", checkAccess(path, OsConstants.W_OK));
            item.put("executable", checkAccess(path, OsConstants.X_OK));
            item.put("errno", e.errno);
            item.put("errno_name", OsConstants.errnoName(e.errno));
            item.put("error", e.getMessage());
            return item;
        }

        item.put("exists", true);
        boolean isSymlink = OsConstants.S_ISLNK(lstat.st_mode);
        item.put("is_symlink", isSymlink);

        StructStat effectiveStat = lstat;
        if (isSymlink) {
            try {
                item.put("symlink_target", Os.readlink(path));
            } catch (ErrnoException e) {
                item.put("symlink_target_error", e.getMessage());
            }
            try {
                effectiveStat = Os.stat(path);
            } catch (ErrnoException e) {
                item.put("stat_error", e.getMessage());
            }
        }

        String fileType = modeToType(effectiveStat.st_mode);
        item.put("type", fileType);
        item.put("mode_octal", String.format("%04o", effectiveStat.st_mode & 07777));
        item.put("uid", effectiveStat.st_uid);
        item.put("gid", effectiveStat.st_gid);
        item.put("size", effectiveStat.st_size);

        boolean readable = checkAccess(path, OsConstants.R_OK);
        boolean writable = checkAccess(path, OsConstants.W_OK);
        boolean executable = checkAccess(path, OsConstants.X_OK);
        item.put("readable", readable);
        item.put("writable", writable);
        item.put("executable", executable);

        if (listDir && "dir".equals(fileType)) {
            appendDirListing(item, path);
        }
        if (readBytes > 0 && "file".equals(fileType)) {
            appendFilePreview(item, path, readBytes);
        }
        return item;
    }

    private static void appendDirListing(JSONObject item, String path) throws JSONException {
        File dir = new File(path);
        String[] names = dir.list();
        if (names == null) {
            item.put("entries_error", "Directory listing denied or unavailable");
            return;
        }
        Arrays.sort(names);
        JSONArray entries = new JSONArray();
        int count = Math.min(MAX_DIR_ENTRIES, names.length);
        for (int i = 0; i < count; i++) {
            entries.put(names[i]);
        }
        item.put("entries_total", names.length);
        item.put("entries_truncated", names.length > MAX_DIR_ENTRIES);
        item.put("entries", entries);
    }

    private static void appendFilePreview(JSONObject item, String path, int maxBytes) throws JSONException {
        try (FileInputStream fis = new FileInputStream(path)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int remaining = maxBytes;
            while (remaining > 0) {
                int n = fis.read(buf, 0, Math.min(buf.length, remaining));
                if (n <= 0) {
                    break;
                }
                out.write(buf, 0, n);
                remaining -= n;
            }
            boolean hasMore = remaining == 0 && fis.read() != -1;
            byte[] data = out.toByteArray();

            JSONObject preview = new JSONObject();
            preview.put("bytes_read", data.length);
            preview.put("truncated", hasMore);
            preview.put("sha256", sha256Hex(data));
            preview.put("data_b64", Base64.encodeToString(data, Base64.NO_WRAP));
            preview.put("text_preview", toSafePreview(data));
            item.put("preview", preview);
        } catch (IOException e) {
            item.put("read_error", e.getMessage());
        }
    }

    private static boolean checkAccess(String path, int mode) {
        try {
            return Os.access(path, mode);
        } catch (ErrnoException e) {
            return false;
        }
    }

    private static String modeToType(int mode) {
        if (OsConstants.S_ISREG(mode)) {
            return "file";
        }
        if (OsConstants.S_ISDIR(mode)) {
            return "dir";
        }
        if (OsConstants.S_ISLNK(mode)) {
            return "symlink";
        }
        if (OsConstants.S_ISCHR(mode)) {
            return "char";
        }
        if (OsConstants.S_ISBLK(mode)) {
            return "block";
        }
        if (OsConstants.S_ISFIFO(mode)) {
            return "fifo";
        }
        if (OsConstants.S_ISSOCK(mode)) {
            return "socket";
        }
        return "other";
    }

    private static String toSafePreview(byte[] data) {
        String s = new String(data, StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(Math.min(s.length(), 512));
        int limit = Math.min(s.length(), 512);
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

    private static String sha256Hex(byte[] data) {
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
}
