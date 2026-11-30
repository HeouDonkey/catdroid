package dev.catdroid.agent.handlers;

import android.net.Credentials;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.util.Base64;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;
import dev.catdroid.agent.util.TypedValueCodec;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.Locale;

/** Abstract/filesystem UNIX-domain socket probe built on {@link LocalSocket}. */
public final class SocketHandler {

    private static final int MAX_READ_BYTES = 64 * 1024;

    private SocketHandler() {
    }

    public static Outcome probe(AgentRuntime runtime, JSONObject params) throws JSONException {
        String address = params.optString("address", "").trim();
        if (address.isEmpty()) {
            throw new IllegalArgumentException("Missing required 'address' parameter");
        }
        String namespace = params.optString("namespace", "").trim().toLowerCase(Locale.ROOT);
        if (namespace.isEmpty()) {
            namespace = address.startsWith("/") ? "filesystem" : "abstract";
        }
        String sockType = params.optString("sock_type", "stream").trim().toLowerCase(Locale.ROOT);
        int timeoutMs = params.optInt("timeout_ms", 2000);
        if (timeoutMs <= 0) {
            timeoutMs = 2000;
        }
        timeoutMs = Math.min(timeoutMs, 30000);
        int readLimit = params.optInt("read_bytes", 4096);
        if (readLimit <= 0) {
            readLimit = 4096;
        }
        readLimit = Math.min(readLimit, MAX_READ_BYTES);

        JSONObject data = new JSONObject();
        data.put("address", address);
        data.put("namespace", namespace);
        data.put("sock_type", sockType);
        data.put("timeout_ms", timeoutMs);
        data.put("read_bytes", readLimit);

        LocalSocket socket = new LocalSocket(resolveType(sockType));
        try {
            LocalSocketAddress.Namespace ns = resolveNamespace(namespace);
            socket.connect(new LocalSocketAddress(address, ns));
            // LocalSocket only accepts socket options after connect() created the fd.
            socket.setSoTimeout(timeoutMs);
            data.put("connected", true);

            try {
                Credentials credentials = socket.getPeerCredentials();
                if (credentials != null) {
                    JSONObject creds = new JSONObject();
                    creds.put("uid", credentials.getUid());
                    creds.put("pid", credentials.getPid());
                    creds.put("gid", credentials.getGid());
                    data.put("peer_credentials", creds);
                }
            } catch (Throwable t) {
                data.put("peer_credentials_error", t.getClass().getSimpleName() + ": " + t.getMessage());
            }

            int bytesSent = 0;
            String sendText = params.optString("send_text", null);
            String sendB64 = params.optString("send_b64", null);
            if ((sendText != null && !sendText.isEmpty()) || (sendB64 != null && !sendB64.isEmpty())) {
                byte[] payload;
                try {
                    payload = sendB64 != null && !sendB64.isEmpty()
                            ? Base64.decode(sendB64, Base64.DEFAULT)
                            : sendText.getBytes("UTF-8");
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("Invalid send_b64 payload: " + e.getMessage());
                }
                OutputStream out = socket.getOutputStream();
                out.write(payload);
                out.flush();
                bytesSent = payload.length;
            }
            data.put("bytes_sent", bytesSent);

            if (params.optBoolean("shutdown_output", false)) {
                try {
                    socket.shutdownOutput();
                } catch (IOException e) {
                    data.put("shutdown_output_error", e.getMessage());
                }
            }

            byte[] buffer = new byte[Math.min(8192, readLimit)];
            ByteArrayOutputStream receivedBuffer = new ByteArrayOutputStream();
            boolean timedOut = false;
            String readError = null;
            try {
                InputStream in = socket.getInputStream();
                while (receivedBuffer.size() < readLimit) {
                    int n = in.read(buffer, 0,
                            Math.min(buffer.length, readLimit - receivedBuffer.size()));
                    if (n < 0) {
                        break;
                    }
                    receivedBuffer.write(buffer, 0, n);
                }
            } catch (SocketTimeoutException e) {
                timedOut = true;
            } catch (IOException e) {
                String message = e.getMessage() != null
                        ? e.getMessage().toLowerCase(Locale.ROOT) : "";
                if (message.contains("timed out") || message.contains("timeout")
                        || message.contains("etimedout") || message.contains("eagain")) {
                    timedOut = true;
                } else {
                    readError = e.getClass().getSimpleName() + ": " + e.getMessage();
                }
            }

            byte[] received = receivedBuffer.toByteArray();
            JSONObject out = new JSONObject();
            out.put("address", address);
            out.put("namespace", namespace);
            out.put("sock_type", sockType);
            out.put("connected", true);
            out.put("bytes_sent", bytesSent);
            out.put("bytes_read", received.length);
            out.put("truncated", received.length >= readLimit);
            out.put("timed_out_reading", timedOut);
            out.put("timeout_ms", timeoutMs);
            out.put("read_bytes", readLimit);
            out.put("sha256", TypedValueCodec.sha256Hex(received));
            out.put("text_preview", TypedValueCodec.toSafePreview(received));
            out.put("data_b64", Base64.encodeToString(received, Base64.NO_WRAP));
            if (data.has("peer_credentials")) {
                out.put("peer_credentials", data.opt("peer_credentials"));
            }
            if (data.has("peer_credentials_error")) {
                out.put("peer_credentials_error", data.opt("peer_credentials_error"));
            }
            if (data.has("shutdown_output_error")) {
                out.put("shutdown_output_error", data.opt("shutdown_output_error"));
            }
            if (readError != null) {
                out.put("read_error", readError);
                if (received.length == 0) {
                    return Outcome.of("target_exception", out, JsonUtil.simpleError(
                            "ERR_SOCKET_READ", readError));
                }
            }
            return Outcome.allowed(out);
        } catch (SecurityException e) {
            data.put("connected", false);
            return Outcome.of("denied", data, JsonUtil.errorObject(e));
        } catch (IOException e) {
            data.put("connected", false);
            String message = e.getMessage() != null ? e.getMessage().toLowerCase(Locale.ROOT) : "";
            if (message.contains("permission denied") || message.contains("eacces")) {
                return Outcome.of("denied", data, JsonUtil.simpleError("ERR_SOCKET_DENIED",
                        "SELinux or DAC denied connecting to " + address + ": " + e.getMessage()));
            }
            if (message.contains("no such file") || message.contains("enoent")
                    || message.contains("connection refused") || message.contains("econnrefused")
                    || message.contains("not found")) {
                return Outcome.of("not_found", data, JsonUtil.simpleError("ERR_SOCKET_NOT_FOUND",
                        "Socket " + address + " does not exist or is not listening: " + e.getMessage()));
            }
            return Outcome.of("target_exception", data, JsonUtil.errorObject(e));
        } catch (Throwable t) {
            data.put("connected", false);
            return Outcome.of("target_exception", data, JsonUtil.errorObject(t));
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static int resolveType(String sockType) {
        switch (sockType) {
            case "dgram":
            case "datagram":
                return LocalSocket.SOCKET_DGRAM;
            case "seqpacket":
                return LocalSocket.SOCKET_SEQPACKET;
            default:
                return LocalSocket.SOCKET_STREAM;
        }
    }

    private static LocalSocketAddress.Namespace resolveNamespace(String namespace) {
        switch (namespace) {
            case "filesystem":
                return LocalSocketAddress.Namespace.FILESYSTEM;
            case "reserved":
                return LocalSocketAddress.Namespace.RESERVED;
            default:
                return LocalSocketAddress.Namespace.ABSTRACT;
        }
    }
}