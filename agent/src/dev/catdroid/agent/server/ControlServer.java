package dev.catdroid.agent.server;

import android.net.Credentials;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Process;
import android.util.Log;

import dev.catdroid.agent.AgentRuntime;
import dev.catdroid.agent.util.JsonUtil;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Abstract UNIX domain socket server enforcing peer UID verification before parsing requests.
 *
 * <p>Supports streaming: the emitter writes <code>{"type":"event"}</code> NDJSON frames to the same
 * connection while the dispatch thread handles a long-running operation, then the final
 * <code>{"type":"result"}</code> frame.</p>
 *
 * <p>Connections are keep-alive: after a result frame the socket stays open and the client may
 * pipeline further NDJSON request lines until it closes (EOF), sends a malformed line, or the
 * agent hits a write failure.</p>
 */
public final class ControlServer {

    private static final int SHELL_UID = 2000;
    private static final int ROOT_UID = 0;
    private static final int MAX_LINE_CHARS = 16 * 1024 * 1024;

    private final AgentRuntime runtime;
    private final CommandRouter router;
    private volatile boolean listening;
    private Thread acceptThread;

    public ControlServer(AgentRuntime runtime) {
        this.runtime = runtime;
        this.router = new CommandRouter(runtime);
    }

    public synchronized void start() {
        if (acceptThread != null) {
            return;
        }
        acceptThread = new Thread(this::runAcceptLoop, "catdroid-socket");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public boolean isListening() {
        return listening;
    }

    private void runAcceptLoop() {
        LocalServerSocket serverSocket = null;
        try {
            serverSocket = new LocalServerSocket(runtime.getSocketName());
            listening = true;
            while (!Thread.currentThread().isInterrupted()) {
                LocalSocket client = serverSocket.accept();
                if (!isPeerAuthorized(client)) {
                    closeQuietly(client);
                    continue;
                }
                runtime.getExecutor().execute(() -> handleClient(client));
            }
        } catch (IOException e) {
            Log.e(AgentRuntime.TAG, "ControlServer failed on socket " + runtime.getSocketName(), e);
        } finally {
            listening = false;
            if (serverSocket != null) {
                try {
                    serverSocket.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private boolean isPeerAuthorized(LocalSocket client) {
        try {
            Credentials creds = client.getPeerCredentials();
            if (creds == null) {
                return false;
            }
            int peerUid = creds.getUid();
            if (peerUid == SHELL_UID || peerUid == ROOT_UID || peerUid == Process.myUid()) {
                return true;
            }
            Log.w(AgentRuntime.TAG, "Rejected unauthorized peer uid=" + peerUid + " pid=" + creds.getPid());
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    private void handleClient(LocalSocket client) {
        try (LocalSocket sock = client;
             BufferedReader reader = new BufferedReader(
                     new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8), 8192);
             BufferedWriter writer = new BufferedWriter(
                     new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), 8192)) {

            // Keep-alive NDJSON control channel: one connection serves many requests until EOF,
            // a malformed line, or a write failure (client disconnected).
            while (true) {
                String line;
                try {
                    line = readBoundedLine(reader);
                } catch (IOException e) {
                    // An oversized line leaves the stream unparseable; drop the connection.
                    Log.w(AgentRuntime.TAG, "Dropping client after oversized request line", e);
                    break;
                }
                if (line == null) {
                    break;
                }
                if (line.trim().isEmpty()) {
                    continue;
                }

                JSONObject req;
                try {
                    req = new JSONObject(line);
                } catch (JSONException e) {
                    writeFrame(writer, router.buildResult("unknown", false, "error", 0L, null,
                            JsonUtil.simpleError("ERR_BAD_JSON", e.getMessage())));
                    break;
                }

                String id = req.optString("id", "unknown");
                final AtomicBoolean closed = new AtomicBoolean(false);
                EventEmitter emitter = data -> {
                    if (closed.get()) {
                        return;
                    }
                    writeFrame(writer, router.buildEvent(id, data), closed);
                };

                JSONObject response;
                try {
                    response = router.dispatch(req, emitter);
                } catch (Throwable t) {
                    response = router.buildResult(id, false, "error", 0L, null, JsonUtil.errorObject(t));
                }
                try {
                    writeFrame(writer, response);
                } catch (IOException e) {
                    break;
                }
                // Silence late events from this request before the writer is reused for the next one.
                closed.set(true);
            }
        } catch (Throwable t) {
            Log.e(AgentRuntime.TAG, "Client handling error", t);
        }
    }

    private String readBoundedLine(BufferedReader reader) throws IOException {
        StringBuilder sb = new StringBuilder();
        int ch;
        while ((ch = reader.read()) != -1) {
            if (ch == '\n') {
                break;
            }
            if (ch == '\r') {
                continue;
            }
            if (sb.length() >= MAX_LINE_CHARS) {
                throw new IOException("Request line exceeds maximum length");
            }
            sb.append((char) ch);
        }
        if (ch == -1 && sb.length() == 0) {
            return null;
        }
        return sb.toString();
    }

    private static void writeFrame(BufferedWriter writer, JSONObject frame) throws IOException {
        synchronized (writer) {
            writer.write(frame.toString());
            writer.write('\n');
            writer.flush();
        }
    }

    private static void writeFrame(BufferedWriter writer, JSONObject frame, AtomicBoolean closed) {
        try {
            writeFrame(writer, frame);
        } catch (IOException e) {
            closed.set(true);
        }
    }

    private static void closeQuietly(LocalSocket sock) {
        try {
            sock.close();
        } catch (IOException ignored) {
        }
    }
}