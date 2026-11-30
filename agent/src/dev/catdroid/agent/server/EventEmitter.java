package dev.catdroid.agent.server;

import org.json.JSONObject;

/**
 * Callback used by streaming operations to emit NDJSON event frames before the final result.
 */
public interface EventEmitter {

    EventEmitter NOOP = data -> {
    };

    void emit(JSONObject data);

    default boolean isCancelled() {
        return false;
    }
}