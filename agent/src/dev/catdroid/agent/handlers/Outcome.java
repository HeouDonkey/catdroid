package dev.catdroid.agent.handlers;

import org.json.JSONObject;

/**
 * Shared handler outcome: canonical outcome string, data payload, and optional error object.
 */
public final class Outcome {

    public final String outcome;
    public final JSONObject data;
    public final JSONObject error;

    public Outcome(String outcome, JSONObject data, JSONObject error) {
        this.outcome = outcome;
        this.data = data;
        this.error = error;
    }

    public static Outcome allowed(JSONObject data) {
        return new Outcome("allowed", data, null);
    }

    public static Outcome of(String outcome, JSONObject data, JSONObject error) {
        return new Outcome(outcome, data, error);
    }
}