package dev.catdroid.examples;

import android.os.IBinder;
import android.os.RemoteException;

import dev.catdroid.agent.api.ProbeContext;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * ProbeContext DEX template: hidden-API exemption, ServiceManager lookup, handle registry.
 *
 * <pre>
 * catdroid dex run --file examples/dex_service_probe.java \
 *   --class dev.catdroid.examples.ServiceProbe --arg service=activity --json
 * </pre>
 *
 * Entrypoint shape A: {@code public static JSONObject run(ProbeContext)}.
 */
public final class ServiceProbe {

    private ServiceProbe() {
    }

    public static JSONObject run(ProbeContext ctx) throws JSONException {
        String service = ctx.args().optString("service", "activity");
        JSONObject out = new JSONObject();
        out.put("service", service);
        out.put("probe_package", ctx.packageName());
        out.put("epoch", ctx.epoch());

        // Hidden-API access (ServiceManager) needs the exemption on Android 9+.
        out.put("hidden_api_exempt", ctx.ensureHiddenApiExempt());

        IBinder binder = ctx.getService(service);
        if (binder == null) {
            out.put("found", false);
            ctx.log("service not visible to the sandbox: " + service);
            return out;
        }

        out.put("found", true);
        out.put("alive", binder.pingBinder());
        try {
            out.put("descriptor", binder.getInterfaceDescriptor());
        } catch (RemoteException e) {
            out.put("descriptor_error", e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        String handle = ctx.registerBinder(binder, "dex:service:" + service);
        out.put("handle", handle);
        ctx.log("registered handle " + handle + " for " + service);
        return out;
    }
}