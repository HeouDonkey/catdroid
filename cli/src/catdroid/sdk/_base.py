"""Session construction, context management, and the shared ``_call`` transport helper."""

from __future__ import annotations

from typing import Any


class _SessionBase:
    """Owns the ADB client, probe identity, and the NDJSON ``AgentClient`` for one device."""

    def __init__(
        self,
        *,
        serial: str | None = None,
        pkg: str | None = None,
        alias: str | None = None,
        timeout_s: float = 10.0,
        user_id: int | None = None,
    ) -> None:
        import catdroid.sdk.session as _session_mod

        self.adb = _session_mod.AdbClient(serial=serial, user_id=user_id)
        self.serial = self.adb.serial
        self.alias = alias or "default"
        self.user_id = user_id
        self.pkg = _session_mod.state.resolve_package(self.serial, pkg=pkg, alias=alias, user_id=user_id)
        self.timeout_s = timeout_s
        self.agent = _session_mod.AgentClient(self.adb, self.pkg)

    def _call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        call_timeout = timeout_s if timeout_s is not None else self.timeout_s
        if not observe:
            return self.agent.request(op, params, timeout_s=call_timeout)

        with _session_mod.ObservationSession(self.adb, observe_pkg=observe_pkg) as obs:
            res = self.agent.request(op, params, timeout_s=call_timeout)
            res["observation"] = obs.collect()
            return res

    def ping(self, *, observe: bool = False, observe_pkg: str | None = None) -> dict[str, Any]:
        return self._call("ping", {}, observe=observe, observe_pkg=observe_pkg)

    def close(self) -> None:
        """Release the agent's keep-alive socket (if any). The session stays usable afterwards."""
        close_agent = getattr(getattr(self, "agent", None), "close", None)
        if callable(close_agent):
            close_agent()

    def __enter__(self) -> _SessionBase:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
