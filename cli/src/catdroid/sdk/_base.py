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
        observe_delay_ms: int = 0,
        observe_filters: list[str] | None = None,
    ) -> None:
        import catdroid.sdk.session as _session_mod

        self.adb = _session_mod.AdbClient(serial=serial, user_id=user_id)
        self.serial = self.adb.serial
        self.alias = alias or "default"
        self.user_id = user_id
        self.pkg = _session_mod.state.resolve_package(self.serial, pkg=pkg, alias=alias, user_id=user_id)
        self.timeout_s = timeout_s
        self.observe_delay_ms = max(0, int(observe_delay_ms))
        self.observe_filters = [str(f).strip() for f in (observe_filters or []) if str(f).strip()]
        self.agent = _session_mod.AgentClient(self.adb, self.pkg)

    def _call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
        observe_delay_ms: int | None = None,
        observe_filters: list[str] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        call_timeout = timeout_s if timeout_s is not None else self.timeout_s
        if not observe:
            return self.agent.request(op, params, timeout_s=call_timeout)

        delay_ms = self.observe_delay_ms if observe_delay_ms is None else max(0, int(observe_delay_ms))
        filters = self.observe_filters if observe_filters is None else [str(f).strip() for f in observe_filters if str(f).strip()]
        obs_kwargs: dict[str, Any] = {"observe_pkg": observe_pkg}
        if delay_ms > 0:
            obs_kwargs["delay_ms"] = delay_ms
        if filters:
            obs_kwargs["extra_filters"] = filters
        with _session_mod.ObservationSession(self.adb, **obs_kwargs) as obs:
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

    @property
    def transport(self) -> Any:
        return getattr(self.adb, "transport", self.adb)

    @property
    def inventory(self) -> Any:
        return getattr(self.adb, "inventory", self.adb)

    @property
    def lockscreen(self) -> Any:
        return getattr(self.adb, "lockscreen", self.adb)

    @property
    def installer(self) -> Any:
        return getattr(self.adb, "installer", self.adb)

    @property
    def ui_driver(self) -> Any:
        from catdroid.adb.ui_driver import UiDriver

        return UiDriver(self.adb)
