"""Reconnaissance CLI surfaces: sandbox visibility, diagnostic spikes, env, filesystem, and surface."""

from __future__ import annotations

from typing import Any

import typer

from catdroid.cli._common import (
    AliasOpt,
    JsonOpt,
    ObserveOpt,
    ObservePkgOpt,
    PkgOpt,
    SerialOpt,
    TimeoutOpt,
)

vis_app = typer.Typer(help="Inspect packages and Intent resolution from the zero-permission sandbox.")
spike_app = typer.Typer(help="Diagnostic capability spikes for target Android ART versions.")


@vis_app.command("packages")
def vis_packages(
    ctx: typer.Context,
    filter_str: str = typer.Option("", "--filter", help="Substring filter on package name"),
    third_party: bool = typer.Option(False, "--third-party", help="Exclude system apps"),
    limit: int = typer.Option(200, "--limit", help="Maximum returned packages"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Enumerate packages visible from the zero-permission sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).vis_packages(
            filter_str=filter_str, third_party_only=third_party, limit=limit, observe=opts["observe"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Visible Packages")


@vis_app.command("package")
def vis_package(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package name to inspect from sandbox"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Inspect exported components and permissions of a package from the sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).vis_package(
            target_pkg, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Sandbox Package View: {target_pkg}")


@vis_app.command("resolve")
def vis_resolve(
    ctx: typer.Context,
    kind: str = typer.Option("activity", "--kind", help="activity | service | receiver | provider"),
    action: str = typer.Option("", "--action"),
    data_uri: str = typer.Option("", "--data-uri"),
    mime_type: str = typer.Option("", "--mime-type"),
    category: list[str] = typer.Option([], "--category"),
    target_pkg: str = typer.Option("", "--target-pkg"),
    component: str = typer.Option("", "--component"),
    default_only: bool = typer.Option(False, "--default-only"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Resolve an Intent from the zero-permission sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).vis_resolve(
            kind=kind,
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            categories=list(category),
            target_pkg=target_pkg,
            component=component,
            match_default_only=default_only,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Resolve ({kind})")


@vis_app.command("deeplinks")
def vis_deeplinks(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package whose deep links to probe"),
    launch: bool = typer.Option(False, "--launch", help="Also launch each resolvable URI through the trampoline"),
    limit: int = typer.Option(25, "--limit", help="Maximum sample URIs to probe"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Synthesize sample deep-link URIs for a package and resolve them from the sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).deeplink_probe(
            target_pkg, launch=launch, limit=limit, observe=opts["observe"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Deep Links: {target_pkg}")


@spike_app.command("hidden-api")
def spike_hidden_api(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Run the Android ART HiddenApiBypass + ServiceManager diagnostic spike."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).spike_hidden_api(observe=opts["observe"])

    _main._run_with_errors(_run, as_json=opts["json"], title="HiddenApiBypass Spike")


def env(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Inspect UID/PID/SELinux context, granted permissions, and sandbox dirs from the probe."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe, observe_pkg=observe_pkg
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).env(observe=opts["observe"], observe_pkg=opts["observe_pkg"])

    _main._run_with_errors(_run, as_json=opts["json"], title="Sandbox Environment")


def fs(
    ctx: typer.Context,
    paths: list[str] = typer.Argument(..., help="One or more device paths to probe from the sandbox"),
    read_bytes: int = typer.Option(0, "--read-bytes", help="Preview up to N bytes (max 65536)"),
    list_dir: bool = typer.Option(False, "--list-dir", help="List up to 100 entries for directories"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    json_out: JsonOpt = False,
) -> None:
    """Probe filesystem existence, mode, symlinks, access, and content preview from the sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).fs_check(
            list(paths), read_bytes=read_bytes, list_dir=list_dir, observe=opts["observe"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Sandbox Filesystem Probe")


def surface(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package name to inspect"),
    no_agent: bool = typer.Option(False, "--no-agent", help="Skip sandbox vis.package comparison"),
    no_manifest: bool = typer.Option(
        False, "--no-manifest", help="Skip pulling/decoding the APK's binary AndroidManifest.xml"
    ),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Dual-perspective attack surface overview (ADB dumpsys metadata + sandbox visibility diff)."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out)

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).surface(
            target_pkg, with_agent=not no_agent, with_manifest=not no_manifest
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Attack Surface: {target_pkg}")


def register_recon_commands(app: typer.Typer) -> None:
    """Attach the top-level ``env``, ``fs``, and ``surface`` commands to the root Typer app."""
    app.command()(env)
    app.command()(fs)
    app.command()(surface)
