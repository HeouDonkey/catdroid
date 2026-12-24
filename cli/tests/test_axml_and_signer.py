"""Tests verifying pure-Python AXML synthesis, ZIP alignment, and APK Sig v2 against SDK tools."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pytest

from catdroid.spawn import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
    build_probe_apk,
    parse_intent_filter_spec,
)
from catdroid.spawn.apk_builder import load_agent_dex


def test_agent_dex_is_within_budget() -> None:
    """The bundled agent must stay at or below the 200 KB DEX budget."""
    dex = load_agent_dex()
    assert dex[:4] == b"dex\n"
    assert len(dex) <= 200_000, f"agent DEX is {len(dex)} bytes, budget is 200000"


def test_bundled_catdroid_api_jar() -> None:
    """M3 ships a tiny compile-only jar exposing ProbeContext to dex.run snippets."""
    from catdroid.dex.compiler import API_JAR_PATH

    assert API_JAR_PATH.is_file(), f"missing {API_JAR_PATH}; run scripts/build_agent.py"
    with zipfile.ZipFile(API_JAR_PATH) as jar:
        names = jar.namelist()
    assert "dev/catdroid/agent/api/ProbeContext.class" in names


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        pytest.skip(f"{name} not available on PATH")
    return path


def test_default_zero_perm_probe_apk() -> None:
    aapt2 = _require_tool("aapt2")
    apksigner = _require_tool("apksigner")
    zipalign = _require_tool("zipalign")

    spec = ManifestSpec()
    apk_bytes, meta = build_probe_apk(spec)
    assert meta["package_name"] == "dev.catdroid.agent"
    assert meta["target_sdk"] == 29
    # Budget: agent DEX (<=200 KB, see test_agent_dex_is_within_budget) plus manifest, resources
    # and signature.
    assert meta["size_bytes"] < 210_000
    assert meta["permissions"] == []

    with tempfile.TemporaryDirectory() as tmp:
        apk_path = Path(tmp) / "default.apk"
        apk_path.write_bytes(apk_bytes)

        badging = subprocess.check_output([aapt2, "dump", "badging", str(apk_path)], text=True)
        assert "package: name='dev.catdroid.agent'" in badging
        assert "minSdkVersion:'29'" in badging
        assert "targetSdkVersion:'29'" in badging
        assert "uses-permission:" not in badging

        xmltree = subprocess.check_output(
            [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk_path)],
            text=True,
        )
        assert "dev.catdroid.agent.catdroid.bootstrap" in xmltree
        assert "dev.catdroid.agent.catdroid.sink" in xmltree
        assert "screenOrientation" not in xmltree

        # M2 trampoline: survivor of onActivityResult must not be noHistory=true (BAL bypass).
        trampoline = xmltree.split("dev.catdroid.agent.TrampolineActivity", 1)[1].split("E: activity", 1)[0]
        assert "android:exported(0x01010010)=true" in trampoline
        assert "android:noHistory(0x0101022d)=false" in trampoline
        assert "android:excludeFromRecents(0x01010017)=true" in trampoline
        assert "android:taskAffinity(0x01010012)=\"\"" in trampoline
        # M2 sink service: always exported so bind/msg probes work without a filter argument.
        service_block = xmltree.split("dev.catdroid.agent.sink.ProbeService", 1)[1].split("E: ", 1)[0]
        assert "android:exported(0x01010010)=true" in service_block

        subprocess.run([zipalign, "-c", "4", str(apk_path)], check=True)
        verify = subprocess.check_output(
            [apksigner, "verify", "--verbose", "--print-certs", str(apk_path)],
            text=True,
        )
        assert "Verified using v2 scheme (APK Signature Scheme v2): true" in verify


def test_morphed_custom_probe_apk() -> None:
    aapt2 = _require_tool("aapt2")
    apksigner = _require_tool("apksigner")
    zipalign = _require_tool("zipalign")

    flt = parse_intent_filter_spec(
        "action=dev.catdroid.TEST,scheme=catdroid,host=open,pathPrefix=/p",
        default_category=True,
    )
    spec = ManifestSpec(
        package_name="com.test.spoof",
        version_code=7,
        version_name="1.2.3",
        min_sdk=26,
        target_sdk=27,
        debuggable=True,
        permissions=["android.permission.CAMERA", "android.permission.INTERNET"],
        custom_permissions=[
            CustomPermissionSpec(name="com.test.spoof.PERM_A", protection_level="signature")
        ],
        queries_packages=["com.android.shell"],
        queries_actions=["android.intent.action.VIEW"],
        queries_authorities=["settings"],
        meta_data=[MetaDataSpec(name="catdroid.tag", value="spoof-1")],
        activity_filters=[flt],
        receiver_filters=[
            IntentFilterSpec(actions=["com.target.EVENT"], priority=100),
        ],
        sink_authority="com.test.spoof.custom_sink",
    )
    apk_bytes, meta = build_probe_apk(spec, fresh_key=True)
    assert meta["package_name"] == "com.test.spoof"
    assert meta["target_sdk"] == 27

    with tempfile.TemporaryDirectory() as tmp:
        apk_path = Path(tmp) / "spoof.apk"
        apk_path.write_bytes(apk_bytes)

        badging = subprocess.check_output([aapt2, "dump", "badging", str(apk_path)], text=True)
        assert "package: name='com.test.spoof' versionCode='7' versionName='1.2.3'" in badging
        assert "minSdkVersion:'26'" in badging
        assert "targetSdkVersion:'27'" in badging
        assert "uses-permission: name='android.permission.CAMERA'" in badging
        assert "uses-permission: name='android.permission.INTERNET'" in badging

        xmltree = subprocess.check_output(
            [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk_path)],
            text=True,
        )
        assert "com.test.spoof.catdroid.bootstrap" in xmltree
        assert "com.test.spoof.custom_sink" in xmltree
        assert "com.android.shell" in xmltree
        assert "dev.catdroid.TEST" in xmltree
        assert "com.test.spoof.PERM_A" in xmltree
        assert "catdroid.tag" in xmltree

        subprocess.run([zipalign, "-c", "4", str(apk_path)], check=True)
        verify = subprocess.check_output(
            [apksigner, "verify", "--verbose", "--print-certs", str(apk_path)],
            text=True,
        )
        assert "Verified using v2 scheme (APK Signature Scheme v2): true" in verify
