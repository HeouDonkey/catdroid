"""Unit tests for dumpsys package surface parser and sandbox visibility merging."""

from __future__ import annotations

from catdroid.adb.surface import merge_sandbox_visibility, parse_dumpsys_package

SAMPLE_DUMPSYS = """\
Activity Resolver Table:
  Schemes:
      catdroid:
        12ab34c com.example.target/.DeepLinkActivity filter 55ff11
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Category: "android.intent.category.BROWSABLE"
          Scheme: "catdroid"
          Authority: "open": -1
          Path: "PatternMatcher{PREFIX: /secret}"

Receiver Resolver Table:
  Non-Data Actions:
      com.example.target.ACTION_PING:
        90b330b com.example.target/.PingReceiver filter 1ca52a6
          Action: "com.example.target.ACTION_PING"

Permissions:
  Permission [com.example.target.INTERNAL] (bd7aef7):
    sourcePackage=com.example.target
    uid=10222 gids=[] type=0 prot=signature

ContentProvider Authorities:
  [com.example.target.files]:
    Provider{b4e4393 com.example.target/.FileProvider}

Packages:
  Package [com.example.target] (738f76e):
    versionCode=12 minSdk=29 targetSdk=35
    versionName=2.1.0
    codePath=/data/app/com.example.target
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    requested permissions:
      android.permission.INTERNET
      android.permission.CAMERA
    User 0:
      runtime permissions:
"""


def test_parse_dumpsys_package_extracts_surface() -> None:
    parsed = parse_dumpsys_package(SAMPLE_DUMPSYS, "com.example.target")
    assert parsed["exists_on_device"] is True
    assert parsed["metadata"]["version_code"] == 12
    assert parsed["metadata"]["min_sdk"] == 29
    assert parsed["metadata"]["target_sdk"] == 35
    assert parsed["metadata"]["version_name"] == "2.1.0"
    assert parsed["metadata"]["allow_backup"] is True
    assert parsed["metadata"]["debuggable"] is False

    assert parsed["defined_permissions"] == [
        {"name": "com.example.target.INTERNAL", "protection": "signature"}
    ]
    assert parsed["requested_permissions"] == [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
    ]
    assert parsed["content_provider_authorities"] == [
        {"authority": "com.example.target.files", "provider": "com.example.target/.FileProvider"}
    ]

    acts = parsed["resolver_components"]["activities"]
    assert len(acts) == 1
    assert acts[0]["component"] == "com.example.target/.DeepLinkActivity"
    flt = acts[0]["intent_filters"][0]
    assert flt["actions"] == ["android.intent.action.VIEW"]
    assert "android.intent.category.BROWSABLE" in flt["categories"]
    assert flt["schemes"] == ["catdroid"]


def test_merge_sandbox_visibility_hidden_and_visible() -> None:
    base = parse_dumpsys_package(SAMPLE_DUMPSYS, "com.example.target")
    hidden = merge_sandbox_visibility(dict(base), {"visible": False})
    assert hidden["sandbox_comparison"]["visible_from_sandbox"] is False
    assert "HIDDEN" in hidden["sandbox_comparison"]["summary"]

    visible = merge_sandbox_visibility(
        dict(base),
        {
            "visible": True,
            "activities": [{"name": "com.example.target.ExportedAct", "exported": True, "enabled": True}],
            "services": [],
            "receivers": [{"name": "com.example.target.PrivReceiver", "exported": False, "enabled": True}],
            "providers": [
                {
                    "name": "com.example.target.FileProvider",
                    "exported": True,
                    "enabled": True,
                    "authority": "com.example.target.files",
                    "grant_uri_permissions": True,
                }
            ],
        },
    )
    comp = visible["sandbox_comparison"]
    assert comp["visible_from_sandbox"] is True
    assert len(comp["exported_components_sandbox"]["activities"]) == 1
    assert len(comp["exported_components_sandbox"]["receivers"]) == 0
    assert comp["exported_components_sandbox"]["providers"][0]["grant_uri_permissions"] is True
