"""Token-budget helpers keeping MCP tool responses inside LLM context windows.

CatDroid probe responses can contain multi-megabyte payloads (base64 DEX blobs, provider
rows, logcat windows, filesystem previews). MCP clients forward every tool result into the
model's context, so the server must bound them deterministically while preserving valid JSON.
"""

from __future__ import annotations

import json
from typing import Any

DEFAULT_MAX_CHARS = 24_000

# (string cap, list cap, dict cap) applied in order until the payload fits the budget.
_SHRINK_STEPS: tuple[tuple[int, int, int], ...] = (
    (8192, 200, 500),
    (2048, 50, 120),
    (512, 20, 40),
    (128, 5, 12),
    (64, 3, 6),
)


# Keys kept ahead of ordinary entries whenever dict_cap slices a wide mapping.
_PROTECTED_KEYS: frozenset[str] = frozenset(
    {
        "ok",
        "outcome",
        "error",
        "data",
        "lease_id",
        "environment_clean",
        "residual_permissions",
        "reused",
        "package_name",
        "serial",
        "alias",
        "code",
        "message",
        "summary_counts",
        "file_provider_paths",
        "path_permissions",
        "manifest_components",
        "compaction",
        "filter_applied",
    }
)


def _json_len(obj: Any) -> int:
    try:
        return len(json.dumps(obj, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        return len(str(obj))


def _prune(obj: Any, *, str_cap: int, list_cap: int, dict_cap: int) -> Any:
    if isinstance(obj, str):
        if len(obj) > str_cap:
            dropped = len(obj) - str_cap
            return f"{obj[:str_cap]}…[{dropped} chars truncated]"
        return obj
    if isinstance(obj, list):
        return [_prune(v, str_cap=str_cap, list_cap=list_cap, dict_cap=dict_cap) for v in obj[:list_cap]]
    if isinstance(obj, dict):
        if len(obj) > dict_cap:
            protected = [(k, v) for k, v in obj.items() if str(k) in _PROTECTED_KEYS]
            other = [(k, v) for k, v in obj.items() if str(k) not in _PROTECTED_KEYS]
            remaining = max(0, dict_cap - len(protected))
            items = [*protected, *other[:remaining]]
        else:
            items = list(obj.items())
        return {
            str(k): _prune(v, str_cap=str_cap, list_cap=list_cap, dict_cap=dict_cap)
            for k, v in items
        }
    if isinstance(obj, tuple):
        return [_prune(v, str_cap=str_cap, list_cap=list_cap, dict_cap=dict_cap) for v in obj[:list_cap]]
    return obj


def _mark(obj: Any, *, original_chars: int) -> Any:
    if isinstance(obj, dict):
        marked = dict(obj)
        marked["_truncated"] = True
        marked.setdefault("_original_chars", original_chars)
        return marked
    if isinstance(obj, list):
        return [*obj, {"_truncated": True, "_original_chars": original_chars}]
    return {"_truncated": True, "_original_chars": original_chars, "value": obj}


def truncate_for_llm(obj: Any, max_chars: int = DEFAULT_MAX_CHARS) -> Any:
    """Bound ``obj`` to roughly ``max_chars`` serialized characters.

    Oversized strings (base64 blobs, file previews, logcat lines), long lists and wide
    dictionaries are progressively pruned until the JSON encoding fits. Trimming always
    preserves a valid JSON structure and marks the result with ``"_truncated": true``.
    """
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    original = _json_len(obj)
    if original <= max_chars:
        return obj

    for str_cap, list_cap, dict_cap in _SHRINK_STEPS:
        pruned = _prune(obj, str_cap=str_cap, list_cap=list_cap, dict_cap=dict_cap)
        candidate = _mark(pruned, original_chars=original)
        if _json_len(candidate) <= max_chars:
            return candidate

    # Last resort: return a small, always-valid summary preserving envelope status fields.
    preview_budget = max(1, min(max_chars // 2, 8_000))
    try:
        preview = json.dumps(obj, ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        preview = str(obj)
    fallback: dict[str, Any] = {
        "_truncated": True,
        "_original_chars": original,
        "_preview": preview[:preview_budget],
    }
    if isinstance(obj, dict):
        for key in ("ok", "outcome"):
            if key in obj:
                fallback[key] = obj[key]
        if "error" in obj:
            fallback["error"] = _prune(
                obj["error"],
                str_cap=max(1, min(preview_budget, 256)),
                list_cap=5,
                dict_cap=6,
            )
    return fallback