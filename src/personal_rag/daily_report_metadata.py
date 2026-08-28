"""Daily report metadata review workflow with explicit human approval."""

from __future__ import annotations

import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from personal_rag.daily_report_index import make_daily_scan_binding, scan_daily_reports
from personal_rag.safety import contains_sensitive
from personal_rag.source_policy import load_bounded_frontmatter

TASK5_APPROVED_HEAD = "ebabb0646f0dc3cf0f62b9460a4a00afc22af2fa"

MAX_SELECTION_JSON_BYTES = 1 * 1024 * 1024
MAX_PLAN_JSON_BYTES = 4 * 1024 * 1024
MAX_APPROVAL_JSON_BYTES = 64 * 1024
MAX_RECEIPT_JSON_BYTES = 4 * 1024 * 1024
MAX_JOURNAL_JSON_BYTES = 8 * 1024 * 1024
MAX_TARGET_BYTES = 10 * 1024 * 1024
MAX_BACKUP_BYTES = MAX_TARGET_BYTES

LOCK_BASENAME = ".pkb-daily-metadata.lock"
TRANSACTION_ROOT_BASENAME = ".pkb-daily-metadata-transactions"

_TOPIC_ROUTE = "03_Topics/AI"
_REPORT_ROUTES = ("04_Outputs/报告/草稿", "04_Outputs/报告/已完成")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REVIEW_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_SELECTION_TOP_KEYS = {"schema", "selections"}
_SELECTION_ENTRY_KEYS = {
    "kind",
    "locator",
    "daily_report_items",
    "topic_locator",
    "replace_existing",
}
_PLAN_TOP_KEYS = {
    "schema",
    "selection_locator",
    "selection_sha256",
    "scan_binding_sha256",
    "selections",
    "target_before_sha256",
    "target_after_sha256",
    "plan_sha256",
    "write_performed",
}
_APPROVAL_TOP_KEYS = {
    "schema",
    "plan_sha256",
    "review_id",
    "reviewed_on",
    "decision",
    "approval_sha256",
}
_RECEIPT_TOP_KEYS = {
    "schema",
    "review_status",
    "plan_sha256",
    "approval_sha256",
    "scan_binding_sha256",
    "review_id",
    "reviewed_on",
    "entries",
    "receipt_sha256",
}
_RECEIPT_ENTRY_KEYS = {
    "kind",
    "locator",
    "before_sha256",
    "after_sha256",
    "daily_report_items",
    "topic_locator",
}


class MetadataError(RuntimeError):
    """Fixed operational error for metadata workflow."""

    code: Literal[
        "daily_metadata_invalid_arguments",
        "daily_metadata_input_invalid",
        "daily_metadata_read_failed",
        "daily_metadata_binding_invalid",
        "daily_metadata_review_required",
        "daily_metadata_conflict",
        "daily_metadata_receipt_invalid",
        "daily_metadata_write_failed",
        "daily_metadata_concurrent_change",
        "daily_metadata_cleanup_failed",
        "daily_metadata_rollback_failed",
        "daily_metadata_recovery_required",
        "daily_metadata_cli_failed",
        "daily_metadata_busy",
        "daily_metadata_lock_failed",
        "daily_metadata_size_limit_exceeded",
    ]

    _MESSAGES = {
        "daily_metadata_invalid_arguments": "daily metadata invalid arguments",
        "daily_metadata_input_invalid": "daily metadata input invalid",
        "daily_metadata_read_failed": "daily metadata read failed",
        "daily_metadata_binding_invalid": "daily metadata binding invalid",
        "daily_metadata_review_required": "daily metadata review required",
        "daily_metadata_conflict": "daily metadata conflict",
        "daily_metadata_receipt_invalid": "daily metadata receipt invalid",
        "daily_metadata_write_failed": "daily metadata write failed",
        "daily_metadata_concurrent_change": "daily metadata concurrent change",
        "daily_metadata_cleanup_failed": "daily metadata cleanup failed",
        "daily_metadata_rollback_failed": "daily metadata rollback failed",
        "daily_metadata_recovery_required": "daily metadata recovery required",
        "daily_metadata_cli_failed": "daily metadata cli failed",
        "daily_metadata_busy": "daily metadata busy",
        "daily_metadata_lock_failed": "daily metadata lock failed",
        "daily_metadata_size_limit_exceeded": "daily metadata size limit exceeded",
    }

    def __init__(self, code: str) -> None:
        if code not in self._MESSAGES:
            raise ValueError(f"unknown metadata error code: {code}")
        self.code = code  # type: ignore[assignment]
        super().__init__(code)


def _read_bounded_bytes(path: Path, cap: int) -> bytes:
    """Read at most cap bytes; a single extra byte fails the size gate."""
    if cap <= 0:
        raise ValueError("cap must be positive")
    try:
        with path.open("rb") as handle:
            data = handle.read(cap + 1)
    except OSError:
        raise MetadataError("daily_metadata_read_failed") from None
    if len(data) > cap:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    return data


def _read_bounded_json(path: Path, cap: int) -> bytes:
    """Read at most cap bytes; fail if file exceeds cap."""
    try:
        return _read_bounded_bytes(path, cap)
    except MetadataError:
        raise
    except Exception:
        raise MetadataError("daily_metadata_read_failed") from None


def _load_bounded_json(path: Path, cap: int) -> dict:
    """Load bounded JSON as a single dict object, UTF-8 no BOM, no unknown keys."""
    data = _read_bounded_json(path, cap)
    return _decode_bounded_json(data, cap)


def _decode_bounded_json(data: bytes, cap: int) -> dict:
    """Decode bounded JSON bytes: size gate, no BOM, UTF-8, one object."""
    if len(data) > cap:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    if data.startswith(b'\xef\xbb\xbf'):
        raise MetadataError("daily_metadata_input_invalid")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MetadataError("daily_metadata_input_invalid") from None

    def reject_duplicate_members(pairs):
        decoded = {}
        for key, value in pairs:
            if key in decoded:
                raise MetadataError("daily_metadata_input_invalid")
            decoded[key] = value
        return decoded

    try:
        obj = json.loads(text, object_pairs_hook=reject_duplicate_members)
    except json.JSONDecodeError:
        raise MetadataError("daily_metadata_input_invalid") from None
    if not isinstance(obj, dict):
        raise MetadataError("daily_metadata_input_invalid")
    return obj


def _read_bounded_verified(
    path: Path, cap: int, *, code: str = "daily_metadata_concurrent_change"
) -> bytes:
    """Bounded read of an existing ordinary file whose identity is re-checked
    immediately before and after the read; the parent identity is bound too."""
    parent_before = _require_ordinary_dir(path.parent, code=code)
    before = _file_identity(path, code=code)
    data = _read_bounded_bytes(path, cap)
    after = _file_identity(path, code=code)
    parent_after = _require_ordinary_dir(path.parent, code=code)
    if before != after or parent_before != parent_after:
        raise MetadataError(code)
    return data


def _load_bounded_json_verified(
    path: Path, cap: int, *, code: str = "daily_metadata_concurrent_change"
) -> dict:
    """Load bounded JSON whose file identity is re-checked around the read."""
    data = _read_bounded_verified(path, cap, code=code)
    return _decode_bounded_json(data, cap)


def _load_artifact_json_source(source: Path | bytes, cap: int) -> dict:
    """Decode a frozen raw observation or perform one verified direct load."""
    if type(source) is bytes:
        return _decode_bounded_json(source, cap)
    return _load_bounded_json_verified(Path(source), cap)


def _require_exact_keys(obj: object, keys: set[str], *, code: str) -> dict:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise MetadataError(code)
    return obj


def _require_sha256(value: object, *, code: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise MetadataError(code)
    return value


def _require_review_id(value: object, *, code: str) -> str:
    if type(value) is not str or not _REVIEW_ID_PATTERN.fullmatch(value):
        raise MetadataError(code)
    if "@" in value or "/" in value or "\\" in value:
        raise MetadataError(code)
    if contains_sensitive(value):
        raise MetadataError(code)
    return value


def _raw_locator_parts(locator: object, *, code: str) -> tuple[str, ...]:
    """Validate a portable, forward-slash-only relative locator without letting
    pathlib normalize away empty, dot, or dot-dot segments."""
    if not isinstance(locator, str) or not locator:
        raise MetadataError(code)
    if (
        locator.startswith("/")
        or "\\" in locator
        or ":" in locator
        or any(ord(char) < 32 or ord(char) == 127 for char in locator)
    ):
        raise MetadataError(code)
    parts = tuple(locator.split("/"))
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise MetadataError(code)
    return parts


def _validate_review_locator(
    locator: object, *, suffix: str, code: str = "daily_metadata_input_invalid"
) -> str:
    parts = _raw_locator_parts(locator, code=code)
    assert isinstance(locator, str)
    if LOCK_BASENAME in parts or TRANSACTION_ROOT_BASENAME in parts:
        raise MetadataError(code)
    if not parts[-1].endswith(suffix) or parts[-1] == suffix:
        raise MetadataError(code)
    return locator


def _validate_target_locator_syntax(
    locator: object,
    *,
    kind: str | None = None,
    code: str = "daily_metadata_input_invalid",
) -> str:
    parts = _raw_locator_parts(locator, code=code)
    assert isinstance(locator, str)
    if not parts[-1].endswith(".md") or parts[-1] == ".md":
        raise MetadataError(code)
    is_topic = locator.startswith(_TOPIC_ROUTE + "/")
    is_report = any(locator.startswith(route + "/") for route in _REPORT_ROUTES)
    if kind == "topic" and not is_topic:
        raise MetadataError(code)
    if kind == "report" and not is_report:
        raise MetadataError(code)
    if kind is None and not (is_topic or is_report):
        raise MetadataError(code)
    return locator


def _selection_projection(
    selections: tuple[MetadataSelection, ...] | list[MetadataSelection],
) -> dict:
    return {
        "schema": "pkb-daily-metadata-selection-v1",
        "selections": [
            {
                "kind": selection.kind,
                "locator": selection.locator,
                "daily_report_items": list(selection.daily_report_items),
                "topic_locator": selection.topic_locator,
                "replace_existing": selection.replace_existing,
            }
            for selection in selections
        ],
    }


def _parse_target_hash_pairs(
    raw: object, selections: tuple[MetadataSelection, ...], *, code: str
) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, list) or len(raw) != len(selections):
        raise MetadataError(code)
    pairs: list[tuple[str, str]] = []
    for ordinal, pair in enumerate(raw):
        if not isinstance(pair, list) or len(pair) != 2:
            raise MetadataError(code)
        locator, digest = pair
        if not isinstance(locator, str) or locator != selections[ordinal].locator:
            raise MetadataError(code)
        pairs.append((locator, _require_sha256(digest, code=code)))
    return tuple(pairs)


def _parse_receipt_entries(raw: object) -> tuple[MetadataReceiptEntry, ...]:
    code = "daily_metadata_receipt_invalid"
    if not isinstance(raw, list):
        raise MetadataError(code)
    entries: list[MetadataReceiptEntry] = []
    seen_locators: set[str] = set()
    seen_topic_ids: set[str] = set()
    for raw_entry in raw:
        entry = _require_exact_keys(raw_entry, _RECEIPT_ENTRY_KEYS, code=code)
        kind = entry["kind"]
        if kind not in {"topic", "report"}:
            raise MetadataError(code)
        locator = _validate_target_locator_syntax(entry["locator"], kind=kind, code=code)
        if locator in seen_locators:
            raise MetadataError(code)
        seen_locators.add(locator)
        raw_items = entry["daily_report_items"]
        if not isinstance(raw_items, list):
            raise MetadataError(code)
        items: list[str] = []
        seen_in_list: set[str] = set()
        for item_id in raw_items:
            if not isinstance(item_id, str) or not item_id or item_id in seen_in_list:
                raise MetadataError(code)
            seen_in_list.add(item_id)
            items.append(item_id)
        if kind == "topic":
            for item_id in items:
                if item_id in seen_topic_ids:
                    raise MetadataError(code)
                seen_topic_ids.add(item_id)
        topic_locator = entry["topic_locator"]
        if topic_locator is not None:
            topic_locator = _validate_target_locator_syntax(
                topic_locator, kind="topic", code=code
            )
        if kind == "topic":
            if not items or topic_locator is not None:
                raise MetadataError(code)
        elif bool(items) == (topic_locator is not None):
            raise MetadataError(code)
        entries.append(
            MetadataReceiptEntry(
                kind=kind,
                locator=locator,
                before_sha256=_require_sha256(entry["before_sha256"], code=code),
                after_sha256=_require_sha256(entry["after_sha256"], code=code),
                daily_report_items=tuple(items),
                topic_locator=topic_locator,
            )
        )
    return tuple(entries)


def _load_plan(source: Path | bytes) -> MetadataReviewPlan:
    """Load a closed plan and verify every embedded and self-hash binding."""
    code = "daily_metadata_input_invalid"
    obj = _require_exact_keys(
        _load_artifact_json_source(source, MAX_PLAN_JSON_BYTES),
        _PLAN_TOP_KEYS,
        code=code,
    )
    if obj["schema"] != "pkb-daily-metadata-plan-v1":
        raise MetadataError(code)
    selection_locator = _validate_review_locator(
        obj["selection_locator"], suffix=".selection.json", code=code
    )
    selection_sha256 = _require_sha256(obj["selection_sha256"], code=code)
    scan_binding_sha256 = _require_sha256(obj["scan_binding_sha256"], code=code)
    stored_plan_sha256 = _require_sha256(obj["plan_sha256"], code=code)
    if obj["write_performed"] is not False:
        raise MetadataError(code)
    selections = tuple(
        _parse_selections(
            {
                "schema": "pkb-daily-metadata-selection-v1",
                "selections": obj["selections"],
            },
            None,
        )
    )
    target_before = _parse_target_hash_pairs(
        obj["target_before_sha256"], selections, code=code
    )
    target_after = _parse_target_hash_pairs(
        obj["target_after_sha256"], selections, code=code
    )
    expected_selection_sha256 = _compute_sha256(
        _canonical_json_bytes(_selection_projection(selections))
    )
    if selection_sha256 != expected_selection_sha256:
        raise MetadataError("daily_metadata_concurrent_change")
    draft = MetadataReviewPlan(
        schema="pkb-daily-metadata-plan-v1",
        selection_locator=selection_locator,
        selection_sha256=selection_sha256,
        scan_binding_sha256=scan_binding_sha256,
        selections=selections,
        target_before_sha256=target_before,
        target_after_sha256=target_after,
        plan_sha256=stored_plan_sha256,
        write_performed=False,
    )
    expected_plan_sha256 = _compute_sha256(
        _canonical_json_bytes(_plan_hash_projection(draft))
    )
    if stored_plan_sha256 != expected_plan_sha256:
        raise MetadataError("daily_metadata_concurrent_change")
    return draft


def _load_approval(source: Path | bytes) -> MetadataApproval:
    """Load a closed approval, require approve, and verify its self-hash."""
    code = "daily_metadata_input_invalid"
    obj = _require_exact_keys(
        _load_artifact_json_source(source, MAX_APPROVAL_JSON_BYTES),
        _APPROVAL_TOP_KEYS,
        code=code,
    )
    if obj["schema"] != "pkb-daily-metadata-approval-v1":
        raise MetadataError(code)
    plan_sha256 = _require_sha256(obj["plan_sha256"], code=code)
    approval_sha256 = _require_sha256(obj["approval_sha256"], code=code)
    review_id = _require_review_id(obj["review_id"], code=code)
    reviewed_on_raw = obj["reviewed_on"]
    if not isinstance(reviewed_on_raw, str):
        raise MetadataError(code)
    try:
        reviewed_on = date.fromisoformat(reviewed_on_raw)
    except ValueError:
        raise MetadataError(code) from None
    if reviewed_on.isoformat() != reviewed_on_raw:
        raise MetadataError(code)
    decision = obj["decision"]
    if not isinstance(decision, str):
        raise MetadataError(code)
    if decision != "approve":
        raise MetadataError("daily_metadata_review_required")
    projection = {
        "schema": "pkb-daily-metadata-approval-v1",
        "plan_sha256": plan_sha256,
        "review_id": review_id,
        "reviewed_on": reviewed_on_raw,
        "decision": decision,
    }
    if approval_sha256 != _compute_sha256(_canonical_json_bytes(projection)):
        raise MetadataError("daily_metadata_concurrent_change")
    return MetadataApproval(
        schema="pkb-daily-metadata-approval-v1",
        plan_sha256=plan_sha256,
        review_id=review_id,
        reviewed_on=reviewed_on,
        decision="approve",
        approval_sha256=approval_sha256,
    )


def _load_receipt(source: Path | bytes) -> MetadataReceipt:
    """Load a closed receipt and verify its complete self-hash projection."""
    code = "daily_metadata_receipt_invalid"
    obj = _require_exact_keys(
        _load_artifact_json_source(source, MAX_RECEIPT_JSON_BYTES),
        _RECEIPT_TOP_KEYS,
        code=code,
    )
    if obj["schema"] != "pkb-daily-metadata-review-v1":
        raise MetadataError(code)
    if obj["review_status"] != "reviewed":
        raise MetadataError(code)
    plan_sha256 = _require_sha256(obj["plan_sha256"], code=code)
    approval_sha256 = _require_sha256(obj["approval_sha256"], code=code)
    scan_binding_sha256 = _require_sha256(obj["scan_binding_sha256"], code=code)
    receipt_sha256 = _require_sha256(obj["receipt_sha256"], code=code)
    review_id = _require_review_id(obj["review_id"], code=code)
    reviewed_on_raw = obj["reviewed_on"]
    if not isinstance(reviewed_on_raw, str):
        raise MetadataError(code)
    try:
        reviewed_on = date.fromisoformat(reviewed_on_raw)
    except ValueError:
        raise MetadataError(code) from None
    if reviewed_on.isoformat() != reviewed_on_raw:
        raise MetadataError(code)
    entries = _parse_receipt_entries(obj["entries"])
    receipt = MetadataReceipt(
        schema="pkb-daily-metadata-review-v1",
        review_status="reviewed",
        plan_sha256=plan_sha256,
        approval_sha256=approval_sha256,
        scan_binding_sha256=scan_binding_sha256,
        review_id=review_id,
        reviewed_on=reviewed_on,
        entries=entries,
        receipt_sha256=receipt_sha256,
    )
    if receipt_sha256 != _compute_sha256(
        _canonical_json_bytes(_receipt_projection(receipt))
    ):
        raise MetadataError("daily_metadata_concurrent_change")
    return receipt


def _load_artifact_snapshot(path: Path, cap: int, loader):
    """Bind a parsed artifact to its parent/leaf identity and raw-byte hash."""
    code = "daily_metadata_concurrent_change"
    observation = _observe_leaf(path, cap, code=code)
    if (
        observation.exists is not True
        or observation.raw is None
        or observation.parent_id is None
        or observation.leaf_id is None
        or observation.sha256 is None
    ):
        raise MetadataError(code)
    value = loader(observation.raw)
    return value, (
        observation.parent_id,
        observation.leaf_id,
        observation.sha256,
    )


def _current_scan_state(vault_root: Path) -> tuple[str, tuple[str, ...]]:
    documents = scan_daily_reports(vault_root)
    return (
        _compute_sha256(make_daily_scan_binding(documents).encode("utf-8")),
        _scan_universe(documents),
    )


def _current_scan_binding_sha256(vault_root: Path) -> str:
    return _current_scan_state(vault_root)[0]


def _require_plan_approval_binding(
    plan: MetadataReviewPlan, approval: MetadataApproval
) -> None:
    if approval.decision != "approve":
        raise MetadataError("daily_metadata_review_required")
    if approval.plan_sha256 != plan.plan_sha256:
        raise MetadataError("daily_metadata_concurrent_change")


def _admit_all_plan_targets(
    vault_root: Path, selections: tuple[MetadataSelection, ...]
) -> tuple[Path, ...]:
    """Complete the admission pass for every embedded locator before any target
    byte is read."""
    return tuple(
        _admit_target_locator(vault_root, selection.locator)
        for selection in selections
    )


def _admit_topic_reference(
    vault_root: Path,
    topic_locator: str,
    *,
    error_code: str = "daily_metadata_input_invalid",
) -> _ObservedLeaf:
    """Admit and observe one referenced topic through the same verified handle."""
    _validate_target_locator_syntax(
        topic_locator,
        kind="topic",
        code=error_code,
    )
    target = _admit_target_locator(vault_root, topic_locator, code=error_code)
    observation = _observe_leaf(target, MAX_TARGET_BYTES, code=error_code)
    if observation.exists is not True or observation.raw is None:
        raise MetadataError(error_code)
    _require_target_semantics(
        observation.raw,
        "topic",
        error_code=error_code,
    )
    return observation


def _observe_admitted_topic_reference(
    target: Path,
    *,
    error_code: str,
) -> _ObservedLeaf:
    """Observe and validate a topic path after the caller admitted the complete
    reference set."""
    observation = _observe_leaf(target, MAX_TARGET_BYTES, code=error_code)
    if observation.exists is not True or observation.raw is None:
        raise MetadataError(error_code)
    _require_target_semantics(
        observation.raw,
        "topic",
        error_code=error_code,
    )
    return observation


def _capture_topic_references(
    vault_root: Path,
    selections: tuple[MetadataSelection, ...] | list[MetadataSelection],
    *,
    error_code: str,
) -> tuple[tuple[str, _ObservedLeaf], ...]:
    """Admit every unique reference before reading any referenced topic bytes,
    then capture them in deterministic first-use order."""
    admitted: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for selection in selections:
        locator = selection.topic_locator
        if locator is None or locator in seen:
            continue
        seen.add(locator)
        _validate_target_locator_syntax(
            locator,
            kind="topic",
            code=error_code,
        )
        admitted.append(
            (locator, _admit_target_locator(vault_root, locator, code=error_code))
        )
    return tuple(
        (
            locator,
            _observe_admitted_topic_reference(target, error_code=error_code),
        )
        for locator, target in admitted
    )


def _capture_verify_snapshot(
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    plan_path: Path,
    approval_path: Path,
    receipt_path: Path,
    expected_scan_binding_sha256: str,
    expected_topic_refs: tuple[tuple[str, _ObservedLeaf], ...] | None = None,
):
    """Capture one complete artifact/scan/target snapshot in dependency order."""
    _verify_dir_identity(
        review_root, review_root_id, "daily_metadata_concurrent_change"
    )
    plan, plan_identity = _load_artifact_snapshot(
        plan_path, MAX_PLAN_JSON_BYTES, _load_plan
    )
    approval, approval_identity = _load_artifact_snapshot(
        approval_path, MAX_APPROVAL_JSON_BYTES, _load_approval
    )
    receipt, receipt_identity = _load_artifact_snapshot(
        receipt_path, MAX_RECEIPT_JSON_BYTES, _load_receipt
    )
    _require_plan_approval_binding(plan, approval)
    expected_receipt = _build_receipt(plan, approval)
    if receipt != expected_receipt:
        raise MetadataError("daily_metadata_concurrent_change")
    if (
        plan.scan_binding_sha256 != expected_scan_binding_sha256
        or receipt.scan_binding_sha256 != expected_scan_binding_sha256
    ):
        raise MetadataError("daily_metadata_concurrent_change")
    scan_before = _current_scan_state(vault_root)
    if scan_before[0] != expected_scan_binding_sha256:
        raise MetadataError("daily_metadata_concurrent_change")
    _require_plan_selections_in_universe(
        plan,
        scan_before[1],
        error_code="daily_metadata_input_invalid",
    )
    target_paths = _admit_all_plan_targets(vault_root, plan.selections)
    topic_refs = _capture_topic_references(
        vault_root,
        plan.selections,
        error_code="daily_metadata_concurrent_change",
    )
    if expected_topic_refs is not None and topic_refs != expected_topic_refs:
        raise MetadataError("daily_metadata_concurrent_change")
    target_snapshot = []
    for target_path, entry in zip(target_paths, receipt.entries, strict=True):
        observation = _observe_leaf(
            target_path,
            MAX_TARGET_BYTES,
            code="daily_metadata_concurrent_change",
        )
        if observation.exists is not True or observation.raw is None:
            raise MetadataError("daily_metadata_concurrent_change")
        _require_target_semantics(
            observation.raw,
            entry.kind,
            error_code="daily_metadata_concurrent_change",
        )
        _require_controlled_target_values(
            observation.raw,
            entry.daily_report_items or None,
            entry.topic_locator,
            error_code="daily_metadata_concurrent_change",
        )
        if observation.sha256 != entry.after_sha256:
            raise MetadataError("daily_metadata_concurrent_change")
        target_snapshot.append(
            (
                entry.locator,
                observation.parent_id,
                observation.leaf_id,
                observation.sha256,
            )
        )
    scan_after = _current_scan_state(vault_root)
    if scan_after != scan_before:
        raise MetadataError("daily_metadata_concurrent_change")
    _verify_dir_identity(
        review_root, review_root_id, "daily_metadata_concurrent_change"
    )
    return (
        plan,
        approval,
        receipt,
        plan_identity,
        approval_identity,
        receipt_identity,
        scan_after[0],
        tuple(target_snapshot),
        topic_refs,
    )


def verify_metadata_receipt(
    vault_root: Path,
    review_root: Path,
    plan_path: Path,
    approval_path: Path,
    receipt_path: Path,
    *,
    expected_scan_binding_sha256: str,
) -> MetadataReceipt:
    """Verify two equal complete cross-bound snapshots without touching a lock."""
    _require_sha256(
        expected_scan_binding_sha256, code="daily_metadata_input_invalid"
    )
    roots = _admit_roots(vault_root, review_root)
    try:
        plan_resolved = _admit_artifact_path(
            roots.review_resolved,
            plan_path,
            suffix=".plan.json",
            allow_missing=False,
        )
        approval_resolved = _admit_artifact_path(
            roots.review_resolved,
            approval_path,
            suffix=".approval.json",
            allow_missing=False,
        )
        receipt_resolved = _admit_artifact_path(
            roots.review_resolved,
            receipt_path,
            suffix=".receipt.json",
            allow_missing=False,
        )
        first = _capture_verify_snapshot(
            roots.vault_resolved,
            roots.review_resolved,
            roots.review_root_id,
            plan_resolved,
            approval_resolved,
            receipt_resolved,
            expected_scan_binding_sha256,
        )
        second = _capture_verify_snapshot(
            roots.vault_resolved,
            roots.review_resolved,
            roots.review_root_id,
            plan_resolved,
            approval_resolved,
            receipt_resolved,
            expected_scan_binding_sha256,
        )
        if first != second:
            raise MetadataError("daily_metadata_concurrent_change")
        return second[2]
    finally:
        _reprove_roots(roots)





def _approval_bytes(approval: MetadataApproval) -> bytes:
    """Canonical approval bytes including the self-hash."""
    return _canonical_json_bytes(
        {
            "schema": approval.schema,
            "plan_sha256": approval.plan_sha256,
            "review_id": approval.review_id,
            "reviewed_on": approval.reviewed_on.isoformat(),
            "decision": approval.decision,
            "approval_sha256": approval.approval_sha256,
        }
    )


def _create_metadata_approval_locked(
    review_root: Path,
    review_root_id: tuple[int, int],
    plan_path: Path,
    output_path: Path,
    *,
    review_id: str,
    reviewed_on: date,
) -> MetadataApproval:
    """Locked approval build + atomic output write. The caller must already hold
    the review-root KernelLock; never re-enters it."""
    plan_resolved = _admit_artifact_path(
        review_root, plan_path, suffix=".plan.json", allow_missing=False
    )
    output_resolved = _admit_artifact_path(
        review_root, output_path, suffix=".approval.json", allow_missing=True
    )
    plan, plan_identity = _load_artifact_snapshot(
        plan_resolved, MAX_PLAN_JSON_BYTES, _load_plan
    )
    plan_recheck, plan_identity_recheck = _load_artifact_snapshot(
        plan_resolved, MAX_PLAN_JSON_BYTES, _load_plan
    )
    if plan != plan_recheck or plan_identity != plan_identity_recheck:
        raise MetadataError("daily_metadata_concurrent_change")
    approval_for_hash = {
        "schema": "pkb-daily-metadata-approval-v1",
        "plan_sha256": plan.plan_sha256,
        "review_id": review_id,
        "reviewed_on": reviewed_on.isoformat(),
        "decision": "approve",
    }
    approval_sha256 = _compute_sha256(_canonical_json_bytes(approval_for_hash))
    approval = MetadataApproval(
        schema="pkb-daily-metadata-approval-v1",
        plan_sha256=plan.plan_sha256,
        review_id=review_id,
        reviewed_on=reviewed_on,
        decision="approve",
        approval_sha256=approval_sha256,
    )
    data = _approval_bytes(approval)
    if len(data) > MAX_APPROVAL_JSON_BYTES:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    if (
        _require_ordinary_dir(review_root, code="daily_metadata_concurrent_change")
        != review_root_id
    ):
        raise MetadataError("daily_metadata_concurrent_change")
    output_before = _observe_leaf(
        output_resolved,
        MAX_APPROVAL_JSON_BYTES,
        code="daily_metadata_concurrent_change",
    )
    _atomic_replace_bytes(
        output_resolved,
        data,
        cap=MAX_APPROVAL_JSON_BYTES,
        temp_name=f".{output_resolved.name}.pkb-meta-approval.tmp",
        verify_parent=(output_resolved.parent, output_before.parent_id),
        expected=output_before,
    )
    return approval


def create_metadata_approval(
    review_root: Path,
    plan_path: Path,
    *,
    review_id: str,
    reviewed_on: date,
    output_path: Path,
    dry_run: bool = True,
) -> MetadataApproval:
    """Preview by default (lockless, zero-write with a read-only snapshot and
    race re-check); explicit write acquires the review-root KernelLock and writes
    through the locked helper without re-entering the public function."""
    from personal_rag.profile_locks import KernelLock, KernelLockBusy

    _require_review_id(review_id, code="daily_metadata_input_invalid")
    if type(reviewed_on) is not date:
        raise MetadataError("daily_metadata_input_invalid")
    frozen_review = _admit_review_root_only(review_root)
    review_resolved = frozen_review.resolved
    review_root_id = frozen_review.root_id
    if dry_run:
        body_exc: BaseException | None = None
        try:
            plan_resolved = _admit_artifact_path(
                review_resolved, plan_path, suffix=".plan.json", allow_missing=False
            )
            output_resolved = _admit_artifact_path(
                review_resolved,
                output_path,
                suffix=".approval.json",
                allow_missing=True,
            )
            plan, plan_identity = _load_artifact_snapshot(
                plan_resolved, MAX_PLAN_JSON_BYTES, _load_plan
            )
            plan_recheck, plan_identity_recheck = _load_artifact_snapshot(
                plan_resolved, MAX_PLAN_JSON_BYTES, _load_plan
            )
            if plan != plan_recheck or plan_identity != plan_identity_recheck:
                raise MetadataError("daily_metadata_concurrent_change")
            if (
                _admit_artifact_path(
                    review_resolved,
                    output_path,
                    suffix=".approval.json",
                    allow_missing=True,
                )
                != output_resolved
            ):
                raise MetadataError("daily_metadata_concurrent_change")
            approval_for_hash = {
                "schema": "pkb-daily-metadata-approval-v1",
                "plan_sha256": plan.plan_sha256,
                "review_id": review_id,
                "reviewed_on": reviewed_on.isoformat(),
                "decision": "approve",
            }
            approval_sha256 = _compute_sha256(
                _canonical_json_bytes(approval_for_hash)
            )
            return MetadataApproval(
                schema="pkb-daily-metadata-approval-v1",
                plan_sha256=plan.plan_sha256,
                review_id=review_id,
                reviewed_on=reviewed_on,
                decision="approve",
                approval_sha256=approval_sha256,
            )
        except BaseException as exc:
            body_exc = exc
            raise
        finally:
            try:
                _reprove_review_root_only(frozen_review)
            except BaseException:
                if body_exc is None:
                    raise
    lock_path = review_resolved / LOCK_BASENAME
    lock_before = _admit_lock_leaf(review_resolved)
    try:
        with KernelLock(lock_path, blocking=False):
            # Lock acquire-first: the lock leaf must exist, be ordinary/non-reparse
            # and equal the acquire-time frozen identity before any business read.
            lock_acquired = _admit_lock_leaf_recheck(review_resolved, lock_before)
            _reprove_review_root_only(frozen_review)
            body_exc: BaseException | None = None
            try:
                return _create_metadata_approval_locked(
                    review_resolved,
                    review_root_id,
                    plan_path,
                    output_path,
                    review_id=review_id,
                    reviewed_on=reviewed_on,
                )
            except BaseException as exc:
                body_exc = exc
                raise
            finally:
                # Closing reproof/recheck on every exit path; never masks the
                # body exception.
                try:
                    _reprove_review_root_only(frozen_review)
                    _admit_lock_leaf_recheck(review_resolved, lock_acquired)
                except BaseException:
                    if body_exc is None:
                        raise
    except KernelLockBusy as exc:
        raise MetadataError("daily_metadata_busy") from exc
    except MetadataError:
        raise
    except Exception as exc:
        if isinstance(exc, OSError) or "Lock" in type(exc).__name__:
            body_error = _metadata_error_from_exception_context(exc)
            if body_error is not None:
                raise MetadataError(body_error.code) from exc
            raise MetadataError("daily_metadata_lock_failed") from exc
        raise


def _canonical_json_bytes(obj: dict | list | tuple) -> bytes:
    """Encode object as canonical UTF-8 JSON without BOM."""
    import json

    if isinstance(obj, tuple):
        obj = list(obj)
    text = json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    try:
        return (text + "\n").encode("utf-8")
    except UnicodeEncodeError:
        raise MetadataError("daily_metadata_input_invalid") from None


def _compute_sha256(data: bytes) -> str:
    """Compute lowercase hex SHA-256 digest."""
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _plan_hash_projection(plan: MetadataReviewPlan) -> dict:
    """Return the canonical plan fields, excluding the self-referential hash."""
    return {
        "schema": plan.schema,
        "selection_locator": plan.selection_locator,
        "selection_sha256": plan.selection_sha256,
        "scan_binding_sha256": plan.scan_binding_sha256,
        "selections": [
            {
                "kind": selection.kind,
                "locator": selection.locator,
                "daily_report_items": list(selection.daily_report_items),
                "topic_locator": selection.topic_locator,
                "replace_existing": selection.replace_existing,
            }
            for selection in plan.selections
        ],
        "target_before_sha256": [list(pair) for pair in plan.target_before_sha256],
        "target_after_sha256": [list(pair) for pair in plan.target_after_sha256],
        "write_performed": plan.write_performed,
    }


def _receipt_projection(receipt: MetadataReceipt) -> dict:
    """Return canonical receipt fields, excluding its self-hash."""
    return {
        "schema": receipt.schema,
        "review_status": receipt.review_status,
        "plan_sha256": receipt.plan_sha256,
        "approval_sha256": receipt.approval_sha256,
        "scan_binding_sha256": receipt.scan_binding_sha256,
        "review_id": receipt.review_id,
        "reviewed_on": receipt.reviewed_on.isoformat(),
        "entries": [
            {
                "kind": entry.kind,
                "locator": entry.locator,
                "before_sha256": entry.before_sha256,
                "after_sha256": entry.after_sha256,
                "daily_report_items": list(entry.daily_report_items),
                "topic_locator": entry.topic_locator,
            }
            for entry in receipt.entries
        ],
    }


def _receipt_bytes(receipt: MetadataReceipt) -> bytes:
    """Encode a receipt with its canonical self-hash."""
    receipt_sha256 = _compute_sha256(
        _canonical_json_bytes(_receipt_projection(receipt))
    )
    return _canonical_json_bytes({**_receipt_projection(receipt), "receipt_sha256": receipt_sha256})


@dataclass(frozen=True, slots=True)
class _CreationRecord:
    """Operation-owned creation record. Ownership is provable only when the
    current leaf identity equals record.identity AND its raw hash equals
    record.intended_sha; otherwise cleanup must fail closed and preserve."""

    path: Path
    parent_id: tuple[int, int]
    identity: tuple[int, int]
    intended_sha: str
    cap: int


@dataclass(slots=True)
class _MutationOutcome:
    """Syscall-bound mutation tracker. Each destination mutation must use a
    fresh instance whose three fields are exactly False before use. The flag
    updates are: attempted immediately before os.replace; syscall_succeeded as
    the first state fact after os.replace returns; post_verified only after the
    full post observation (identity + bytes + hash) is proven."""

    attempted: bool = False
    syscall_succeeded: bool = False
    post_verified: bool = False


def _require_fresh_mutation_outcome(outcome: object) -> _MutationOutcome:
    """Require a caller-owned, unused mutation tracker."""
    if (
        type(outcome) is not _MutationOutcome
        or outcome.attempted is not False
        or outcome.syscall_succeeded is not False
        or outcome.post_verified is not False
    ):
        raise MetadataError("daily_metadata_input_invalid")
    return outcome


@dataclass(frozen=True, slots=True)
class _ObservedLeaf:
    """A stable observation of one leaf from a single bounded read: the parent
    and leaf identities are captured immediately before and after the read and
    must match, and the raw bytes, hash and existence are bound to that same
    leaf. Absent observations bind the parent identity only."""

    exists: bool
    parent_id: tuple[int, int]
    leaf_id: tuple[int, int] | None = None
    sha256: str | None = None
    raw: bytes | None = None

    def __post_init__(self) -> None:
        if type(self.exists) is not bool:
            raise ValueError("exists must be exactly bool")
        if self.exists:
            if self.leaf_id is None or self.sha256 is None or self.raw is None:
                raise ValueError("exists observation requires leaf_id, sha256, and raw")
        else:
            if self.leaf_id is not None or self.sha256 is not None or self.raw is not None:
                raise ValueError("absent observation forbids leaf_id, sha256, and raw")


@dataclass(frozen=True, slots=True)
class _AdmittedRoots:
    """Single-consistency admission result: vault and review are frozen together.
    vault_root_id and review_root_id are the (st_dev, st_ino) identities proven at
    admission and re-proven by _reprove_roots."""

    vault_lexical: Path
    vault_resolved: Path
    vault_root_id: tuple[int, int]
    review_lexical: Path
    review_resolved: Path
    review_root_id: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _ManifestEntry:
    """Complete immutable record of one transaction_dir child. cap is an
    attribute (int | None): ordinary backup files carry their exact bounded-read
    cap; directory/reparse children carry None. Cleanup consumers read entry.cap
    and never call it as a method."""

    name: str
    is_dir: bool
    is_reparse: bool
    parent_id: tuple[int, int]
    leaf_id: tuple[int, int]
    sha256: str | None
    cap: int | None = None


@dataclass(frozen=True, slots=True)
class _RollbackClosing:
    """Authoritative post-rollback observations used for terminal closing."""

    targets: tuple[_ObservedLeaf, ...]
    receipt: _ObservedLeaf


def _observe_leaf(path: Path, cap: int, *, code: str) -> _ObservedLeaf:
    """Capture a stable observation of one leaf whose identity, bounded bytes and
    hash are bound through a single verified handle. This eliminates the
    path-stat -> path-read -> path-stat ABA window: a handle opened before the
    read pins the object whose bytes are read. On Windows the handle opens with
    OPEN_REPARSE_POINT so directory/reparse attributes come from the same handle;
    on POSIX O_NOFOLLOW rejects symlinks at open. Absent leaves bind the parent
    identity and re-check existence to close the absent -> created race."""
    parent_before = _require_ordinary_dir(path.parent, code=code)
    if os.name == "nt":
        obs = _observe_leaf_handle_nt(
            path, cap, code=code, parent_id=parent_before
        )
    else:
        obs = _observe_leaf_handle_posix(path, cap, code=code)
    parent_after = _require_ordinary_dir(path.parent, code=code)
    if parent_before != parent_after:
        raise MetadataError(code)
    return obs


def _read_handle_bounded_nt(handle: int, cap: int, *, code: str) -> bytes:
    """Read at most cap+1 bytes from one Windows handle, starting at offset zero."""
    import ctypes
    from ctypes import wintypes

    from personal_rag.windows_report_fs import _FILE_BEGIN, _kernel32

    if cap <= 0:
        raise MetadataError("daily_metadata_input_invalid")
    set_pointer = _kernel32().SetFilePointerEx
    set_pointer.argtypes = (
        wintypes.HANDLE,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    )
    set_pointer.restype = wintypes.BOOL
    if not set_pointer(handle, 0, None, _FILE_BEGIN):
        raise MetadataError(code)

    read_file = _kernel32().ReadFile
    read_file.argtypes = (
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    )
    read_file.restype = wintypes.BOOL
    chunks: list[bytes] = []
    remaining = cap + 1
    while remaining > 0:
        block_size = min(1024 * 1024, remaining)
        buffer = ctypes.create_string_buffer(block_size)
        read = wintypes.DWORD()
        if not read_file(handle, buffer, block_size, ctypes.byref(read), None):
            raise MetadataError(code)
        if read.value == 0:
            break
        chunks.append(buffer.raw[: read.value])
        remaining -= read.value
    raw = b"".join(chunks)
    if len(raw) > cap:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    return raw


def _observe_leaf_handle_nt(
    path: Path,
    cap: int,
    *,
    code: str,
    parent_id: tuple[int, int],
) -> _ObservedLeaf:
    """Handle-bound leaf observation on Windows: one OPEN_REPARSE_POINT handle
    provides the reparse/directory attributes, identity, size and bytes."""
    from personal_rag.windows_report_fs import (
        _FILE_ATTRIBUTE_DIRECTORY,
        _FILE_ATTRIBUTE_REPARSE_POINT,
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_SHARE_READ,
        _GENERIC_READ,
        _close_handle,
        _create_file,
        _final_path,
        _get_information,
        _path_identity,
    )

    parent_pin: int | None = None
    handle: int | None = None
    try:
        parent_pin = _pin_directory(
            path.parent, parent_id, code=code
        )
        try:
            handle = _create_file(
                path,
                desired_access=_GENERIC_READ,
                share_mode=_FILE_SHARE_READ,
                flags=(
                    _FILE_FLAG_BACKUP_SEMANTICS
                    | _FILE_FLAG_OPEN_REPARSE_POINT
                ),
            )
        except OSError:
            if os.path.lexists(path):
                raise MetadataError(code) from None
            _verify_directory_handle(parent_pin, path.parent, parent_id, code=code)
            if os.path.lexists(path):
                raise MetadataError(code) from None
            return _ObservedLeaf(exists=False, parent_id=parent_id)
        info = _get_information(handle)
        if info.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise MetadataError(code)
        size = (info.file_size_high << 32) | info.file_size_low
        if size > cap:
            raise MetadataError("daily_metadata_size_limit_exceeded")
        file_index = (info.file_index_high << 32) | info.file_index_low
        initial_handle_id = (int(info.volume_serial_number), int(file_index))
        leaf_id = _file_identity(path, code=code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        raw = _read_handle_bounded_nt(handle, cap, code=code)
        if len(raw) != size:
            raise MetadataError(code)
        closing = _get_information(handle)
        closing_id = (
            int(closing.volume_serial_number),
            (closing.file_index_high << 32) | closing.file_index_low,
        )
        closing_size = (closing.file_size_high << 32) | closing.file_size_low
        if closing.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise MetadataError(code)
        if (
            closing_id != initial_handle_id
            or closing_size != size
            or closing_size != len(raw)
        ):
            raise MetadataError(code)
        _verify_directory_handle(parent_pin, path.parent, parent_id, code=code)
        if _file_identity(path, code=code) != leaf_id:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        return _ObservedLeaf(
            exists=True,
            parent_id=parent_id,
            leaf_id=leaf_id,
            sha256=_compute_sha256(raw),
            raw=raw,
        )
    except MetadataError:
        raise
    except OSError:
        raise MetadataError(code) from None
    finally:
        if handle is not None:
            _close_handle(handle)
        if parent_pin is not None:
            _close_handle(parent_pin)


def _observe_leaf_handle_posix(path: Path, cap: int, *, code: str) -> _ObservedLeaf:
    """Handle-bound leaf observation on POSIX: one fd (O_NOFOLLOW) provides the
    identity, size and bytes without a path re-open."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        if not os.path.lexists(path):
            return _ObservedLeaf(
                exists=False,
                parent_id=_require_ordinary_dir(path.parent, code=code),
            )
        raise MetadataError(code) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or _reparse_from_stat(st, code=code):
            raise MetadataError(code)
        if st.st_size > cap:
            raise MetadataError("daily_metadata_size_limit_exceeded")
        leaf_id = (int(st.st_dev), int(getattr(st, "st_ino", 0)))
        chunks: list[bytes] = []
        remaining = cap + 1
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        raw = b"".join(chunks)
        if len(raw) > cap:
            raise MetadataError("daily_metadata_size_limit_exceeded")
        if len(raw) != st.st_size:
            raise MetadataError(code)
        return _ObservedLeaf(
            exists=True,
            parent_id=_require_ordinary_dir(path.parent, code=code),
            leaf_id=leaf_id,
            sha256=_compute_sha256(raw),
            raw=raw,
        )
    finally:
        os.close(fd)


def _verify_expected_state(path: Path, expected: _ObservedLeaf, *, code: str) -> None:
    """Re-prove a destination still equals its frozen expected observation. For an
    existing leaf, the parent identity, leaf identity, bounded bytes and hash must
    all still match; for an absent leaf, the parent identity must still match and
    the leaf must remain absent. Any mismatch fails closed with code."""
    cap = max(len(expected.raw) if expected.raw is not None else 1, 1)
    try:
        fresh = _observe_leaf(path, cap, code=code)
    except MetadataError:
        raise MetadataError(code) from None
    if fresh != expected:
        raise MetadataError(code)


def _reprove_mutation_parent(
    parent: Path,
    expected_parent_id: tuple[int, int],
    *,
    code: str,
) -> None:
    """Immediately re-prove a mutation parent from the volume root downward.

    Every lexical ancestor must remain an ordinary non-reparse directory, the
    strict resolved parent must still name that same lexical path, and the final
    parent identity must equal the frozen admission-time identity. This closes
    the move-ancestor/replace-with-junction route that can retain the same direct
    parent identity while redirecting a path outside its admitted root.
    """
    from personal_rag.windows_report_fs import _path_identity

    try:
        parent_abs = Path(os.path.abspath(os.fspath(parent)))
        anchor = Path(parent_abs.anchor)
        chain = _require_plain_directory_chain(anchor, parent_abs, code=code)
        resolved = parent_abs.resolve(strict=True)
    except (MetadataError, OSError, RuntimeError, TypeError, ValueError):
        raise MetadataError(code) from None
    if not chain or chain[-1] != expected_parent_id:
        raise MetadataError(code)
    if _path_identity(resolved) != _path_identity(parent_abs):
        raise MetadataError(code)
    if _require_ordinary_dir(parent_abs, code=code) != expected_parent_id:
        raise MetadataError(code)


def _atomic_replace_bytes(
    path: Path,
    data: bytes,
    *,
    cap: int,
    temp_name: str,
    expected: _ObservedLeaf,
    verify_parent: tuple[Path, tuple[int, int]] | None = None,
    ownership: list[_CreationRecord] | None = None,
    outcome: _MutationOutcome | None = None,
    expected_code: str = "daily_metadata_concurrent_change",
) -> _ObservedLeaf:
    """Write, fsync, bounded reread, and same-directory replace a byte payload.

    expected is the REQUIRED frozen pre-mutation observation of the destination.
    The destination is re-proven against expected (parent/leaf identity plus
    bytes/hash for an existing leaf, or parent identity plus absence for an
    absent leaf) both before temp creation and immediately before os.replace;
    any mismatch fails closed with expected_code. Windows os.replace remains a
    non-CAS syscall, so a swap after the last proof is a documented honesty
    limit, but the last proof is never omitted.

    The parent directory must already exist (no auto-create). When verify_parent
    is provided it must be exactly path.parent and its identity is re-checked
    immediately before temp creation and again immediately before os.replace.

    Ownership: when ownership is provided it must be used for operation-owned
    creation only (the destination must not already exist); the creation record
    is fully constructed before the syscall and appended immediately after
    os.replace returns, before any destination stat/read.

    Mutation outcome: when outcome is provided it must be fresh (all three
    fields exactly False). attempted is set immediately before os.replace,
    syscall_succeeded is the first state fact after os.replace returns, and
    post_verified is set only after the post observation proves identity
    (leaf identity == temp identity), parent identity, bytes and hash."""
    path = Path(path)
    if type(expected) is not _ObservedLeaf:
        raise MetadataError("daily_metadata_input_invalid")
    if len(data) > cap:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    if not temp_name or "/" in temp_name or "\\" in temp_name:
        raise MetadataError("daily_metadata_input_invalid")
    if os.path.isabs(temp_name) or Path(temp_name).name != temp_name or temp_name in {".", ".."}:
        raise MetadataError("daily_metadata_input_invalid")
    if temp_name == path.name:
        raise MetadataError("daily_metadata_input_invalid")
    if not path.parent.is_dir():
        raise MetadataError("daily_metadata_write_failed")
    if ownership is not None:
        if os.path.lexists(path):
            raise MetadataError("daily_metadata_input_invalid")
    if outcome is not None:
        _require_fresh_mutation_outcome(outcome)
    if verify_parent is not None:
        parent_arg, _pid = verify_parent
        if Path(os.path.abspath(os.fspath(parent_arg))) != Path(
            os.path.abspath(os.fspath(path.parent))
        ):
            raise MetadataError("daily_metadata_input_invalid")
    intended_sha = _compute_sha256(data)
    post_code = (
        "daily_metadata_write_failed"
        if expected_code == "daily_metadata_concurrent_change"
        else expected_code
    )
    temp_path = path.parent / temp_name
    if verify_parent is not None:
        _parent, expected_id = verify_parent
    else:
        expected_id = expected.parent_id
    expected_parent_id = expected_id
    temp_created = False
    temp_identity: tuple[int, int] | None = None
    creation_record: _CreationRecord | None = None
    active_exc: BaseException | None = None
    try:
        _verify_expected_state(path, expected, code=expected_code)
        _reprove_mutation_parent(
            path.parent,
            expected_parent_id,
            code=expected_code,
        )
        try:
            handle = temp_path.open("xb")
        except FileExistsError:
            raise MetadataError("daily_metadata_write_failed") from None
        temp_created = True
        with handle:
            temp_identity = _file_identity(temp_path, code="daily_metadata_write_failed")
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if _file_identity(temp_path, code="daily_metadata_write_failed") != temp_identity:
            raise MetadataError("daily_metadata_write_failed")
        try:
            temp_raw = _read_bounded_bytes(temp_path, cap)
        except MetadataError:
            raise MetadataError("daily_metadata_write_failed") from None
        if temp_raw != data:
            raise MetadataError("daily_metadata_write_failed")
        if _file_identity(temp_path, code="daily_metadata_write_failed") != temp_identity:
            raise MetadataError("daily_metadata_write_failed")
        _verify_expected_state(path, expected, code=expected_code)
        _reprove_mutation_parent(
            path.parent,
            expected_parent_id,
            code=expected_code,
        )
        if _file_identity(temp_path, code="daily_metadata_write_failed") != temp_identity:
            raise MetadataError("daily_metadata_write_failed")
        if ownership is not None:
            creation_record = _CreationRecord(
                path=path,
                parent_id=expected_parent_id,
                identity=temp_identity,
                intended_sha=intended_sha,
                cap=cap,
            )
        if outcome is not None:
            outcome.attempted = True
        os.replace(temp_path, path)
        if outcome is not None:
            outcome.syscall_succeeded = True
        if creation_record is not None:
            ownership.append(creation_record)
        try:
            post = _observe_leaf(path, cap, code=post_code)
        except MetadataError:
            raise MetadataError(post_code) from None
        if post.exists is not True or post.parent_id != expected_parent_id:
            raise MetadataError(post_code)
        if post.leaf_id != temp_identity:
            raise MetadataError(post_code)
        if post.raw != data:
            raise MetadataError(post_code)
        if post.sha256 != intended_sha:
            raise MetadataError(post_code)
        if outcome is not None:
            outcome.post_verified = True
        return post
    except BaseException as exc:
        active_exc = exc
        if isinstance(exc, MetadataError):
            raise
        if isinstance(exc, Exception):
            raise MetadataError("daily_metadata_write_failed") from None
        raise
    finally:
        try:
            if temp_created and os.path.lexists(temp_path):
                if temp_identity is None:
                    raise MetadataError("daily_metadata_write_failed")
                _delete_verified_leaf_handle(
                    temp_path,
                    _ManifestEntry(
                        name=temp_path.name,
                        is_dir=False,
                        is_reparse=False,
                        parent_id=expected_parent_id,
                        leaf_id=temp_identity,
                        sha256=intended_sha,
                        cap=cap,
                    ),
                    code="daily_metadata_write_failed",
                )
        except BaseException:
            if active_exc is None:
                raise


def _admit_artifact_path(
    review_root: Path,
    path: Path,
    *,
    suffix: str,
    allow_missing: bool,
) -> Path:
    """Lexically admit an artifact beneath review_root before any resolution.

    Every existing ancestor and leaf is ordinary/non-reparse, and identities are
    rechecked after resolved containment has been established.
    """
    try:
        root = Path(os.path.abspath(os.fspath(review_root)))
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw:
            raise ValueError
        normalized = raw.replace("\\", "/")
        if normalized.startswith("//") or any(
            ord(char) < 32 or ord(char) == 127 for char in normalized
        ):
            raise ValueError
        raw_parts = normalized.split("/")
        if raw_parts and raw_parts[0] == "":
            raw_parts = raw_parts[1:]
        if raw_parts and re.fullmatch(r"[A-Za-z]:", raw_parts[0]):
            raw_parts = raw_parts[1:]
        if any(part in {"", ".", ".."} or ":" in part for part in raw_parts):
            raise ValueError
        candidate = Path(os.path.abspath(raw))
        relative = candidate.relative_to(root)
    except (TypeError, OSError, ValueError):
        raise MetadataError("daily_metadata_input_invalid") from None
    if not relative.parts or any(part in {".", ".."} for part in relative.parts):
        raise MetadataError("daily_metadata_input_invalid")
    if candidate.name == LOCK_BASENAME or TRANSACTION_ROOT_BASENAME in relative.parts:
        raise MetadataError("daily_metadata_input_invalid")
    if not candidate.name.endswith(suffix) or candidate.name == suffix:
        raise MetadataError("daily_metadata_input_invalid")
    parent_id = _require_plain_directory_chain(root, candidate.parent)[-1]
    exists = os.path.lexists(candidate)
    leaf_id = None
    if exists:
        leaf_id = _file_identity(candidate)
    elif not allow_missing:
        raise MetadataError("daily_metadata_input_invalid")
    try:
        resolved_root = root.resolve(strict=True)
        resolved_parent = candidate.parent.resolve(strict=True)
        resolved_parent.relative_to(resolved_root)
        resolved = resolved_parent / candidate.name
        if exists:
            candidate.resolve(strict=True).relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        raise MetadataError("daily_metadata_input_invalid") from None
    if _require_ordinary_dir(candidate.parent) != parent_id:
        raise MetadataError("daily_metadata_input_invalid")
    if leaf_id is not None and _file_identity(candidate) != leaf_id:
        raise MetadataError("daily_metadata_input_invalid")
    return resolved


def _make_apply_result(
    *,
    operation: Literal["dry_run", "apply", "recover"],
    status: Literal["not_attempted", "applied", "refused", "recovered", "recovery_required"],
    plan_sha256: str = "",
    approval_sha256: str = "",
    receipt_sha256: str = "",
    changed_locator_count: int = 0,
    errors: tuple[MetadataFinding, ...] = (),
    warnings: tuple[MetadataFinding, ...] = (),
    exit_code: Literal[0, 1, 2] = 0,
    write_performed: bool = False,
) -> MetadataApplyResult:
    return MetadataApplyResult(
        schema="pkb-daily-metadata-result-v1",
        operation=operation,
        apply_status=status,
        write_performed=write_performed,
        plan_sha256=plan_sha256,
        approval_sha256=approval_sha256,
        receipt_sha256=receipt_sha256,
        changed_locator_count=changed_locator_count,
        errors=errors,
        warnings=warnings,
        exit_code=exit_code,
    )


def _char_to_byte_map(text: str) -> list[int]:
    """Cumulative UTF-8 byte offset of every decoded character index."""
    offsets = [0] * (len(text) + 1)
    total = 0
    for i, ch in enumerate(text):
        offsets[i] = total
        total += len(ch.encode('utf-8'))
    offsets[len(text)] = total
    return offsets


def _line_start_char(text: str, char_index: int) -> int:
    """Character index of the start of the line containing char_index."""
    nl = text.rfind('\n', 0, char_index)
    return nl + 1


def _line_start_after_char(text: str, char_index: int) -> int:
    """Character index of the start of the line after char_index."""
    nl = text.find('\n', char_index)
    if nl == -1:
        return len(text)
    return nl + 1


def _yaml_value_span(fm_text: str, key: str) -> tuple[int, int]:
    """Return the (start, end) character span of a top-level key's YAML value
    node, derived from compose marks. Raises input_invalid when absent."""
    node = yaml.compose(fm_text, Loader=yaml.SafeLoader)
    if not isinstance(node, MappingNode):
        raise MetadataError("daily_metadata_input_invalid")
    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode) and key_node.value == key:
            return value_node.start_mark.index, value_node.end_mark.index
    raise MetadataError("daily_metadata_input_invalid")


def _reject_nested_controlled(node: object, *, root: bool) -> None:
    """Reject controlled keys below the top level of the composed mapping."""
    if isinstance(node, MappingNode):
        for key_node, value_node in node.value:
            if (
                isinstance(key_node, ScalarNode)
                and key_node.value in ("daily_report_items", "topic_locator")
                and not root
            ):
                raise MetadataError("daily_metadata_input_invalid")
            _reject_nested_controlled(value_node, root=False)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            _reject_nested_controlled(item, root=False)


def _frontmatter_region(raw: bytes) -> tuple[int, int]:
    """Return (start_byte_after_opening, start_byte_of_closing) for the bounded
    frontmatter block. Offset-only line scan; never rebuilds the frontmatter."""
    lines = raw.split(b'\n')
    if not lines or lines[0].rstrip(b'\r') != b'---':
        raise MetadataError("daily_metadata_input_invalid")
    close_idx = None
    for i in range(1, len(lines)):
        if lines[i].rstrip(b'\r') == b'---':
            close_idx = i
            break
    if close_idx is None:
        raise MetadataError("daily_metadata_input_invalid")
    start = len(lines[0]) + 1
    end = start + sum(len(line) + 1 for line in lines[1:close_idx])
    return start, end


def _splice_edits(raw: bytes, edits: list[tuple[int, int, bytes]]) -> bytes:
    """Apply non-overlapping (start, end, canonical) byte edits in order."""
    for start, end, _canonical in edits:
        if start < 0 or end < start or end > len(raw):
            raise MetadataError("daily_metadata_input_invalid")
    out = bytearray()
    cursor = 0
    for start, end, canonical in sorted(edits):
        out += raw[cursor:start]
        out += canonical
        cursor = end
    out += raw[cursor:]
    return bytes(out)


def _daily_items_edit(
    fm_text: str,
    off: list[int],
    fm_start_byte: int,
    key_node: object,
    value_node: object,
    items: tuple[str, ...],
    le: bytes,
) -> tuple[int, int, bytes]:
    """Validate a canonical block sequence and return its value-span edit."""
    if not isinstance(value_node, SequenceNode) or value_node.flow_style:
        raise MetadataError("daily_metadata_input_invalid")
    if not isinstance(key_node, ScalarNode):
        raise MetadataError("daily_metadata_input_invalid")
    key_line_end = _line_start_after_char(fm_text, key_node.end_mark.index)
    key_line = fm_text[key_node.start_mark.index:key_line_end].rstrip('\r\n')
    if key_line != 'daily_report_items:':
        raise MetadataError("daily_metadata_input_invalid")
    item_nodes = value_node.value
    if not item_nodes:
        raise MetadataError("daily_metadata_input_invalid")
    prev_line = None
    for it in item_nodes:
        if not isinstance(it, ScalarNode) or it.style is not None:
            raise MetadataError("daily_metadata_input_invalid")
        if it.start_mark.line != it.end_mark.line:
            raise MetadataError("daily_metadata_input_invalid")
        if it.start_mark.column != 4:
            raise MetadataError("daily_metadata_input_invalid")
        if prev_line is not None and it.start_mark.line != prev_line + 1:
            raise MetadataError("daily_metadata_input_invalid")
        if it.end_mark.index < len(fm_text) and fm_text[it.end_mark.index] not in ('\n', '\r'):
            raise MetadataError("daily_metadata_input_invalid")
        prev_line = it.end_mark.line
    if not isinstance(key_node, ScalarNode):
        raise MetadataError("daily_metadata_input_invalid")
    if item_nodes[0].start_mark.line != key_node.start_mark.line + 1:
        raise MetadataError("daily_metadata_input_invalid")
    last_end = item_nodes[-1].end_mark.index
    span_start = _line_start_char(fm_text, value_node.start_mark.index)
    span_end = _line_start_after_char(fm_text, last_end)
    # Reject indented content (e.g. comments) between the last item and the
    # next top-level key; top-level comments at column 0 stay outside the span.
    region_end = value_node.end_mark.index
    i = span_end
    while i < region_end:
        nl = fm_text.find('\n', i)
        limit = nl if nl != -1 and nl < region_end else region_end
        line = fm_text[i:limit]
        if line.strip() and line[:1] in (' ', '\t'):
            raise MetadataError("daily_metadata_input_invalid")
        if nl == -1 or nl >= region_end:
            break
        i = nl + 1
    canonical = le.join(b'  - ' + item.encode('utf-8') for item in items) + le
    return (fm_start_byte + off[span_start], fm_start_byte + off[span_end], canonical)


def _topic_locator_edit(
    fm_text: str,
    off: list[int],
    fm_start_byte: int,
    value_node: object,
    encoded_val: bytes,
) -> tuple[int, int, bytes]:
    """Validate a canonical single-line scalar and return its value-span edit."""
    if not isinstance(value_node, ScalarNode) or value_node.style not in (None, '"'):
        raise MetadataError("daily_metadata_input_invalid")
    if value_node.start_mark.line != value_node.end_mark.line:
        raise MetadataError("daily_metadata_input_invalid")
    if not value_node.value:
        raise MetadataError("daily_metadata_input_invalid")
    span_start = fm_start_byte + off[value_node.start_mark.index]
    span_end = fm_start_byte + off[value_node.end_mark.index]
    return (span_start, span_end, encoded_val)


def _yaml_scalar_bytes(value: str) -> bytes:
    """Return a deterministic YAML scalar that round-trips to ``value``."""
    if type(value) is not str or not value:
        raise MetadataError("daily_metadata_input_invalid")
    try:
        parsed = load_bounded_frontmatter(f"topic_locator: {value}\n")
    except Exception:
        parsed = None
    if (
        type(parsed) is dict
        and set(parsed) == {"topic_locator"}
        and type(parsed.get("topic_locator")) is str
        and parsed["topic_locator"] == value
    ):
        return value.encode("utf-8")
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def _require_controlled_target_values(
    raw: bytes,
    daily_report_items: tuple[str, ...] | None,
    topic_locator: str | None,
    *,
    error_code: str,
) -> None:
    """Reparse one target and require the exact approved controlled values."""
    if (daily_report_items is None) == (topic_locator is None):
        raise MetadataError(error_code)
    raw_without_bom = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    try:
        fm_start, fm_end = _frontmatter_region(raw_without_bom)
        frontmatter = load_bounded_frontmatter(
            raw_without_bom[fm_start:fm_end].decode("utf-8")
        )
    except Exception:
        raise MetadataError(error_code) from None
    if type(frontmatter) is not dict:
        raise MetadataError(error_code)
    if daily_report_items is not None:
        actual = frontmatter.get("daily_report_items")
        if (
            type(actual) is not list
            or any(type(item) is not str for item in actual)
            or tuple(actual) != daily_report_items
            or "topic_locator" in frontmatter
        ):
            raise MetadataError(error_code)
        return
    if (
        type(frontmatter.get("topic_locator")) is not str
        or frontmatter["topic_locator"] != topic_locator
        or "daily_report_items" in frontmatter
    ):
        raise MetadataError(error_code)


def _serialize_target_metadata(
    original_bytes: bytes,
    daily_report_items: tuple[str, ...] | None,
    topic_locator: str | None,
    *,
    replace_existing: bool,
) -> bytes:
    """Serialize one frozen target byte snapshot without reopening its path.

    Only the YAML value span of the controlled top-level key is changed; every
    byte outside that span is preserved.
    """

    _BOM = b'\xef\xbb\xbf'
    if type(original_bytes) is not bytes:
        raise MetadataError("daily_metadata_input_invalid")
    if len(original_bytes) > MAX_TARGET_BYTES:
        raise MetadataError("daily_metadata_size_limit_exceeded")

    has_bom = original_bytes.startswith(_BOM)
    raw = original_bytes[3:] if has_bom else original_bytes
    try:
        raw.decode('utf-8')
    except UnicodeDecodeError:
        raise MetadataError("daily_metadata_input_invalid") from None

    fm_start_byte, fm_end_byte = _frontmatter_region(raw)
    fm_raw = raw[fm_start_byte:fm_end_byte]
    try:
        fm_text = fm_raw.decode('utf-8')
    except UnicodeDecodeError:
        raise MetadataError("daily_metadata_input_invalid") from None

    try:
        fm_data = load_bounded_frontmatter(fm_text)
    except Exception:
        raise MetadataError("daily_metadata_input_invalid") from None

    try:
        node = yaml.compose(fm_text, Loader=yaml.SafeLoader)
    except Exception:
        raise MetadataError("daily_metadata_input_invalid") from None
    if node is not None and not isinstance(node, MappingNode):
        raise MetadataError("daily_metadata_input_invalid")
    if node is not None:
        _reject_nested_controlled(node, root=True)

    pairs: dict[str, tuple[object, object]] = {}
    if node is not None:
        for key_node, value_node in node.value:
            if isinstance(key_node, ScalarNode):
                if key_node.value in pairs:
                    raise MetadataError("daily_metadata_input_invalid")
                pairs[key_node.value] = (key_node, value_node)

    has_daily = 'daily_report_items' in fm_data
    has_topic = 'topic_locator' in fm_data

    if has_topic and fm_data.get('topic_locator') is None:
        raise MetadataError("daily_metadata_input_invalid")

    # Opposite controlled-key conflict (addendum §8.4): writing one controlled
    # key while the opposite key already exists is always a conflict and is never
    # bypassed by replace_existing. The two controlled fields must never coexist.
    if daily_report_items is not None and has_topic:
        raise MetadataError("daily_metadata_conflict")
    if topic_locator is not None and has_daily:
        raise MetadataError("daily_metadata_conflict")

    if daily_report_items is not None:
        if replace_existing:
            if not has_daily:
                raise MetadataError("daily_metadata_conflict")
            existing = fm_data.get('daily_report_items')
            if isinstance(existing, list) and tuple(existing) == daily_report_items:
                raise MetadataError("daily_metadata_conflict")
        else:
            if has_daily:
                raise MetadataError("daily_metadata_conflict")

    if topic_locator is not None:
        if replace_existing:
            if not has_topic:
                raise MetadataError("daily_metadata_conflict")
            if fm_data.get('topic_locator') == topic_locator:
                raise MetadataError("daily_metadata_conflict")
        else:
            if has_topic:
                raise MetadataError("daily_metadata_conflict")

    if b'\r\n' in fm_raw:
        le = b'\r\n'
    elif b'\r' in fm_raw:
        le = b'\r'
    else:
        le = b'\n'

    off = _char_to_byte_map(fm_text)
    edits: list[tuple[int, int, bytes]] = []

    if daily_report_items is not None:
        if 'daily_report_items' in pairs:
            key_node, value_node = pairs['daily_report_items']
            edits.append(
                _daily_items_edit(
                    fm_text,
                    off,
                    fm_start_byte,
                    key_node,
                    value_node,
                    tuple(daily_report_items),
                    le,
                )
            )
        else:
            canonical = (
                b'daily_report_items:' + le
                + le.join(b'  - ' + item.encode('utf-8') for item in daily_report_items)
                + le
            )
            edits.append((fm_end_byte, fm_end_byte, canonical))

    if topic_locator is not None:
        encoded_topic_locator = _yaml_scalar_bytes(topic_locator)
        if 'topic_locator' in pairs:
            _key_node, value_node = pairs['topic_locator']
            edits.append(
                _topic_locator_edit(
                    fm_text, off, fm_start_byte, value_node, encoded_topic_locator
                )
            )
        else:
            canonical = b'topic_locator: ' + encoded_topic_locator + le
            edits.append((fm_end_byte, fm_end_byte, canonical))

    result = _splice_edits(raw, edits)
    if has_bom:
        result = _BOM + result

    if len(result) > MAX_TARGET_BYTES:
        raise MetadataError("daily_metadata_size_limit_exceeded")

    _require_controlled_target_values(
        result,
        daily_report_items,
        topic_locator,
        error_code="daily_metadata_input_invalid",
    )

    return result


def _require_target_semantics(raw: bytes, kind: str, *, error_code: str) -> None:
    """Require the admitted target's immutable frontmatter role and policy."""
    if type(raw) is not bytes or kind not in ("topic", "report"):
        raise MetadataError(error_code)
    raw_without_bom = raw[3:] if raw.startswith(b'\xef\xbb\xbf') else raw
    try:
        fm_start, fm_end = _frontmatter_region(raw_without_bom)
        fm_text = raw_without_bom[fm_start:fm_end].decode("utf-8")
        frontmatter = load_bounded_frontmatter(fm_text)
    except Exception:
        raise MetadataError(error_code) from None
    if frontmatter.get("type") != kind:
        raise MetadataError(error_code)
    if frontmatter.get("scope") != "ai_research":
        raise MetadataError(error_code)
    if type(frontmatter.get("local_only")) is not bool:
        raise MetadataError(error_code)
    if frontmatter.get("local_only") is not False:
        raise MetadataError(error_code)


def _scan_universe(report_documents) -> tuple[str, ...]:
    """Preserve the scanner's document/item order as the candidate universe."""
    return tuple(
        item.item_id
        for document in report_documents
        for item in document.quality_result.items
    )


def _is_ordered_subsequence(requested: tuple[str, ...], universe: tuple[str, ...]) -> bool:
    """True when every requested item appears in the ordered universe in the same
    relative order (greedy left-to-right occurrence matching). The universe must
    be an ordered tuple; a single id->index map is not used so duplicate ids in
    the universe are handled by occurrence lists."""
    occurrences: dict[str, list[int]] = {}
    for index, item_id in enumerate(universe):
        occurrences.setdefault(item_id, []).append(index)
    cursor = -1
    for item_id in requested:
        positions = occurrences.get(item_id)
        if positions is None:
            return False
        chosen = next((p for p in positions if p > cursor), None)
        if chosen is None:
            return False
        cursor = chosen
    return True


def _require_selections_canonical_order(selections: list[MetadataSelection]) -> None:
    """Selection entries must be in non-decreasing Unicode code-point order by
    locator; a non-canonical input fails closed instead of being reordered."""
    previous: str | None = None
    for sel in selections:
        if previous is not None and sel.locator < previous:
            raise MetadataError("daily_metadata_input_invalid")
        previous = sel.locator


def _parse_selections(
    selection_obj: dict, all_items: tuple[str, ...] | set[str] | None
) -> list[MetadataSelection]:
    """Parse and validate the closed selection projection into MetadataSelection
    objects; raises daily_metadata_input_invalid on any shape/route/ID error.

    When all_items is an ordered tuple it is also the candidate universe: every
    daily_report_items list must be a relative ordered subsequence of it. When
    all_items is a set, membership is checked only.

    Cross-selection ID sharing: an id may be shared by a topic and a report, or
    by two reports, but never by two topics. Within one selection duplicate ids
    are always rejected."""
    _require_exact_keys(
        selection_obj, _SELECTION_TOP_KEYS, code="daily_metadata_input_invalid"
    )
    if selection_obj["schema"] != "pkb-daily-metadata-selection-v1":
        raise MetadataError("daily_metadata_input_invalid")
    selections_raw = selection_obj["selections"]
    if not isinstance(selections_raw, list):
        raise MetadataError("daily_metadata_input_invalid")
    selections: list[MetadataSelection] = []
    seen_locators: set[str] = set()
    seen_topic_ids: set[str] = set()
    for sel_raw in selections_raw:
        sel_raw = _require_exact_keys(
            sel_raw, _SELECTION_ENTRY_KEYS, code="daily_metadata_input_invalid"
        )
        kind = sel_raw["kind"]
        if kind not in ("topic", "report"):
            raise MetadataError("daily_metadata_input_invalid")
        locator = _validate_target_locator_syntax(sel_raw["locator"], kind=kind)
        if locator in seen_locators:
            raise MetadataError("daily_metadata_input_invalid")
        seen_locators.add(locator)
        daily_report_items_raw = sel_raw["daily_report_items"]
        if not isinstance(daily_report_items_raw, list):
            raise MetadataError("daily_metadata_input_invalid")
        daily_report_items: list[str] = []
        seen_in_list: set[str] = set()
        for item_id in daily_report_items_raw:
            if not isinstance(item_id, str) or not item_id or item_id in seen_in_list:
                raise MetadataError("daily_metadata_input_invalid")
            seen_in_list.add(item_id)
            if isinstance(all_items, set) and item_id not in all_items:
                raise MetadataError("daily_metadata_input_invalid")
            daily_report_items.append(item_id)
        if isinstance(all_items, tuple) and not _is_ordered_subsequence(
            tuple(daily_report_items), all_items
        ):
            raise MetadataError("daily_metadata_input_invalid")
        if kind == "topic":
            for item_id in daily_report_items:
                if item_id in seen_topic_ids:
                    raise MetadataError("daily_metadata_input_invalid")
                seen_topic_ids.add(item_id)
        topic_locator = sel_raw["topic_locator"]
        if topic_locator is not None:
            topic_locator = _validate_target_locator_syntax(
                topic_locator, kind="topic"
            )
        replace_existing = sel_raw["replace_existing"]
        if type(replace_existing) is not bool:
            raise MetadataError("daily_metadata_input_invalid")
        if kind == "topic":
            if not daily_report_items:
                raise MetadataError("daily_metadata_input_invalid")
            if topic_locator is not None:
                raise MetadataError("daily_metadata_input_invalid")
        elif bool(daily_report_items) == (topic_locator is not None):
            raise MetadataError("daily_metadata_input_invalid")
        selections.append(
            MetadataSelection(
                kind=kind,
                locator=locator,
                daily_report_items=tuple(daily_report_items),
                topic_locator=topic_locator,
                replace_existing=replace_existing,
            )
        )
    _require_selections_canonical_order(selections)
    return selections


def _require_plan_selections_in_universe(
    plan: MetadataReviewPlan,
    universe: tuple[str, ...],
    *,
    error_code: str,
) -> None:
    """Bind a loaded plan's embedded projection to the complete live universe."""
    try:
        parsed = tuple(
            _parse_selections(_selection_projection(plan.selections), universe)
        )
    except MetadataError:
        raise MetadataError(error_code) from None
    if parsed != plan.selections:
        raise MetadataError(error_code)


def _plan_target_hashes(
    vault_root: Path,
    selections: list[MetadataSelection],
    *,
    error_code: str = "daily_metadata_input_invalid",
) -> tuple[
    list[tuple[str, str]],
    list[tuple[str, str]],
    tuple[tuple[str, _ObservedLeaf], ...],
]:
    """Compute hashes from one handle-bound observation per target."""
    before: list[tuple[str, str]] = []
    after: list[tuple[str, str]] = []
    target_paths = tuple(
        _admit_target_locator(vault_root, selection.locator, code=error_code)
        for selection in selections
    )
    topic_refs = _capture_topic_references(
        vault_root,
        selections,
        error_code=error_code,
    )
    for sel, target_path in zip(selections, target_paths, strict=True):
        observation = _observe_leaf(target_path, MAX_TARGET_BYTES, code=error_code)
        if observation.exists is not True or observation.raw is None:
            raise MetadataError(error_code)
        _require_target_semantics(
            observation.raw,
            sel.kind,
            error_code=error_code,
        )
        target_before = observation.raw
        before_hash = observation.sha256
        if before_hash is None:
            raise MetadataError(error_code)
        before.append((sel.locator, before_hash))
        proposed_bytes = _serialize_target_metadata(
            target_before,
            sel.daily_report_items if sel.daily_report_items else None,
            sel.topic_locator,
            replace_existing=sel.replace_existing,
        )
        after.append((sel.locator, _compute_sha256(proposed_bytes)))
    return before, after, topic_refs


def _recheck_plan_snapshot(
    vault_root: Path,
    review_root: Path,
    selection_path: Path,
    selections: list[MetadataSelection],
    scan_binding_sha256: str,
    target_before_sha256: list[tuple[str, str]],
    target_after_sha256: list[tuple[str, str]],
    topic_refs: tuple[tuple[str, _ObservedLeaf], ...],
) -> None:
    """Re-read the selection, re-scan, and re-read every target; any change from
    the first snapshot fails closed with daily_metadata_concurrent_change."""
    re_obj = _load_bounded_json_verified(selection_path, MAX_SELECTION_JSON_BYTES)
    re_docs = scan_daily_reports(vault_root)
    re_binding = _compute_sha256(make_daily_scan_binding(re_docs).encode("utf-8"))
    if re_binding != scan_binding_sha256:
        raise MetadataError("daily_metadata_concurrent_change")
    re_all = _scan_universe(re_docs)
    try:
        re_selections = _parse_selections(re_obj, re_all)
    except MetadataError as exc:
        raise MetadataError("daily_metadata_concurrent_change") from exc

    def _proj(selections):
        return [
            (s.kind, s.locator, tuple(s.daily_report_items), s.topic_locator, s.replace_existing)
            for s in selections
        ]

    if _proj(re_selections) != _proj(selections):
        raise MetadataError("daily_metadata_concurrent_change")
    re_before, re_after, re_topic_refs = _plan_target_hashes(
        vault_root,
        re_selections,
        error_code="daily_metadata_concurrent_change",
    )
    if list(re_before) != list(target_before_sha256) or list(re_after) != list(target_after_sha256):
        raise MetadataError("daily_metadata_concurrent_change")
    if re_topic_refs != topic_refs:
        raise MetadataError("daily_metadata_concurrent_change")


def _build_metadata_review_plan_core(
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    selection_path: Path,
    *,
    expected_scan_binding_sha256: str | None,
) -> MetadataReviewPlan:
    """Build and validate a plan from an admitted selection. Zero-write; every
    input read is bounded with read-before/read-after identity checks and the
    whole snapshot is re-checked for concurrent change."""
    selection_obj = _load_bounded_json_verified(selection_path, MAX_SELECTION_JSON_BYTES)
    report_documents = scan_daily_reports(vault_root)
    scan_binding_sha256 = _compute_sha256(
        make_daily_scan_binding(report_documents).encode("utf-8")
    )
    if (
        expected_scan_binding_sha256 is not None
        and (
            not _SHA256_RE.fullmatch(expected_scan_binding_sha256)
            or scan_binding_sha256 != expected_scan_binding_sha256
        )
    ):
        raise MetadataError("daily_metadata_binding_invalid")
    all_items = _scan_universe(report_documents)
    selections = _parse_selections(selection_obj, all_items)
    target_before_sha256, target_after_sha256, topic_refs = _plan_target_hashes(
        vault_root,
        selections,
    )
    _recheck_plan_snapshot(
        vault_root,
        review_root,
        selection_path,
        selections,
        scan_binding_sha256,
        target_before_sha256,
        target_after_sha256,
        topic_refs,
    )
    selection_projection = _selection_projection(selections)
    selection_sha256 = _compute_sha256(_canonical_json_bytes(selection_projection))
    try:
        selection_locator = selection_path.relative_to(review_root).as_posix()
    except ValueError:
        raise MetadataError("daily_metadata_input_invalid") from None
    draft = MetadataReviewPlan(
        schema="pkb-daily-metadata-plan-v1",
        selection_locator=selection_locator,
        selection_sha256=selection_sha256,
        scan_binding_sha256=scan_binding_sha256,
        selections=tuple(selections),
        target_before_sha256=tuple(target_before_sha256),
        target_after_sha256=tuple(target_after_sha256),
        plan_sha256="",
        write_performed=False,
    )
    return MetadataReviewPlan(
        schema=draft.schema,
        selection_locator=draft.selection_locator,
        selection_sha256=draft.selection_sha256,
        scan_binding_sha256=draft.scan_binding_sha256,
        selections=draft.selections,
        target_before_sha256=draft.target_before_sha256,
        target_after_sha256=draft.target_after_sha256,
        plan_sha256=_compute_sha256(_canonical_json_bytes(_plan_hash_projection(draft))),
        write_performed=draft.write_performed,
    )


def _plan_bytes(plan: MetadataReviewPlan) -> bytes:
    """Canonical plan bytes including the self-hash."""
    return _canonical_json_bytes(
        {**_plan_hash_projection(plan), "plan_sha256": plan.plan_sha256}
    )


def _build_metadata_review_plan_locked(
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    selection_path: Path,
    output_path: Path,
    *,
    expected_scan_binding_sha256: str | None,
) -> MetadataReviewPlan:
    """Locked plan build + atomic plan write. The caller must already hold the
    review-root KernelLock; never re-enters it and never calls the public helper."""
    selection_resolved = _admit_artifact_path(
        review_root, selection_path, suffix=".selection.json", allow_missing=False
    )
    output_resolved = _admit_artifact_path(
        review_root, output_path, suffix=".plan.json", allow_missing=True
    )
    plan = _build_metadata_review_plan_core(
        vault_root,
        review_root,
        review_root_id,
        selection_resolved,
        expected_scan_binding_sha256=expected_scan_binding_sha256,
    )
    data = _plan_bytes(plan)
    if len(data) > MAX_PLAN_JSON_BYTES:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    if (
        _require_ordinary_dir(review_root, code="daily_metadata_concurrent_change")
        != review_root_id
    ):
        raise MetadataError("daily_metadata_concurrent_change")
    output_before = _observe_leaf(
        output_resolved,
        MAX_PLAN_JSON_BYTES,
        code="daily_metadata_concurrent_change",
    )
    _atomic_replace_bytes(
        output_resolved,
        data,
        cap=MAX_PLAN_JSON_BYTES,
        temp_name=f".{output_resolved.name}.pkb-meta-plan.tmp",
        verify_parent=(output_resolved.parent, output_before.parent_id),
        expected=output_before,
    )
    return plan


def build_metadata_review_plan(
    vault_root: Path,
    review_root: Path,
    selection_path: Path,
    *,
    expected_scan_binding_sha256: str | None = None,
) -> MetadataReviewPlan:
    """Read and validate a selection under review_root without writing. Zero-write
    and lockless: the full snapshot is re-checked for concurrent change."""
    roots = _admit_roots(vault_root, review_root)
    try:
        selection_resolved = _admit_artifact_path(
            roots.review_resolved,
            selection_path,
            suffix=".selection.json",
            allow_missing=False,
        )
        return _build_metadata_review_plan_core(
            roots.vault_resolved,
            roots.review_resolved,
            roots.review_root_id,
            selection_resolved,
            expected_scan_binding_sha256=expected_scan_binding_sha256,
        )
    finally:
        _reprove_roots(roots)


@dataclass(frozen=True, slots=True)
class MetadataSelection:
    kind: Literal["topic", "report"]
    locator: str
    daily_report_items: tuple[str, ...]
    topic_locator: str | None
    replace_existing: bool = False


@dataclass(frozen=True, slots=True)
class MetadataReviewPlan:
    schema: Literal["pkb-daily-metadata-plan-v1"]
    selection_locator: str
    selection_sha256: str
    scan_binding_sha256: str
    selections: tuple[MetadataSelection, ...]
    target_before_sha256: tuple[tuple[str, str], ...]
    target_after_sha256: tuple[tuple[str, str], ...]
    plan_sha256: str
    write_performed: Literal[False]


@dataclass(frozen=True, slots=True)
class MetadataApproval:
    schema: Literal["pkb-daily-metadata-approval-v1"]
    plan_sha256: str
    review_id: str
    reviewed_on: date
    decision: Literal["approve"]
    approval_sha256: str


@dataclass(frozen=True, slots=True)
class MetadataReceiptEntry:
    kind: Literal["topic", "report"]
    locator: str
    before_sha256: str
    after_sha256: str
    daily_report_items: tuple[str, ...]
    topic_locator: str | None


@dataclass(frozen=True, slots=True)
class MetadataReceipt:
    schema: Literal["pkb-daily-metadata-review-v1"]
    review_status: Literal["reviewed"]
    plan_sha256: str
    approval_sha256: str
    scan_binding_sha256: str
    review_id: str
    reviewed_on: date
    entries: tuple[MetadataReceiptEntry, ...]
    receipt_sha256: str


@dataclass(frozen=True, slots=True)
class JournalEntry:
    target_locator: str
    before_exists: bool
    before_sha256: str | None
    after_exists: bool
    after_sha256: str | None
    backup_locator: str | None
    replacement_state: Literal[
        "pending",
        "before_replace",
        "after_replace_verified",
        "rollback_before",
        "rollback_after_verified",
        "unknown",
    ]


@dataclass(frozen=True, slots=True)
class MetadataJournal:
    schema: Literal["pkb-daily-metadata-journal-v1"]
    operation_id: str
    plan_sha256: str
    approval_sha256: str
    receipt_sha256: str
    receipt_locator: str
    receipt_backup_locator: str | None
    receipt_before_exists: bool
    receipt_before_sha256: str | None
    receipt_after_sha256: str
    state: Literal[
        "prepared",
        "target_before_replace",
        "target_after_replace",
        "receipt_before_replace",
        "receipt_after_replace",
        "committed",
        "rolled_back",
        "recovery_required",
    ]
    active_entry_ordinal: int | None
    entries: tuple[JournalEntry, ...]
    journal_sha256: str


@dataclass(frozen=True, slots=True)
class MetadataFinding:
    code: str
    severity: Literal["error", "warning"]
    item_ordinal: int | None


@dataclass(frozen=True, slots=True)
class MetadataApplyResult:
    schema: Literal["pkb-daily-metadata-result-v1"]
    operation: Literal["dry_run", "apply", "recover"]
    apply_status: Literal["not_attempted", "applied", "refused", "recovered", "recovery_required"]
    write_performed: bool
    plan_sha256: str
    approval_sha256: str
    receipt_sha256: str
    changed_locator_count: int
    errors: tuple[MetadataFinding, ...]
    warnings: tuple[MetadataFinding, ...]
    exit_code: Literal[0, 1, 2]


def _journal_projection(payload: dict) -> dict:
    return {key: value for key, value in payload.items() if key != "journal_sha256"}


def _journal_bytes(payload: dict) -> bytes:
    """Canonical journal bytes including the self-hash field."""
    body = dict(payload)
    body["journal_sha256"] = _compute_sha256(
        _canonical_json_bytes(_journal_projection(body))
    )
    return _canonical_json_bytes(body)


def _write_journal(
    path: Path,
    payload: dict,
    *,
    expected: _ObservedLeaf,
    verify_parent: tuple[Path, tuple[int, int]] | None = None,
    ownership: list[_CreationRecord] | None = None,
    outcome: _MutationOutcome | None = None,
    expected_code: str = "daily_metadata_concurrent_change",
) -> _ObservedLeaf:
    data = _journal_bytes(payload)
    if len(data) > MAX_JOURNAL_JSON_BYTES:
        raise MetadataError("daily_metadata_size_limit_exceeded")
    _recover_validate_journal_shape(_decode_journal_raw(data))
    return _atomic_replace_bytes(
        path,
        data,
        cap=MAX_JOURNAL_JSON_BYTES,
        temp_name=(
            f".{Path(path).name}.pkb-meta-{payload['operation_id']}.tmp"
        ),
        expected=expected,
        verify_parent=verify_parent,
        ownership=ownership,
        outcome=outcome,
        expected_code=expected_code,
    )


def _assert_journal_reloads(
    journal_resolved: Path,
    payload: dict,
    written_obs: _ObservedLeaf,
    *,
    code: str,
) -> _ObservedLeaf:
    """Fresh reload of the written journal: the on-disk journal must (1) be a
    stable ordinary file whose observation matches the write-time post
    observation (parent/leaf identity, raw bytes and hash), (2) validate and
    decode the journal entirely from that same observation's raw bytes (self
    hash, schema, operation_id), and (3) project to exactly the payload that was
    written. Missing, malformed, read-error or identity/payload mismatch all map
    to the caller's closing error code. Returns the fresh observation for later
    CAS use."""
    try:
        fresh_obs = _observe_leaf(journal_resolved, MAX_JOURNAL_JSON_BYTES, code=code)
    except MetadataError:
        raise MetadataError(code) from None
    if fresh_obs.exists is not True:
        raise MetadataError(code)
    try:
        loaded = _decode_journal_raw(fresh_obs.raw)
    except MetadataError:
        raise MetadataError(code) from None
    expected_projection = _journal_projection(payload)
    loaded_projection = _journal_projection(loaded)
    if loaded_projection != expected_projection:
        raise MetadataError(code)
    if fresh_obs != written_obs:
        raise MetadataError(code)
    return fresh_obs


def _write_recovery_required_transition(
    journal_resolved: Path,
    carried: dict,
    *,
    expected: _ObservedLeaf,
    outcome: _MutationOutcome,
) -> _ObservedLeaf | None:
    """Best-effort durable recovery_required transition. The caller must supply a
    fresh outcome. The journal write and a fresh reload (frozen payload plus full
    observation identity) must both succeed; otherwise None is returned and the
    caller still observes the real outcome flags (e.g. syscall_succeeded) to map
    release/fallback facts instead of inferring from the return value."""
    payload = dict(carried)
    payload["entries"] = [dict(e) for e in carried["entries"]]
    payload["state"] = "recovery_required"
    payload["active_entry_ordinal"] = None
    try:
        written_obs = _write_journal(
            journal_resolved,
            payload,
            verify_parent=(journal_resolved.parent, expected.parent_id),
            expected=expected,
            outcome=outcome,
            expected_code="daily_metadata_recovery_required",
        )
    except Exception:
        return None
    try:
        fresh_obs = _assert_journal_reloads(
            journal_resolved, payload, written_obs,
            code="daily_metadata_recovery_required",
        )
    except Exception:
        return None
    return fresh_obs


def _decode_journal_raw(raw: bytes) -> dict:
    """Validate and decode journal bytes in memory: bounded JSON object, exact
    schema, exact self hash and operation id shape."""
    obj = _decode_bounded_json(raw, MAX_JOURNAL_JSON_BYTES)
    if obj.get("schema") != "pkb-daily-metadata-journal-v1":
        raise MetadataError("daily_metadata_input_invalid")
    expected = _compute_sha256(_canonical_json_bytes(_journal_projection(obj)))
    if obj.get("journal_sha256") != expected:
        raise MetadataError("daily_metadata_concurrent_change")
    operation_id = obj.get("operation_id")
    if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id):
        raise MetadataError("daily_metadata_input_invalid")
    return obj


def _load_journal(path: Path) -> dict:
    return _decode_journal_raw(_read_bounded_json(path, MAX_JOURNAL_JSON_BYTES))


def _build_receipt(plan: MetadataReviewPlan, approval: MetadataApproval) -> MetadataReceipt:
    _require_plan_approval_binding(plan, approval)
    if not (
        len(plan.selections)
        == len(plan.target_before_sha256)
        == len(plan.target_after_sha256)
    ):
        raise MetadataError("daily_metadata_input_invalid")
    entries: list[MetadataReceiptEntry] = []
    for selection, before_pair, after_pair in zip(
        plan.selections,
        plan.target_before_sha256,
        plan.target_after_sha256,
        strict=True,
    ):
        before_locator, before_hash = before_pair
        after_locator, after_hash = after_pair
        if before_locator != selection.locator or after_locator != selection.locator:
            raise MetadataError("daily_metadata_input_invalid")
        _require_sha256(before_hash, code="daily_metadata_input_invalid")
        _require_sha256(after_hash, code="daily_metadata_input_invalid")
        entries.append(
            MetadataReceiptEntry(
                kind=selection.kind,
                locator=selection.locator,
                before_sha256=before_hash,
                after_sha256=after_hash,
                daily_report_items=selection.daily_report_items,
                topic_locator=selection.topic_locator,
            )
        )
    draft = MetadataReceipt(
        schema="pkb-daily-metadata-review-v1",
        review_status="reviewed",
        plan_sha256=plan.plan_sha256,
        approval_sha256=approval.approval_sha256,
        scan_binding_sha256=plan.scan_binding_sha256,
        review_id=approval.review_id,
        reviewed_on=approval.reviewed_on,
        entries=tuple(entries),
        receipt_sha256="",
    )
    return MetadataReceipt(
        schema=draft.schema,
        review_status=draft.review_status,
        plan_sha256=draft.plan_sha256,
        approval_sha256=draft.approval_sha256,
        scan_binding_sha256=draft.scan_binding_sha256,
        review_id=draft.review_id,
        reviewed_on=draft.reviewed_on,
        entries=draft.entries,
        receipt_sha256=_compute_sha256(
            _canonical_json_bytes(_receipt_projection(draft))
        ),
    )


def _reparse_from_stat(st, *, code: str = "daily_metadata_input_invalid") -> bool:
    """True when a single lstat result proves a reparse point. Any inability to
    prove non-reparse fails closed with MetadataError(code)."""
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if os.name != "nt":
        return False
    attributes = getattr(st, "st_file_attributes", None)
    if attributes is None:
        raise MetadataError(code)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _is_reparse(path: Path, *, code: str = "daily_metadata_input_invalid") -> bool:
    """True if the path is a symlink or any Windows reparse point (junction,
    mount point, cloud placeholder, etc.). Lexical only (follow_symlinks=False).
    Any stat failure or unreadable attributes fails closed with
    MetadataError(code) instead of returning False."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except (OSError, AttributeError):
        raise MetadataError(code) from None
    return _reparse_from_stat(st, code=code)


def _require_ordinary_dir(
    path: Path, *, code: str = "daily_metadata_input_invalid"
) -> tuple[int, int]:
    """Return the (st_dev, st_ino) identity of an existing ordinary non-reparse
    directory; raise MetadataError(code) otherwise. st_dev/st_ino must be
    present and non-zero (fail closed)."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        raise MetadataError(code) from None
    if not stat.S_ISDIR(st.st_mode) or _reparse_from_stat(st, code=code):
        raise MetadataError(code)
    dev = st.st_dev
    ino = getattr(st, "st_ino", 0)
    if not dev or not ino:
        raise MetadataError(code)
    return (dev, ino)


def _require_plain_directory_chain(
    root: Path, target: Path, *, code: str = "daily_metadata_input_invalid"
) -> tuple[tuple[int, int], ...]:
    """Walk every level from root to target (inclusive) and require each to be
    an existing ordinary non-reparse directory; return their identities. Any
    missing level, reparse point, or unreadable attribute fails closed."""
    try:
        root_abs = Path(os.path.abspath(os.fspath(root)))
        target_abs = Path(os.path.abspath(os.fspath(target)))
        target_abs.relative_to(root_abs)
    except (TypeError, ValueError, OSError):
        raise MetadataError(code) from None
    identities: list[tuple[int, int]] = []
    current = root_abs
    for part in (None, *target_abs.relative_to(root_abs).parts):
        if part is not None:
            current = current / part
        identities.append(_require_ordinary_dir(current, code=code))
    return tuple(identities)


def _admit_root_path(root: Path) -> tuple[Path, Path, tuple[int, int]]:
    """Admit a review/vault root with lexical-first ancestor guarding.

    The original lexical absolute path is walked level-by-level (no resolve),
    rejecting any symlink/junction/mount/reparse in its chain; only then is the
    path strictly resolved and its chain checked again. Lexical and resolved
    identities must agree (a junction appearing between the walks fails closed).
    Returns (lexical, resolved, identity)."""
    from personal_rag.windows_report_fs import _path_identity

    try:
        lexical = Path(os.path.abspath(os.fspath(root)))
    except (TypeError, ValueError, OSError):
        raise MetadataError("daily_metadata_input_invalid") from None
    _require_plain_directory_chain(Path(lexical.anchor), lexical)
    try:
        resolved = lexical.resolve(strict=True)
    except (OSError, RuntimeError):
        raise MetadataError("daily_metadata_input_invalid") from None
    _require_plain_directory_chain(Path(resolved.anchor), resolved)
    if _path_identity(resolved) != _path_identity(lexical):
        raise MetadataError("daily_metadata_input_invalid")
    identity = _require_ordinary_dir(lexical)
    if _require_ordinary_dir(resolved) != identity:
        raise MetadataError("daily_metadata_input_invalid")
    return lexical, resolved, identity


def _admit_review_root_frozen(
    vault_lexical: Path,
    vault_resolved: Path,
    vault_root_id: tuple[int, int],
    review_root: Path,
) -> tuple[Path, Path, tuple[int, int]]:
    """Admit review_root against an already-frozen vault admission. The vault is
    never re-admitted here; its identity is re-proven immediately before and
    after the review admission, the same-volume check compares frozen identities
    only, and lexical/resolved overlap is checked both directions. Any identity
    mismatch fails closed with daily_metadata_input_invalid. Returns the review
    (lexical, resolved, identity)."""
    if _require_ordinary_dir(vault_resolved, code="daily_metadata_input_invalid") != vault_root_id:
        raise MetadataError("daily_metadata_input_invalid")
    lexical_review, resolved_review, review_root_id = _admit_root_path(review_root)
    if _require_ordinary_dir(vault_resolved, code="daily_metadata_input_invalid") != vault_root_id:
        raise MetadataError("daily_metadata_input_invalid")
    if (
        _require_ordinary_dir(resolved_review, code="daily_metadata_input_invalid")
        != review_root_id
    ):
        raise MetadataError("daily_metadata_input_invalid")
    if vault_root_id[0] != review_root_id[0]:
        raise MetadataError("daily_metadata_input_invalid")
    vault_abs = Path(os.path.abspath(os.fspath(vault_lexical)))
    review_abs = Path(os.path.abspath(os.fspath(lexical_review)))
    if (
        vault_abs == review_abs
        or vault_abs in review_abs.parents
        or review_abs in vault_abs.parents
    ):
        raise MetadataError("daily_metadata_input_invalid")
    if (
        vault_resolved == resolved_review
        or vault_resolved in resolved_review.parents
        or resolved_review in vault_resolved.parents
    ):
        raise MetadataError("daily_metadata_input_invalid")
    if _require_ordinary_dir(vault_resolved, code="daily_metadata_input_invalid") != vault_root_id:
        raise MetadataError("daily_metadata_input_invalid")
    if (
        _require_ordinary_dir(resolved_review, code="daily_metadata_input_invalid")
        != review_root_id
    ):
        raise MetadataError("daily_metadata_input_invalid")
    return lexical_review, resolved_review, review_root_id


def _admit_roots(vault_root: Path, review_root: Path) -> _AdmittedRoots:
    """Single-consistency admission: vault is admitted exactly once and the
    review is admitted against that frozen vault. Initial admission failures use
    daily_metadata_input_invalid."""
    vault_lexical, vault_resolved, vault_root_id = _admit_root_path(vault_root)
    review_lexical, review_resolved, review_root_id = _admit_review_root_frozen(
        vault_lexical, vault_resolved, vault_root_id, review_root)
    return _AdmittedRoots(vault_lexical=vault_lexical, vault_resolved=vault_resolved,
                          vault_root_id=vault_root_id, review_lexical=review_lexical,
                          review_resolved=review_resolved, review_root_id=review_root_id)


def _reprove_roots(roots: _AdmittedRoots) -> None:
    """Re-admit using the frozen lexical paths and require the frozen roots to be
    unchanged. Any MetadataError during re-admission (missing, reparse, ancestor,
    identity change) is converted to daily_metadata_concurrent_change."""
    try:
        current = _admit_roots(roots.vault_lexical, roots.review_lexical)
    except MetadataError:
        raise MetadataError("daily_metadata_concurrent_change") from None
    if current != roots:
        raise MetadataError("daily_metadata_concurrent_change")


@dataclass(frozen=True, slots=True)
class _AdmittedReviewRoot:
    """Frozen admission of a single review root (approve has no vault)."""

    lexical: Path
    resolved: Path
    root_id: tuple[int, int]


def _admit_review_root_only(review_root: Path) -> _AdmittedReviewRoot:
    """Admit a review root without any vault: identity is captured once and
    re-proven immediately after; any mismatch fails closed."""
    lexical, resolved, root_id = _admit_root_path(review_root)
    if _require_ordinary_dir(resolved, code="daily_metadata_input_invalid") != root_id:
        raise MetadataError("daily_metadata_input_invalid")
    return _AdmittedReviewRoot(lexical=lexical, resolved=resolved, root_id=root_id)


def _reprove_review_root_only(frozen: _AdmittedReviewRoot) -> None:
    """Re-admit using the frozen lexical path and require the frozen root to be
    unchanged; any failure maps to daily_metadata_concurrent_change."""
    try:
        current = _admit_review_root_only(frozen.lexical)
    except MetadataError:
        raise MetadataError("daily_metadata_concurrent_change") from None
    if current != frozen:
        raise MetadataError("daily_metadata_concurrent_change")


def _admit_lock_leaf(review_root: Path) -> tuple[int, int] | None:
    """Freeze the lock leaf before acquiring the KernelLock: an existing lock
    leaf must be an ordinary non-reparse file (its identity is returned); an
    absent leaf returns None."""
    lock = Path(os.path.abspath(os.fspath(review_root))) / LOCK_BASENAME
    if not os.path.lexists(lock):
        return None
    return _file_identity(lock, code="daily_metadata_input_invalid")


def _admit_lock_leaf_recheck(
    review_root: Path,
    frozen_before: tuple[int, int] | None,
) -> tuple[int, int]:
    """Verify the lock leaf after acquiring (and again at closing): the leaf must
    exist and be an ordinary non-reparse file, and when frozen_before is not None
    its identity must equal the acquire-time frozen value. Missing, reparse, or
    identity change is daily_metadata_lock_failed. Returns the current identity
    which callers freeze for the closing recheck."""
    lock = Path(os.path.abspath(os.fspath(review_root))) / LOCK_BASENAME
    if not os.path.lexists(lock):
        raise MetadataError("daily_metadata_lock_failed")
    current = _file_identity(lock, code="daily_metadata_lock_failed")
    if _is_reparse(lock, code="daily_metadata_lock_failed"):
        raise MetadataError("daily_metadata_lock_failed")
    if frozen_before is not None and current != frozen_before:
        raise MetadataError("daily_metadata_lock_failed")
    return current


def _best_effort_lock_closing(review_root: Path, lock_acquired: tuple[int, int] | None) -> None:
    """Attempt the lock-leaf closing recheck on an exception path only; a closing
    failure is swallowed so it never masks the primary exception."""
    if lock_acquired is None:
        return
    try:
        _admit_lock_leaf_recheck(review_root, lock_acquired)
    except BaseException:
        pass


def _metadata_error_from_exception_context(exc: BaseException) -> MetadataError | None:
    """Return the nearest body MetadataError masked by a context-manager exit."""
    seen: set[int] = set()
    current = exc.__context__
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, MetadataError):
            return current
        current = current.__context__
    return None


def _best_effort_roots_closing(roots: _AdmittedRoots | None) -> None:
    """Attempt the frozen-roots closing reproof on an exception path only; a
    reproof failure is swallowed so it never masks the primary exception."""
    if roots is None:
        return
    try:
        _reprove_roots(roots)
    except BaseException:
        pass


def _admit_target_locator(
    vault_root: Path,
    locator: str,
    *,
    code: str = "daily_metadata_input_invalid",
) -> Path:
    """Admit a target locator: a route-conforming relative path whose lexical
    and resolved targets stay inside vault_root, with an ordinary non-reparse
    ancestor chain to the target parent."""
    locator = _validate_target_locator_syntax(locator, code=code)
    lexical = Path(*locator.split("/"))
    vault = Path(os.path.abspath(os.fspath(vault_root)))
    target = vault / lexical
    try:
        target.relative_to(vault)
    except ValueError:
        raise MetadataError(code) from None
    parent_id = _require_plain_directory_chain(vault, target.parent, code=code)[-1]
    exists = os.path.lexists(target)
    leaf_id = _file_identity(target, code=code) if exists else None
    try:
        resolved_root = vault.resolve(strict=True)
        resolved_parent = target.parent.resolve(strict=True)
        resolved_parent.relative_to(resolved_root)
        resolved = resolved_parent / target.name
        if exists:
            target.resolve(strict=True).relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        raise MetadataError(code) from None
    if _require_ordinary_dir(target.parent, code=code) != parent_id:
        raise MetadataError(code)
    if leaf_id is not None and _file_identity(target, code=code) != leaf_id:
        raise MetadataError(code)
    return resolved


def _admit_backup_locator(
    review_root: Path,
    backup_locator: str,
    operation_id: str,
    *,
    code: str = "daily_metadata_rollback_failed",
) -> Path:
    """Admit a backup locator bound to the exact current operation_id transaction
    directory, with lexical+resolved containment and an ordinary non-reparse
    ancestor chain; the leaf must be a non-reparse ordinary file."""
    if not isinstance(backup_locator, str) or not backup_locator:
        raise MetadataError(code)
    if (
        "\\" in backup_locator
        or ":" in backup_locator
        or backup_locator.startswith("/")
    ):
        raise MetadataError(code)
    try:
        relative = Path(backup_locator)
    except (TypeError, ValueError):
        raise MetadataError(code) from None
    parts = relative.parts
    if relative.is_absolute() or len(parts) != 3:
        raise MetadataError(code)
    if any(part in ("", ".", "..") for part in parts):
        raise MetadataError(code)
    if parts[0] != TRANSACTION_ROOT_BASENAME:
        raise MetadataError(code)
    if parts[1] != operation_id or not re.fullmatch(r"[0-9a-f]{32}", parts[1]):
        raise MetadataError(code)
    review = Path(os.path.abspath(os.fspath(review_root)))
    backup = review / relative
    try:
        backup.relative_to(review)
    except ValueError:
        raise MetadataError(code) from None
    _require_plain_directory_chain(review, backup.parent, code=code)
    try:
        resolved = backup.resolve(strict=False)
        resolved.relative_to(review.resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        raise MetadataError(code) from None
    try:
        st = os.stat(backup, follow_symlinks=False)
    except OSError:
        raise MetadataError(code) from None
    if not stat.S_ISREG(st.st_mode) or _reparse_from_stat(st, code=code):
        raise MetadataError(code)
    return backup


def _observe_owned_backup(
    review_root: Path,
    backup_locator: str,
    operation_id: str,
    *,
    ownership: tuple[_CreationRecord, ...],
    expected_sha256: str,
    cap: int,
) -> _ObservedLeaf:
    """Admit and observe an immediate-rollback backup bound to creation time.

    Locator admission alone is not ownership: the leaf may be swapped between
    admission and use. The single-handle observation must therefore match the
    exact creation record path, parent identity, leaf identity, hash and cap.
    """
    backup = _admit_backup_locator(
        review_root,
        backup_locator,
        operation_id,
        code="daily_metadata_rollback_failed",
    )
    if (
        type(ownership) is not tuple
        or type(cap) is not int
        or cap <= 0
        or not isinstance(expected_sha256, str)
        or not _SHA256_RE.fullmatch(expected_sha256)
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    backup_path = Path(os.path.abspath(os.fspath(backup)))
    matching: list[_CreationRecord] = []
    for record in ownership:
        if type(record) is not _CreationRecord:
            raise MetadataError("daily_metadata_rollback_failed")
        record_path = Path(os.path.abspath(os.fspath(record.path)))
        if record_path == backup_path:
            matching.append(record)
    if len(matching) != 1:
        raise MetadataError("daily_metadata_rollback_failed")
    record = matching[0]
    if record.cap != cap or record.intended_sha != expected_sha256:
        raise MetadataError("daily_metadata_rollback_failed")
    observed = _observe_leaf(
        backup,
        cap,
        code="daily_metadata_rollback_failed",
    )
    if (
        observed.exists is not True
        or observed.parent_id != record.parent_id
        or observed.leaf_id != record.identity
        or observed.sha256 != record.intended_sha
        or observed.raw is None
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    return observed


def _verify_dir_identity(path: Path, expected: tuple[int, int], code: str) -> None:
    """Re-verify a directory's current identity matches a previously captured
    identity; fail closed with MetadataError(code) otherwise."""
    if _require_ordinary_dir(path, code=code) != expected:
        raise MetadataError(code)


def _file_identity(
    path: Path, *, code: str = "daily_metadata_input_invalid"
) -> tuple[int, int]:
    """Return (st_dev, st_ino) of an existing ordinary non-reparse file; fail
    closed on missing/zero identity, non-regular type, reparse, or OSError."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        raise MetadataError(code) from None
    if not stat.S_ISREG(st.st_mode) or _reparse_from_stat(st, code=code):
        raise MetadataError(code)
    dev = st.st_dev
    ino = getattr(st, "st_ino", 0)
    if not dev or not ino:
        raise MetadataError(code)
    return (dev, ino)


def _contained_under(root: Path, path: Path) -> None:
    """Require the resolved path to stay inside root and be reparse-free; raise
    daily_metadata_rollback_failed otherwise."""
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        raise MetadataError("daily_metadata_rollback_failed") from None
    if _is_reparse(path, code="daily_metadata_rollback_failed"):
        raise MetadataError("daily_metadata_rollback_failed")


def _verify_directory_handle(
    handle: int, path: Path, expected_id: tuple[int, int], *, code: str
) -> None:
    """Verify an open directory handle: ordinary directory, non-reparse,
    identity == expected_id, and final path == expected path."""
    from personal_rag.windows_report_fs import (
        _FILE_ATTRIBUTE_DIRECTORY,
        _FILE_ATTRIBUTE_REPARSE_POINT,
        _final_path,
        _get_information,
        _path_identity,
    )

    try:
        info = _get_information(handle)
        if not (info.file_attributes & _FILE_ATTRIBUTE_DIRECTORY):
            raise MetadataError(code)
        if info.file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise MetadataError(code)
        current_id = _require_ordinary_dir(path, code=code)
        if current_id != expected_id:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
    except MetadataError:
        raise
    except OSError:
        raise MetadataError(code) from None


def _pin_directory(
    path: Path,
    expected_id: tuple[int, int],
    *,
    code: str,
    allow_share_write: bool = True,
) -> int:
    """Open a directory handle with a share mode that forbids DELETE (pinning it
    against rename/delete), verifying identity/final-path/non-reparse. Returns
    the open handle; caller must close it."""
    from personal_rag.windows_report_fs import (
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_LIST_DIRECTORY,
        _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_READ,
        _FILE_SHARE_WRITE,
        _FILE_TRAVERSE,
        _close_handle,
        _create_file,
    )

    handle = _create_file(
        path,
        desired_access=_FILE_READ_ATTRIBUTES | _FILE_LIST_DIRECTORY | _FILE_TRAVERSE,
        share_mode=_FILE_SHARE_READ | (_FILE_SHARE_WRITE if allow_share_write else 0),
        flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
    )
    try:
        _verify_directory_handle(handle, path, expected_id, code=code)
    except Exception:
        _close_handle(handle)
        raise
    return handle


def _journal_ownership_verified(raw: bytes, *, expected_sha256: str, operation_id: str) -> bool:
    """True when the journal bytes prove canonical-bytes hash, schema, and the
    exact current operation_id."""
    if len(raw) > MAX_JOURNAL_JSON_BYTES:
        return False
    if _compute_sha256(raw) != expected_sha256:
        return False
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(obj, dict) or obj.get("schema") != "pkb-daily-metadata-journal-v1":
        return False
    if obj.get("operation_id") != operation_id:
        return False
    return True


def _delete_owned_journal(
    journal: Path,
    review_root: Path,
    journal_parent_id: tuple[int, int],
    *,
    ownership: _CreationRecord,
    expected_sha256: str,
    operation_id: str,
    started_empty: bool,
) -> None:
    """Handle-bound deletion of the operation-owned journal after proving
    ownership (canonical-bytes hash, schema, operation_id, ordinary non-reparse
    leaf, final path). Any unprovable condition raises
    daily_metadata_cleanup_failed and leaves the journal in place."""
    if not started_empty:
        raise MetadataError("daily_metadata_cleanup_failed")
    journal_abs = Path(os.path.abspath(os.fspath(journal)))
    if (
        type(ownership) is not _CreationRecord
        or Path(os.path.abspath(os.fspath(ownership.path))) != journal_abs
        or ownership.parent_id != journal_parent_id
        or ownership.intended_sha != expected_sha256
        or ownership.cap != MAX_JOURNAL_JSON_BYTES
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    _require_plain_directory_chain(
        review_root, journal.parent, code="daily_metadata_cleanup_failed"
    )
    if (
        _require_ordinary_dir(journal.parent, code="daily_metadata_cleanup_failed")
        != journal_parent_id
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    if os.name == "nt":
        _delete_owned_journal_nt(
            journal_abs,
            journal.parent,
            journal_parent_id,
            expected_identity=ownership.identity,
            expected_sha256=expected_sha256,
            operation_id=operation_id,
        )
    else:
        _delete_owned_journal_posix(
            journal_abs,
            expected_identity=ownership.identity,
            expected_sha256=expected_sha256,
            operation_id=operation_id,
        )


def _delete_owned_journal_nt(
    journal: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    *,
    expected_identity: tuple[int, int],
    expected_sha256: str,
    operation_id: str,
) -> None:
    import ctypes

    from personal_rag.windows_report_fs import (
        _DELETE,
        _FILE_ATTRIBUTE_DIRECTORY,
        _FILE_ATTRIBUTE_REPARSE_POINT,
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_SHARE_READ,
        _GENERIC_READ,
        FILE_DISPOSITION_INFO_CLASS,
        _close_handle,
        _create_file,
        _FileDispositionInformation,
        _final_path,
        _get_information,
        _path_identity,
        _set_file_information_by_handle,
    )

    root_pin: int | None = None
    try:
        root_pin = _pin_directory(review_root, review_root_id, code="daily_metadata_cleanup_failed")
        leaf = _create_file(
            journal,
            desired_access=_GENERIC_READ | _DELETE,
            share_mode=_FILE_SHARE_READ,
            flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        )
        try:
            info = _get_information(leaf)
            if info.file_attributes & (
                _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            initial_index = (info.file_index_high << 32) | info.file_index_low
            initial_handle_id = (
                int(info.volume_serial_number),
                int(initial_index),
            )
            if (
                _file_identity(journal, code="daily_metadata_cleanup_failed")
                != expected_identity
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            if _path_identity(_final_path(leaf)) != _path_identity(journal):
                raise MetadataError("daily_metadata_cleanup_failed")
            raw = _read_handle_bounded_nt(
                leaf, MAX_JOURNAL_JSON_BYTES, code="daily_metadata_cleanup_failed"
            )
            if not _journal_ownership_verified(
                raw, expected_sha256=expected_sha256, operation_id=operation_id
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            closing = _get_information(leaf)
            closing_index = (closing.file_index_high << 32) | closing.file_index_low
            if closing.file_attributes & (
                _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            closing_handle_id = (
                int(closing.volume_serial_number),
                int(closing_index),
            )
            if closing_handle_id != initial_handle_id:
                raise MetadataError("daily_metadata_cleanup_failed")
            closing_size = (closing.file_size_high << 32) | closing.file_size_low
            if closing_size != len(raw):
                raise MetadataError("daily_metadata_cleanup_failed")
            _verify_directory_handle(
                root_pin, review_root, review_root_id, code="daily_metadata_cleanup_failed"
            )
            if (
                _file_identity(journal, code="daily_metadata_cleanup_failed")
                != expected_identity
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            if _path_identity(_final_path(leaf)) != _path_identity(journal):
                raise MetadataError("daily_metadata_cleanup_failed")
            disposition = _FileDispositionInformation(delete_file=True)
            _set_file_information_by_handle(
                leaf,
                FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            )
        finally:
            _close_handle(leaf)
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    finally:
        if root_pin is not None:
            _close_handle(root_pin)


def _delete_owned_journal_posix(
    journal: Path,
    *,
    expected_identity: tuple[int, int],
    expected_sha256: str,
    operation_id: str,
) -> None:
    """POSIX fallback for journal deletion. Honest limits: there is no fd-based
    unlink, so the leaf can be swapped for another ordinary file between the last
    ownership check and os.unlink; symlinks/reparse-like objects are never
    followed because the chain guard and leaf type checks run immediately before."""
    try:
        raw = _read_bounded_bytes(journal, MAX_JOURNAL_JSON_BYTES)
    except MetadataError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    if not _journal_ownership_verified(
        raw, expected_sha256=expected_sha256, operation_id=operation_id
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        st = os.stat(journal, follow_symlinks=False)
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    if not stat.S_ISREG(st.st_mode) or _reparse_from_stat(st, code="daily_metadata_cleanup_failed"):
        raise MetadataError("daily_metadata_cleanup_failed")
    if (int(st.st_dev), int(getattr(st, "st_ino", 0))) != expected_identity:
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        if os.path.normcase(os.fspath(journal.resolve())) != os.path.normcase(
            os.fspath(Path(os.path.abspath(os.fspath(journal))))
        ):
            raise MetadataError("daily_metadata_cleanup_failed")
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    try:
        journal.unlink()
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None


def _admit_transaction_root(
    review_root: Path,
) -> tuple[tuple[int, int], tuple[int, int], bool]:
    """Validate review_root as an ordinary directory (identity re-checked across
    creation), reject a pre-existing reparse transaction_root BEFORE any write,
    create it exclusively when absent, and return both identities plus whether
    this call created the transaction root."""
    review_root_id = _require_ordinary_dir(review_root)
    transaction_root = review_root / TRANSACTION_ROOT_BASENAME
    transaction_root_created = False
    if os.path.lexists(transaction_root):
        _require_ordinary_dir(transaction_root)
    else:
        try:
            transaction_root.mkdir(exist_ok=False)
        except FileExistsError:
            raise MetadataError("daily_metadata_concurrent_change") from None
        except OSError:
            raise MetadataError("daily_metadata_write_failed") from None
        transaction_root_created = True
    if _require_ordinary_dir(review_root) != review_root_id:
        raise MetadataError("daily_metadata_input_invalid")
    transaction_root_id = _require_ordinary_dir(transaction_root)
    return review_root_id, transaction_root_id, transaction_root_created


def _nt_query_directory_file(handle: int) -> list[str]:
    """Enumerate directory entry names through an open (pinned) handle via
    NtQueryDirectoryFile, so no path-based re-open is needed."""
    import ctypes
    from ctypes import wintypes

    from personal_rag.windows_report_fs import _IoStatusBlock, _ntdll, _raise_ntstatus

    class _FileDirectoryInformation(ctypes.Structure):
        _fields_ = [
            ("next_entry_offset", wintypes.DWORD),
            ("file_index", wintypes.DWORD),
            ("creation_time", wintypes.LARGE_INTEGER),
            ("last_access_time", wintypes.LARGE_INTEGER),
            ("last_write_time", wintypes.LARGE_INTEGER),
            ("change_time", wintypes.LARGE_INTEGER),
            ("end_of_file", wintypes.LARGE_INTEGER),
            ("allocation_size", wintypes.LARGE_INTEGER),
            ("file_attributes", wintypes.DWORD),
            ("file_name_length", wintypes.DWORD),
            ("file_name", wintypes.WCHAR * 1),
        ]

    query = _ntdll().NtQueryDirectoryFile
    query.argtypes = (
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.LPVOID,
        ctypes.POINTER(_IoStatusBlock),
        wintypes.LPVOID,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.BOOLEAN,
        wintypes.LPVOID,
        wintypes.BOOLEAN,
    )
    query.restype = wintypes.LONG
    names: list[str] = []
    restart = True
    while True:
        buffer = ctypes.create_string_buffer(65536)
        io = _IoStatusBlock()
        status = query(
            handle,
            None,
            None,
            None,
            ctypes.byref(io),
            buffer,
            len(buffer),
            1,  # FileDirectoryInformation
            False,
            None,
            restart,
        )
        if (status & 0xFFFFFFFF) == 0x80000006:  # STATUS_NO_MORE_FILES
            break
        _raise_ntstatus(status)
        offset = 0
        info_size = ctypes.sizeof(_FileDirectoryInformation)
        while offset + info_size <= len(buffer):
            entry = _FileDirectoryInformation.from_buffer(buffer, offset)
            name_len = int(entry.file_name_length)
            name_off = _FileDirectoryInformation.file_name.offset
            raw = ctypes.string_at(
                ctypes.addressof(buffer) + offset + name_off, name_len
            )
            names.append(raw.decode("utf-16-le"))
            nxt = int(entry.next_entry_offset)
            if nxt == 0:
                break
            offset += nxt
        restart = False
    return names


def _delete_leaf_handle_safe(
    path: Path,
    expected_identity: tuple[int, int],
    *,
    code: str = "daily_metadata_cleanup_failed",
) -> None:
    """Open a leaf with OPEN_REPARSE_POINT (never traversing), require an
    ordinary non-reparse file whose handle identity and final path match the
    Phase 1 capture, and delete the verified object via
    FileDispositionInformation on its handle. Any mismatch fails closed and
    the disposition is never issued."""
    import ctypes

    from personal_rag.windows_report_fs import (
        _DELETE,
        _FILE_ATTRIBUTE_DIRECTORY,
        _FILE_ATTRIBUTE_REPARSE_POINT,
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_SHARE_READ,
        _GENERIC_READ,
        FILE_DISPOSITION_INFO_CLASS,
        _close_handle,
        _create_file,
        _FileDispositionInformation,
        _final_path,
        _get_information,
        _path_identity,
        _set_file_information_by_handle,
    )

    handle = _create_file(
        path,
        desired_access=_GENERIC_READ | _DELETE,
        share_mode=_FILE_SHARE_READ,
        flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
    )
    try:
        info = _get_information(handle)
        if info.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise MetadataError(code)
        file_index = (info.file_index_high << 32) | info.file_index_low
        initial_handle_id = (int(info.volume_serial_number), int(file_index))
        if _file_identity(path, code=code) != expected_identity:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        closing = _get_information(handle)
        closing_index = (closing.file_index_high << 32) | closing.file_index_low
        closing_handle_id = (
            int(closing.volume_serial_number),
            int(closing_index),
        )
        if closing.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise MetadataError(code)
        if closing_handle_id != initial_handle_id:
            raise MetadataError(code)
        if _file_identity(path, code=code) != expected_identity:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        disposition = _FileDispositionInformation(delete_file=True)
        _set_file_information_by_handle(
            handle,
            FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        )
    except OSError:
        raise MetadataError(code) from None
    finally:
        _close_handle(handle)


def _delete_verified_leaf_handle(
    path: Path,
    entry: _ManifestEntry,
    *,
    code: str = "daily_metadata_cleanup_failed",
    outcome: _MutationOutcome | None = None,
) -> None:
    """Delete one operation-owned backup through a single verified handle: the
    handle opens with OPEN_REPARSE_POINT (never traversing), and on the same
    handle proves ordinary non-reparse type, parent identity, leaf identity,
    final path, bounded raw bytes and their hash against the frozen expected
    manifest entry, and only then issues the delete disposition. Any mismatch
    preserves the leaf (no disposition) and fails closed. On platforms where
    handle ownership cannot be proven (non-Windows), preserve and fail closed."""
    if os.name != "nt":
        raise MetadataError(code)
    import ctypes

    from personal_rag.windows_report_fs import (
        _DELETE,
        _FILE_ATTRIBUTE_DIRECTORY,
        _FILE_ATTRIBUTE_REPARSE_POINT,
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_SHARE_READ,
        _GENERIC_READ,
        FILE_DISPOSITION_INFO_CLASS,
        _close_handle,
        _create_file,
        _FileDispositionInformation,
        _final_path,
        _get_information,
        _path_identity,
        _set_file_information_by_handle,
    )
    if entry.cap is None or entry.is_dir or entry.is_reparse:
        raise MetadataError(code)
    if outcome is not None:
        _require_fresh_mutation_outcome(outcome)
    if _require_ordinary_dir(path.parent, code=code) != entry.parent_id:
        raise MetadataError(code)
    parent_pin: int | None = None
    handle: int | None = None
    try:
        parent_pin = _pin_directory(
            path.parent, entry.parent_id, code=code, allow_share_write=False
        )
        handle = _create_file(
            path,
            desired_access=_GENERIC_READ | _DELETE,
            share_mode=_FILE_SHARE_READ,
            flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        )
        info = _get_information(handle)
        if info.file_attributes & (_FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT):
            raise MetadataError(code)
        file_index = (info.file_index_high << 32) | info.file_index_low
        initial_handle_id = (int(info.volume_serial_number), int(file_index))
        if _file_identity(path, code=code) != entry.leaf_id:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        size = (info.file_size_high << 32) | info.file_size_low
        if size > entry.cap:
            raise MetadataError(code)
        raw = _read_handle_bounded_nt(handle, entry.cap, code=code)
        if len(raw) != size or _compute_sha256(raw) != entry.sha256:
            raise MetadataError(code)
        closing = _get_information(handle)
        closing_index = (closing.file_index_high << 32) | closing.file_index_low
        if closing.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise MetadataError(code)
        closing_handle_id = (
            int(closing.volume_serial_number),
            int(closing_index),
        )
        if closing_handle_id != initial_handle_id:
            raise MetadataError(code)
        closing_size = (closing.file_size_high << 32) | closing.file_size_low
        if closing_size != size:
            raise MetadataError(code)
        _verify_directory_handle(parent_pin, path.parent, entry.parent_id, code=code)
        if _file_identity(path, code=code) != entry.leaf_id:
            raise MetadataError(code)
        if _path_identity(_final_path(handle)) != _path_identity(path):
            raise MetadataError(code)
        disposition = _FileDispositionInformation(delete_file=True)
        if outcome is not None:
            outcome.attempted = True
        _set_file_information_by_handle(
            handle,
            FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        )
        if outcome is not None:
            outcome.syscall_succeeded = True
    except OSError:
        raise MetadataError(code) from None
    finally:
        if handle is not None:
            _close_handle(handle)
        if parent_pin is not None:
            _close_handle(parent_pin)


def _delete_directory_handle_safe(
    path: Path, expected_id: tuple[int, int], *, code: str = "daily_metadata_cleanup_failed"
) -> None:
    """Delete an empty ordinary directory through its verified handle."""
    import ctypes

    from personal_rag.windows_report_fs import (
        _DELETE,
        _FILE_FLAG_BACKUP_SEMANTICS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_READ,
        _FILE_SHARE_WRITE,
        FILE_DISPOSITION_INFO_CLASS,
        _close_handle,
        _create_file,
        _FileDispositionInformation,
        _set_file_information_by_handle,
    )

    _FILE_SHARE_DELETE = 0x00000004
    handle = _create_file(
        path,
        desired_access=_DELETE | _FILE_READ_ATTRIBUTES,
        share_mode=_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
    )
    try:
        _verify_directory_handle(handle, path, expected_id, code=code)
        disposition = _FileDispositionInformation(delete_file=True)
        _set_file_information_by_handle(
            handle,
            FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        )
    except OSError:
        raise MetadataError(code) from None
    finally:
        _close_handle(handle)


def _delete_empty_directory_posix(path: Path, expected_id: tuple[int, int]) -> None:
    """Remove one empty ordinary directory on POSIX; a non-empty directory
    (other operation entries) is kept without error."""
    if _require_ordinary_dir(path, code="daily_metadata_cleanup_failed") != expected_id:
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        os.rmdir(path)
    except OSError:
        pass


def _cleanup_created_empty_transaction_root(
    review_root: Path,
    review_root_id: tuple[int, int],
    transaction_root: Path,
    transaction_root_id: tuple[int, int],
) -> None:
    """Remove an exclusively created transaction root only while its frozen
    identity and empty manifest remain provable. Preserve any foreign child."""
    code = "daily_metadata_cleanup_failed"
    _require_plain_directory_chain(review_root, transaction_root, code=code)
    if _require_ordinary_dir(review_root, code=code) != review_root_id:
        raise MetadataError(code)
    if _require_ordinary_dir(transaction_root, code=code) != transaction_root_id:
        raise MetadataError(code)
    if os.name == "nt":
        from personal_rag.windows_report_fs import _close_handle

        root_pin = _pin_directory(transaction_root, transaction_root_id, code=code)
        try:
            children = [
                name
                for name in _nt_query_directory_file(root_pin)
                if name not in (".", "..")
            ]
            if children:
                raise MetadataError(code)
            _verify_directory_handle(
                root_pin, transaction_root, transaction_root_id, code=code
            )
        finally:
            _close_handle(root_pin)
        _delete_directory_handle_safe(transaction_root, transaction_root_id, code=code)
    else:
        try:
            with os.scandir(transaction_root) as it:
                if any(True for _entry in it):
                    raise MetadataError(code)
            os.rmdir(transaction_root)
        except MetadataError:
            raise
        except OSError:
            raise MetadataError(code) from None
    if os.path.lexists(transaction_root):
        raise MetadataError(code)


def _cleanup_transaction_dir_nt(
    transaction_dir: Path,
    transaction_root: Path,
    transaction_root_id: tuple[int, int],
    transaction_dir_id: tuple[int, int],
    *,
    expected_child_names: set[str],
    ownership_manifest: tuple[_ManifestEntry, ...] | None = None,
) -> None:
    """Windows dual-pin cleanup, strictly two phase. Phase 1 keeps
    transaction_root and operation_dir pinned (share mode without DELETE),
    snapshots the child set through the pinned operation_dir handle and fully
    validates it (no missing/extra/duplicate; each child an ordinary
    non-reparse file) while capturing every leaf identity, with zero
    deletions. Phase 2 re-verifies each leaf handle identity and final path
    before an OPEN_REPARSE_POINT disposition. The transaction_root is removed
    only when provably empty; sibling operation entries are never touched.
    Both pins are closed exactly once on every path: transaction_root in the
    outer finally, operation_dir in the inner guarded finally."""
    from personal_rag.windows_report_fs import _close_handle

    troot_pin = _pin_directory(
        transaction_root, transaction_root_id, code="daily_metadata_cleanup_failed"
    )
    try:
        opdir_pin: int | None = None
        try:
            opdir_pin = _pin_directory(
                transaction_dir, transaction_dir_id, code="daily_metadata_cleanup_failed"
            )
            # Phase 1: read-only snapshot and full validation (zero deletions).
            observed = [
                name
                for name in _nt_query_directory_file(opdir_pin)
                if name not in (".", "..")
            ]
            if len(observed) != len(set(observed)):
                raise MetadataError("daily_metadata_cleanup_failed")
            if set(observed) != expected_child_names:
                raise MetadataError("daily_metadata_cleanup_failed")
            owned_by_name = None
            if ownership_manifest is not None:
                owned_by_name = {entry.name: entry for entry in ownership_manifest}
                if len(owned_by_name) != len(ownership_manifest):
                    raise MetadataError("daily_metadata_cleanup_failed")
                if set(owned_by_name) != expected_child_names:
                    raise MetadataError("daily_metadata_cleanup_failed")
            captured_identity: dict[str, tuple[int, int]] = {}
            for name in sorted(expected_child_names):
                child = transaction_dir / name
                if owned_by_name is None:
                    captured_identity[name] = _file_identity(
                        child, code="daily_metadata_cleanup_failed"
                    )
                else:
                    expected = owned_by_name[name]
                    if expected.cap is None:
                        raise MetadataError("daily_metadata_cleanup_failed")
                    observed_child = _observe_leaf(
                        child, expected.cap, code="daily_metadata_cleanup_failed"
                    )
                    if (
                        observed_child.exists is not True
                        or observed_child.parent_id != expected.parent_id
                        or observed_child.leaf_id != expected.leaf_id
                        or observed_child.sha256 != expected.sha256
                    ):
                        raise MetadataError("daily_metadata_cleanup_failed")
            # Phase 2: delete only after Phase 1 fully succeeded.
            for name in sorted(expected_child_names):
                child = transaction_dir / name
                if owned_by_name is None:
                    _delete_leaf_handle_safe(child, captured_identity[name])
                else:
                    _delete_verified_leaf_handle(child, owned_by_name[name])
            remaining = [
                n for n in _nt_query_directory_file(opdir_pin) if n not in (".", "..")
            ]
            if remaining:
                raise MetadataError("daily_metadata_cleanup_failed")
        finally:
            if opdir_pin is not None:
                _close_handle(opdir_pin)
        _delete_directory_handle_safe(
            transaction_dir, transaction_dir_id, code="daily_metadata_cleanup_failed"
        )
        if os.path.lexists(transaction_dir):
            raise MetadataError("daily_metadata_cleanup_failed")
        _verify_directory_handle(
            troot_pin, transaction_root, transaction_root_id, code="daily_metadata_cleanup_failed"
        )
        siblings = [
            n for n in _nt_query_directory_file(troot_pin) if n not in (".", "..")
        ]
        if siblings:
            return
    finally:
        _close_handle(troot_pin)
    _delete_directory_handle_safe(
        transaction_root, transaction_root_id, code="daily_metadata_cleanup_failed"
    )


def _cleanup_transaction_dir_posix(
    transaction_dir: Path,
    transaction_root: Path,
    transaction_root_id: tuple[int, int],
    transaction_dir_id: tuple[int, int],
    *,
    expected_child_names: set[str],
    ownership_manifest: tuple[_ManifestEntry, ...] | None = None,
) -> None:
    """POSIX cleanup, strictly two phase. Phase 1 snapshots the child set and
    fully validates it (no missing/extra/duplicate; each child an ordinary
    non-reparse file whose resolved path matches) while capturing every leaf
    (st_dev, st_ino) identity, with zero deletions. Phase 2 re-verifies each
    leaf type, reparse state, identity and resolved path immediately before
    unlink. Honest limits: no fd-based unlink exists, so a leaf swapped
    between the re-check and os.unlink is a documented TOCTOU remainder;
    transaction_root is removed only when empty."""
    if ownership_manifest is not None:
        # POSIX has no fd-relative unlink in the supported primitive set. When
        # apply supplies creation-time ownership, preserve every leaf and fail
        # closed instead of reintroducing a path-check -> unlink race.
        raise MetadataError("daily_metadata_cleanup_failed")
    if (
        _require_ordinary_dir(transaction_dir, code="daily_metadata_cleanup_failed")
        != transaction_dir_id
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        with os.scandir(transaction_dir) as it:
            entries = list(it)
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    def _posix_path_unchanged(p: Path) -> bool:
        """The resolved leaf path must equal its lexical absolute path."""
        try:
            return os.path.normcase(os.fspath(p.resolve())) == os.path.normcase(
                os.fspath(Path(os.path.abspath(os.fspath(p))))
            )
        except OSError:
            return False

    # Phase 1: read-only snapshot and full validation (zero deletions).
    observed = [entry.name for entry in entries if entry.name not in (".", "..")]
    if len(observed) != len(set(observed)):
        raise MetadataError("daily_metadata_cleanup_failed")
    if set(observed) != expected_child_names:
        raise MetadataError("daily_metadata_cleanup_failed")
    captured_identity: dict[str, tuple[int, int]] = {}
    for name in sorted(expected_child_names):
        path = transaction_dir / name
        if not _posix_path_unchanged(path):
            raise MetadataError("daily_metadata_cleanup_failed")
        captured_identity[name] = _file_identity(
            path, code="daily_metadata_cleanup_failed"
        )
    # Phase 2: delete only after Phase 1 fully succeeded.
    for name in sorted(expected_child_names):
        path = transaction_dir / name
        if not _posix_path_unchanged(path):
            raise MetadataError("daily_metadata_cleanup_failed")
        current = _file_identity(path, code="daily_metadata_cleanup_failed")
        if current != captured_identity[name]:
            raise MetadataError("daily_metadata_cleanup_failed")
        try:
            os.unlink(path)
        except OSError:
            raise MetadataError("daily_metadata_cleanup_failed") from None
    if (
        _require_ordinary_dir(transaction_dir, code="daily_metadata_cleanup_failed")
        != transaction_dir_id
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        os.rmdir(transaction_dir)
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    _delete_empty_directory_posix(transaction_root, transaction_root_id)


def _cleanup_transaction_dir(
    transaction_dir: Path,
    review_root: Path,
    expected_root_id: tuple[int, int],
    expected_dir_id: tuple[int, int],
    *,
    review_root_id: tuple[int, int],
    operation_id: str,
    expected_child_names: set[str],
    ownership: tuple[_CreationRecord, ...] | None = None,
) -> None:
    """Re-verify containment, chain, and directory identities before removing
    the exact operation_id directory; refuse otherwise. Only manifest-recorded
    ordinary non-reparse children are deleted; the transaction_root is removed
    only when empty and sibling operation entries are never touched."""
    transaction_root = transaction_dir.parent
    if transaction_dir.name != operation_id or not re.fullmatch(
        r"[0-9a-f]{32}", transaction_dir.name
    ):
        raise MetadataError("daily_metadata_cleanup_failed")
    try:
        transaction_dir.resolve().relative_to(review_root)
    except (OSError, ValueError):
        raise MetadataError("daily_metadata_cleanup_failed") from None
    try:
        _require_plain_directory_chain(
            review_root, transaction_root, code="daily_metadata_cleanup_failed"
        )
        if (
            _require_ordinary_dir(review_root, code="daily_metadata_cleanup_failed")
            != review_root_id
        ):
            raise MetadataError("daily_metadata_cleanup_failed")
        if (
            _require_ordinary_dir(transaction_root, code="daily_metadata_cleanup_failed")
            != expected_root_id
        ):
            raise MetadataError("daily_metadata_cleanup_failed")
        if (
            _require_ordinary_dir(transaction_dir, code="daily_metadata_cleanup_failed")
            != expected_dir_id
        ):
            raise MetadataError("daily_metadata_cleanup_failed")
    except MetadataError as exc:
        if exc.code == "daily_metadata_cleanup_failed":
            raise
        raise MetadataError("daily_metadata_cleanup_failed") from exc
    ownership_manifest = None
    if ownership is not None:
        manifest: list[_ManifestEntry] = []
        seen_names: set[str] = set()
        for record in ownership:
            if type(record) is not _CreationRecord:
                raise MetadataError("daily_metadata_cleanup_failed")
            record_path = Path(os.path.abspath(os.fspath(record.path)))
            if record_path.parent != Path(os.path.abspath(os.fspath(transaction_dir))):
                raise MetadataError("daily_metadata_cleanup_failed")
            if record_path.name in seen_names:
                raise MetadataError("daily_metadata_cleanup_failed")
            if (
                record.parent_id != expected_dir_id
                or type(record.cap) is not int
                or record.cap <= 0
                or not _SHA256_RE.fullmatch(record.intended_sha)
            ):
                raise MetadataError("daily_metadata_cleanup_failed")
            seen_names.add(record_path.name)
            manifest.append(
                _ManifestEntry(
                    name=record_path.name,
                    is_dir=False,
                    is_reparse=False,
                    parent_id=expected_dir_id,
                    leaf_id=record.identity,
                    sha256=record.intended_sha,
                    cap=record.cap,
                )
            )
        if seen_names != expected_child_names:
            raise MetadataError("daily_metadata_cleanup_failed")
        ownership_manifest = tuple(manifest)
    if os.name == "nt":
        _cleanup_transaction_dir_nt(
            transaction_dir,
            transaction_root,
            expected_root_id,
            expected_dir_id,
            expected_child_names=expected_child_names,
            ownership_manifest=ownership_manifest,
        )
    else:
        _cleanup_transaction_dir_posix(
            transaction_dir,
            transaction_root,
            expected_root_id,
            expected_dir_id,
            expected_child_names=expected_child_names,
            ownership_manifest=ownership_manifest,
        )


def _restore_target(
    entry: dict,
    target: Path,
    review_root: Path,
    operation_id: str,
    target_parent_id: tuple[int, int],
    *,
    backup_ownership: tuple[_CreationRecord, ...],
    before_observation: _ObservedLeaf,
    forward_observation: _ObservedLeaf | None,
    outcome: _MutationOutcome,
) -> _ObservedLeaf:
    """Restore only the exact leaf produced by this apply's forward mutation.

    The frozen before observation is a no-op. Any other current leaf must equal
    the authoritative forward post observation byte-for-byte and identity-for-
    identity before it may be restored or removed. Unknown concurrent leaves are
    preserved and force recovery_required through the caller."""
    _require_fresh_mutation_outcome(outcome)
    before_exists = bool(entry.get("before_exists"))
    before_sha = entry.get("before_sha256")
    after_sha = entry.get("after_sha256")
    if (
        type(before_observation) is not _ObservedLeaf
        or before_observation.parent_id != target_parent_id
        or before_observation.exists is not before_exists
        or (
            before_exists
            and (
                before_observation.sha256 != before_sha
                or before_observation.raw is None
            )
        )
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    if forward_observation is not None and (
        type(forward_observation) is not _ObservedLeaf
        or forward_observation.exists is not True
        or forward_observation.parent_id != target_parent_id
        or forward_observation.sha256 != after_sha
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    current_observation = _observe_leaf(
        target, MAX_TARGET_BYTES, code="daily_metadata_rollback_failed"
    )
    if current_observation == before_observation:
        return current_observation
    if forward_observation is None or current_observation != forward_observation:
        raise MetadataError("daily_metadata_rollback_failed")
    if before_exists:
        backup_locator = entry.get("backup_locator")
        if backup_locator is None:
            raise MetadataError("daily_metadata_rollback_failed")
        backup_observation = _observe_owned_backup(
            review_root,
            backup_locator,
            operation_id,
            ownership=backup_ownership,
            expected_sha256=before_sha,
            cap=MAX_BACKUP_BYTES,
        )
        backup_bytes = backup_observation.raw
        if backup_bytes is None:
            raise MetadataError("daily_metadata_rollback_failed")
        post = _atomic_replace_bytes(
            target,
            backup_bytes,
            cap=MAX_TARGET_BYTES,
            temp_name=f".{target.name}.pkb-meta-rollback.tmp",
            verify_parent=(target.parent, target_parent_id),
            expected=current_observation,
            outcome=outcome,
            expected_code="daily_metadata_rollback_failed",
        )
        if (
            post.exists is not True
            or post.parent_id != target_parent_id
            or post.sha256 != before_sha
        ):
            raise MetadataError("daily_metadata_rollback_failed")
        return post
    if current_observation.leaf_id is None or current_observation.sha256 is None:
        raise MetadataError("daily_metadata_rollback_failed")
    _delete_verified_leaf_handle(
        target,
        _ManifestEntry(
            name=target.name,
            is_dir=False,
            is_reparse=False,
            parent_id=target_parent_id,
            leaf_id=current_observation.leaf_id,
            sha256=current_observation.sha256,
            cap=MAX_TARGET_BYTES,
        ),
        code="daily_metadata_rollback_failed",
        outcome=outcome,
    )
    post = _observe_leaf(
        target, MAX_TARGET_BYTES, code="daily_metadata_rollback_failed"
    )
    if post.exists is not False or post.parent_id != target_parent_id:
        raise MetadataError("daily_metadata_rollback_failed")
    outcome.post_verified = True
    return post


def _restore_receipt(
    journal_payload: dict,
    receipt_resolved: Path,
    review_root: Path,
    operation_id: str,
    receipt_parent_id: tuple[int, int],
    *,
    backup_ownership: tuple[_CreationRecord, ...],
    before_observation: _ObservedLeaf,
    forward_observation: _ObservedLeaf | None,
    outcome: _MutationOutcome,
) -> _ObservedLeaf:
    """Restore/remove only the exact receipt leaf created by the forward write."""
    _require_fresh_mutation_outcome(outcome)
    before_exists = bool(journal_payload.get("receipt_before_exists"))
    before_sha = journal_payload.get("receipt_before_sha256")
    after_sha = journal_payload.get("receipt_after_sha256")
    if (
        type(before_observation) is not _ObservedLeaf
        or before_observation.parent_id != receipt_parent_id
        or before_observation.exists is not before_exists
        or (
            before_exists
            and (
                before_observation.sha256 != before_sha
                or before_observation.raw is None
            )
        )
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    if forward_observation is not None and (
        type(forward_observation) is not _ObservedLeaf
        or forward_observation.exists is not True
        or forward_observation.parent_id != receipt_parent_id
        or forward_observation.sha256 != after_sha
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    current_observation = _observe_leaf(
        receipt_resolved,
        MAX_RECEIPT_JSON_BYTES,
        code="daily_metadata_rollback_failed",
    )
    if current_observation == before_observation:
        return current_observation
    if forward_observation is None or current_observation != forward_observation:
        raise MetadataError("daily_metadata_rollback_failed")
    if before_exists:
        backup_locator = journal_payload.get("receipt_backup_locator")
        if backup_locator is None:
            raise MetadataError("daily_metadata_rollback_failed")
        backup_observation = _observe_owned_backup(
            review_root,
            backup_locator,
            operation_id,
            ownership=backup_ownership,
            expected_sha256=before_sha,
            cap=MAX_RECEIPT_JSON_BYTES,
        )
        backup_bytes = backup_observation.raw
        if backup_bytes is None:
            raise MetadataError("daily_metadata_rollback_failed")
        post = _atomic_replace_bytes(
            receipt_resolved,
            backup_bytes,
            cap=MAX_RECEIPT_JSON_BYTES,
            temp_name=f".{receipt_resolved.name}.pkb-meta-rollback.tmp",
            verify_parent=(receipt_resolved.parent, receipt_parent_id),
            expected=current_observation,
            outcome=outcome,
            expected_code="daily_metadata_rollback_failed",
        )
        if (
            post.exists is not True
            or post.parent_id != receipt_parent_id
            or post.sha256 != before_sha
        ):
            raise MetadataError("daily_metadata_rollback_failed")
        return post
    if current_observation.leaf_id is None or current_observation.sha256 is None:
        raise MetadataError("daily_metadata_rollback_failed")
    _delete_verified_leaf_handle(
        receipt_resolved,
        _ManifestEntry(
            name=receipt_resolved.name,
            is_dir=False,
            is_reparse=False,
            parent_id=receipt_parent_id,
            leaf_id=current_observation.leaf_id,
            sha256=current_observation.sha256,
            cap=MAX_RECEIPT_JSON_BYTES,
        ),
        code="daily_metadata_rollback_failed",
        outcome=outcome,
    )
    post = _observe_leaf(
        receipt_resolved,
        MAX_RECEIPT_JSON_BYTES,
        code="daily_metadata_rollback_failed",
    )
    if post.exists is not False or post.parent_id != receipt_parent_id:
        raise MetadataError("daily_metadata_rollback_failed")
    outcome.post_verified = True
    return post


def _rollback(
    journal_payload: dict,
    prepared: list[tuple[Path, bytes | None, bytes, tuple[int, int], tuple[int, int]]],
    receipt_resolved: Path,
    review_root: Path,
    *,
    review_root_id: tuple[int, int],
    receipt_parent_id: tuple[int, int],
    operation_id: str,
    backup_ownership: tuple[_CreationRecord, ...],
    target_forward_observations: tuple[_ObservedLeaf | None, ...],
    receipt_before_observation: _ObservedLeaf,
    receipt_forward_observation: _ObservedLeaf | None,
) -> _RollbackClosing:
    """Restore every recorded target in reverse order and the receipt to their
    before state. Raises daily_metadata_rollback_failed when before state cannot
    be proven for any artifact."""
    if (
        _require_ordinary_dir(review_root, code="daily_metadata_rollback_failed")
        != review_root_id
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    entries = journal_payload["entries"]
    target_closing: list[_ObservedLeaf | None] = [None for _ in prepared]
    triplets = list(zip(entries, prepared, target_forward_observations, strict=True))
    for index in range(len(triplets) - 1, -1, -1):
        entry, prepared_target, forward_observation = triplets[index]
        target, before, _proposed, target_parent_id, target_id = prepared_target
        before_observation = _ObservedLeaf(
            exists=before is not None,
            parent_id=target_parent_id,
            leaf_id=target_id if before is not None else None,
            sha256=_compute_sha256(before) if before is not None else None,
            raw=before,
        )
        target_closing_observation = _restore_target(
            entry,
            target,
            review_root,
            operation_id,
            target_parent_id,
            backup_ownership=backup_ownership,
            before_observation=before_observation,
            forward_observation=forward_observation,
            outcome=_MutationOutcome(),
        )
        if type(target_closing_observation) is not _ObservedLeaf:
            raise MetadataError("daily_metadata_rollback_failed")
        target_closing[index] = target_closing_observation
        entry["replacement_state"] = "rollback_after_verified"
    receipt_closing = _restore_receipt(
        journal_payload,
        receipt_resolved,
        review_root,
        operation_id,
        receipt_parent_id,
        backup_ownership=backup_ownership,
        before_observation=receipt_before_observation,
        forward_observation=receipt_forward_observation,
        outcome=_MutationOutcome(),
    )
    if any(type(observed) is not _ObservedLeaf for observed in target_closing):
        raise MetadataError("daily_metadata_rollback_failed")
    return _RollbackClosing(
        targets=tuple(observed for observed in target_closing if observed is not None),
        receipt=receipt_closing,
    )


def _rollback_final_closing(
    prepared: list[tuple[Path, bytes | None, bytes, tuple[int, int], tuple[int, int]]],
    receipt_resolved: Path,
    receipt_before_observation: _ObservedLeaf,
    closing: _RollbackClosing,
) -> None:
    """Re-prove exact rollback semantics and authoritative post identities.

    Existing BEFORE bytes may have a new identity after restore; the identity
    accepted here is the one returned by the restoring syscall's post
    observation. A later same-bytes replacement therefore fails equality.
    """
    if type(closing) is not _RollbackClosing or len(closing.targets) != len(prepared):
        raise MetadataError("daily_metadata_rollback_failed")
    for prepared_target, expected in zip(prepared, closing.targets, strict=True):
        target, before, _proposed, parent_id, _target_id = prepared_target
        expected_exists = before is not None
        if (
            expected.exists is not expected_exists
            or expected.parent_id != parent_id
            or expected.raw != before
            or expected.sha256
            != (_compute_sha256(before) if before is not None else None)
        ):
            raise MetadataError("daily_metadata_rollback_failed")
        fresh = _observe_leaf(
            target,
            MAX_TARGET_BYTES,
            code="daily_metadata_rollback_failed",
        )
        if fresh != expected:
            raise MetadataError("daily_metadata_rollback_failed")
    receipt_expected = closing.receipt
    if (
        receipt_expected.exists is not receipt_before_observation.exists
        or receipt_expected.parent_id != receipt_before_observation.parent_id
        or receipt_expected.raw != receipt_before_observation.raw
        or receipt_expected.sha256 != receipt_before_observation.sha256
    ):
        raise MetadataError("daily_metadata_rollback_failed")
    receipt_fresh = _observe_leaf(
        receipt_resolved,
        MAX_RECEIPT_JSON_BYTES,
        code="daily_metadata_rollback_failed",
    )
    if receipt_fresh != receipt_expected:
        raise MetadataError("daily_metadata_rollback_failed")


def _has_in_flight_unknown(
    journal_payload: dict,
    prepared: list[tuple[Path, bytes | None, bytes, tuple[int, int], tuple[int, int]]],
    target_forward_observations: list[_ObservedLeaf | None],
    target_mutation_outcomes: list[_MutationOutcome],
    receipt_resolved: Path,
    receipt_before_observation: _ObservedLeaf,
    receipt_forward_observation: _ObservedLeaf | None,
    receipt_mutation_outcome: _MutationOutcome,
) -> Literal["unobserved_post", "foreign_replacement"] | None:
    """Detect a business write that may have happened without an authoritative post.

    Syscall-bound outcomes are checked globally before any path observation so
    an authoritative unknown write cannot be masked by an earlier foreign live
    state. For operations that did not complete a syscall, the live handle-bound
    observation distinguishes a zero-write failure (still exact BEFORE) from an
    unknown in-flight mutation, which must not be overwritten by rollback.
    """
    del journal_payload
    for _prepared_target, outcome in zip(
        prepared,
        target_mutation_outcomes,
        strict=True,
    ):
        if outcome.syscall_succeeded is True and outcome.post_verified is False:
            return "unobserved_post"
    if (
        receipt_mutation_outcome.syscall_succeeded is True
        and receipt_mutation_outcome.post_verified is False
    ):
        return "unobserved_post"
    for prepared_target, forward in zip(
        prepared,
        target_forward_observations,
        strict=True,
    ):
        target, before, _proposed, parent_id, target_id = prepared_target
        expected_before = _ObservedLeaf(
            exists=before is not None,
            parent_id=parent_id,
            leaf_id=target_id if before is not None else None,
            sha256=_compute_sha256(before) if before is not None else None,
            raw=before,
        )
        try:
            current = _observe_leaf(
                target,
                MAX_TARGET_BYTES,
                code="daily_metadata_recovery_required",
            )
        except MetadataError:
            return "unobserved_post" if forward is None else "foreign_replacement"
        if forward is None:
            if current != expected_before:
                return "unobserved_post"
        elif current != expected_before and current != forward:
            return "foreign_replacement"
    try:
        current_receipt = _observe_leaf(
            receipt_resolved,
            MAX_RECEIPT_JSON_BYTES,
            code="daily_metadata_recovery_required",
        )
    except MetadataError:
        return (
            "unobserved_post"
            if receipt_forward_observation is None
            else "foreign_replacement"
        )
    if receipt_forward_observation is None:
        if current_receipt != receipt_before_observation:
            return "unobserved_post"
    elif (
        current_receipt != receipt_before_observation
        and current_receipt != receipt_forward_observation
    ):
        return "foreign_replacement"
    return None


def _expected_transaction_children(journal_payload: dict) -> set[str]:
    """Whitelist of operation-owned transaction_dir child names recorded in the
    journal/backup manifest."""
    names = {
        Path(entry["backup_locator"]).name
        for entry in journal_payload.get("entries", [])
        if entry.get("backup_locator")
    }
    receipt_backup = journal_payload.get("receipt_backup_locator")
    if receipt_backup:
        names.add(Path(receipt_backup).name)
    return names


def _capture_plan_approval_snapshot(plan_path: Path, approval_path: Path):
    plan, plan_identity = _load_artifact_snapshot(
        plan_path, MAX_PLAN_JSON_BYTES, _load_plan
    )
    approval, approval_identity = _load_artifact_snapshot(
        approval_path, MAX_APPROVAL_JSON_BYTES, _load_approval
    )
    _require_plan_approval_binding(plan, approval)
    return plan, approval, plan_identity, approval_identity


def _prepare_plan_targets(vault_root: Path, plan: MetadataReviewPlan):
    """Validate one complete scan/target-before/proposed-after snapshot.

    All target locators are admitted before the first target byte read. The
    complete scan binding is checked at both ends of the pass.
    """
    scan_before = _current_scan_state(vault_root)
    if scan_before[0] != plan.scan_binding_sha256:
        raise MetadataError("daily_metadata_concurrent_change")
    _require_plan_selections_in_universe(
        plan,
        scan_before[1],
        error_code="daily_metadata_input_invalid",
    )
    target_paths = _admit_all_plan_targets(vault_root, plan.selections)
    topic_refs = _capture_topic_references(
        vault_root,
        plan.selections,
        error_code="daily_metadata_concurrent_change",
    )
    prepared: list[tuple[Path, bytes, bytes, tuple[int, int], tuple[int, int]]] = []
    snapshot: list[tuple[str, tuple[int, int], tuple[int, int], str, str]] = []
    for ordinal, (selection, target) in enumerate(
        zip(plan.selections, target_paths, strict=True)
    ):
        before_locator, expected_before = plan.target_before_sha256[ordinal]
        after_locator, expected_after = plan.target_after_sha256[ordinal]
        if before_locator != selection.locator or after_locator != selection.locator:
            raise MetadataError("daily_metadata_input_invalid")
        observation = _observe_leaf(
            target,
            MAX_TARGET_BYTES,
            code="daily_metadata_concurrent_change",
        )
        if (
            observation.exists is not True
            or observation.raw is None
            or observation.leaf_id is None
            or observation.sha256 is None
        ):
            raise MetadataError("daily_metadata_concurrent_change")
        _require_target_semantics(
            observation.raw,
            selection.kind,
            error_code="daily_metadata_concurrent_change",
        )
        before = observation.raw
        parent_id = observation.parent_id
        target_id = observation.leaf_id
        before_hash = observation.sha256
        if before_hash != expected_before:
            raise MetadataError("daily_metadata_concurrent_change")
        proposed = _serialize_target_metadata(
            before,
            selection.daily_report_items or None,
            selection.topic_locator,
            replace_existing=selection.replace_existing,
        )
        after_hash = _compute_sha256(proposed)
        if after_hash != expected_after or proposed == before:
            raise MetadataError("daily_metadata_concurrent_change")
        prepared.append((target, before, proposed, parent_id, target_id))
        snapshot.append(
            (selection.locator, parent_id, target_id, before_hash, after_hash)
        )
    scan_after = _current_scan_state(vault_root)
    if scan_after != scan_before:
        raise MetadataError("daily_metadata_concurrent_change")
    return tuple(prepared), (scan_after[0], tuple(snapshot), topic_refs)


def _capture_apply_snapshot(
    vault_root: Path, plan_path: Path, approval_path: Path
):
    plan, approval, plan_identity, approval_identity = (
        _capture_plan_approval_snapshot(plan_path, approval_path)
    )
    prepared, target_snapshot = _prepare_plan_targets(vault_root, plan)
    closing = _capture_plan_approval_snapshot(plan_path, approval_path)
    if closing != (plan, approval, plan_identity, approval_identity):
        raise MetadataError("daily_metadata_concurrent_change")
    return (
        plan,
        approval,
        prepared,
        plan_identity,
        approval_identity,
        target_snapshot,
    )


def apply_metadata_review(
    vault_root: Path,
    review_root: Path,
    plan_path: Path,
    approval_path: Path,
    receipt_path: Path,
    journal_path: Path,
    *,
    dry_run: bool = True,
) -> MetadataApplyResult:
    """Preview or explicitly apply an approved metadata review transaction."""
    from personal_rag.profile_locks import KernelLock, KernelLockBusy

    roots = _admit_roots(vault_root, review_root)
    vault_root = roots.vault_resolved
    review_root = roots.review_resolved
    review_root_id = roots.review_root_id

    if dry_run:
        body_exc: BaseException | None = None
        try:
            plan_resolved = _admit_artifact_path(
                review_root, plan_path, suffix=".plan.json", allow_missing=False
            )
            approval_resolved = _admit_artifact_path(
                review_root,
                approval_path,
                suffix=".approval.json",
                allow_missing=False,
            )
            receipt_resolved = _admit_artifact_path(
                review_root, receipt_path, suffix=".receipt.json", allow_missing=True
            )
            journal_resolved = _admit_artifact_path(
                review_root, journal_path, suffix=".journal.json", allow_missing=True
            )
            first = _capture_apply_snapshot(
                vault_root, plan_resolved, approval_resolved
            )
            second = _capture_apply_snapshot(
                vault_root, plan_resolved, approval_resolved
            )
            if first != second:
                raise MetadataError("daily_metadata_concurrent_change")
            if (
                _admit_artifact_path(
                    review_root,
                    receipt_path,
                    suffix=".receipt.json",
                    allow_missing=True,
                )
                != receipt_resolved
                or _admit_artifact_path(
                    review_root,
                    journal_path,
                    suffix=".journal.json",
                    allow_missing=True,
                )
                != journal_resolved
            ):
                raise MetadataError("daily_metadata_concurrent_change")
            plan, approval = second[0], second[1]
            receipt = _build_receipt(plan, approval)
            return _make_apply_result(
                operation="dry_run",
                status="not_attempted",
                plan_sha256=plan.plan_sha256,
                approval_sha256=approval.approval_sha256,
                receipt_sha256=receipt.receipt_sha256,
                changed_locator_count=len(receipt.entries),
            )
        except BaseException as exc:
            body_exc = exc
            raise
        finally:
            try:
                _reprove_roots(roots)
            except BaseException:
                if body_exc is None:
                    raise

    # Explicit mutation acquires the sole review-root lock before business reads.
    lock_path = review_root / LOCK_BASENAME
    lock_before = _admit_lock_leaf(review_root)
    lock_acquired: tuple[int, int] | None = None
    try:
        with KernelLock(lock_path, blocking=False):
            # Lock acquire-first: the lock leaf must exist, be ordinary/non-reparse
            # and equal the acquire-time frozen identity before any business read.
            lock_acquired = _admit_lock_leaf_recheck(review_root, lock_before)
            _reprove_roots(roots)
            plan_resolved = _admit_artifact_path(
                review_root, plan_path, suffix=".plan.json", allow_missing=False
            )
            approval_resolved = _admit_artifact_path(
                review_root, approval_path, suffix=".approval.json", allow_missing=False
            )
            receipt_resolved = _admit_artifact_path(
                review_root, receipt_path, suffix=".receipt.json", allow_missing=True
            )
            journal_resolved = _admit_artifact_path(
                review_root, journal_path, suffix=".journal.json", allow_missing=True
            )
            receipt_parent_id = _require_ordinary_dir(
                receipt_resolved.parent, code="daily_metadata_concurrent_change"
            )
            journal_parent_id = _require_ordinary_dir(
                journal_resolved.parent, code="daily_metadata_concurrent_change"
            )
            if journal_resolved.exists():
                raise MetadataError("daily_metadata_conflict")
            first = _capture_apply_snapshot(
                vault_root, plan_resolved, approval_resolved
            )
            second = _capture_apply_snapshot(
                vault_root, plan_resolved, approval_resolved
            )
            if first != second:
                raise MetadataError("daily_metadata_concurrent_change")
            plan, approval, prepared = second[0], second[1], second[2]
            receipt = _build_receipt(plan, approval)
            receipt_data = _receipt_bytes(receipt)
            if len(receipt_data) > MAX_RECEIPT_JSON_BYTES:
                raise MetadataError("daily_metadata_size_limit_exceeded")

            # A pre-existing receipt is allowed and must be backed up before
            # any transaction artifact is created.
            receipt_before_obs = _observe_leaf(
                receipt_resolved,
                MAX_RECEIPT_JSON_BYTES,
                code="daily_metadata_concurrent_change",
            )
            if receipt_before_obs.parent_id != receipt_parent_id:
                raise MetadataError("daily_metadata_concurrent_change")
            receipt_before = receipt_before_obs.raw
            receipt_before_hash = receipt_before_obs.sha256 or ""

            operation_id = uuid.uuid4().hex
            if not re.fullmatch(r"[0-9a-f]{32}", operation_id):
                raise MetadataError("daily_metadata_input_invalid")
            (
                admitted_review_root_id,
                transaction_root_id,
                transaction_root_created,
            ) = _admit_transaction_root(review_root)
            if admitted_review_root_id != review_root_id:
                raise MetadataError("daily_metadata_input_invalid")
            transaction_root = review_root / TRANSACTION_ROOT_BASENAME
            transaction_dir = transaction_root / operation_id
            try:
                transaction_dir.mkdir(exist_ok=False)
            except OSError as exc:
                if transaction_root_created:
                    _cleanup_created_empty_transaction_root(
                        review_root,
                        review_root_id,
                        transaction_root,
                        transaction_root_id,
                    )
                raise MetadataError("daily_metadata_write_failed") from exc
            transaction_dir_id = _require_ordinary_dir(transaction_dir)
            if _require_ordinary_dir(transaction_root) != transaction_root_id:
                raise MetadataError("daily_metadata_cleanup_failed")
            if _require_ordinary_dir(review_root) != review_root_id:
                raise MetadataError("daily_metadata_cleanup_failed")
            journal_payload = {
                "schema": "pkb-daily-metadata-journal-v1",
                "operation_id": operation_id,
                "plan_sha256": plan.plan_sha256,
                "approval_sha256": approval.approval_sha256,
                "receipt_sha256": receipt.receipt_sha256,
                "receipt_locator": receipt_resolved.relative_to(review_root).as_posix(),
                "receipt_backup_locator": None,
                "receipt_before_exists": receipt_before is not None,
                "receipt_before_sha256": receipt_before_hash or None,
                "receipt_after_sha256": _compute_sha256(receipt_data),
                "state": "prepared",
                "active_entry_ordinal": None,
                "entries": [],
            }
            expected_journal_sha256 = ""
            journal_obs: _ObservedLeaf = _ObservedLeaf(
                exists=False, parent_id=journal_parent_id
            )
            backup_ownership: list[_CreationRecord] = []
            journal_ownership: list[_CreationRecord] = []
            target_forward_observations: list[_ObservedLeaf | None] = [
                None for _ in prepared
            ]
            target_mutation_outcomes = [_MutationOutcome() for _ in prepared]
            receipt_forward_observation: _ObservedLeaf | None = None
            receipt_mutation_outcome = _MutationOutcome()
            try:
                backups: list[tuple[Path, Path, bool]] = []
                for ordinal, ((target, before, _proposed, _tpid, _tid), selection) in enumerate(
                    zip(prepared, plan.selections, strict=True), 1
                ):
                    before_hash = _compute_sha256(before) if before is not None else ""
                    backup = transaction_dir / f"target-{ordinal:04d}.before.bin"
                    if before is not None:
                        _atomic_replace_bytes(
                            backup,
                            before,
                            cap=MAX_BACKUP_BYTES,
                            temp_name=f".{backup.name}.pkb-meta-{operation_id}.tmp",
                            verify_parent=(transaction_dir, transaction_dir_id),
                            expected=_ObservedLeaf(exists=False, parent_id=transaction_dir_id),
                            ownership=backup_ownership,
                        )
                    backups.append((target, backup, before is not None))
                    journal_payload["entries"].append(
                        {
                            "target_locator": selection.locator,
                            "before_exists": before is not None,
                            "before_sha256": before_hash or None,
                            "after_exists": True,
                            "after_sha256": _compute_sha256(_proposed),
                            "backup_locator": (
                                backup.relative_to(review_root).as_posix()
                                if before is not None
                                else None
                            ),
                            "replacement_state": "pending",
                        }
                    )
                if receipt_before is not None:
                    receipt_backup = transaction_dir / "receipt.before.bin"
                    _atomic_replace_bytes(
                        receipt_backup,
                        receipt_before,
                        cap=MAX_RECEIPT_JSON_BYTES,
                        temp_name=(
                            f".{receipt_backup.name}.pkb-meta-{operation_id}.tmp"
                        ),
                        verify_parent=(transaction_dir, transaction_dir_id),
                        expected=_ObservedLeaf(exists=False, parent_id=transaction_dir_id),
                        ownership=backup_ownership,
                    )
                    journal_payload["receipt_backup_locator"] = (
                        receipt_backup.relative_to(review_root).as_posix()
                    )
                expected_journal_sha256 = _compute_sha256(_journal_bytes(journal_payload))
                journal_obs = _write_journal(
                    journal_resolved,
                    journal_payload,
                    verify_parent=(journal_resolved.parent, journal_parent_id),
                    expected=_ObservedLeaf(exists=False, parent_id=journal_parent_id),
                    ownership=journal_ownership,
                )
            except Exception:
                # Pre-journal failure: no transaction state was written, so the
                # operation-owned directory and any journal created by this
                # operation must not be left orphaned.
                try:
                    _cleanup_transaction_dir(
                        transaction_dir,
                        review_root,
                        transaction_root_id,
                        transaction_dir_id,
                        review_root_id=review_root_id,
                        operation_id=operation_id,
                        expected_child_names={
                            record.path.name for record in backup_ownership
                        },
                        ownership=tuple(backup_ownership),
                    )
                finally:
                    if journal_ownership:
                        if len(journal_ownership) != 1:
                            raise MetadataError("daily_metadata_cleanup_failed")
                        _delete_owned_journal(
                            journal_resolved,
                            review_root,
                            journal_parent_id,
                            ownership=journal_ownership[0],
                            expected_sha256=expected_journal_sha256,
                            operation_id=operation_id,
                            started_empty=True,
                        )
                    elif os.path.lexists(journal_resolved):
                        # A path appeared without an identity ownership record.
                        # Preserve it and fail closed; it may belong to a racer.
                        raise MetadataError("daily_metadata_cleanup_failed")
                raise
            try:
                for ordinal, (prepared_target, _backup) in enumerate(
                    zip(prepared, backups, strict=True), 1
                ):
                    target, before, proposed, target_parent_id, target_id = prepared_target
                    journal_payload["state"] = "target_before_replace"
                    journal_payload["active_entry_ordinal"] = ordinal
                    journal_payload["entries"][ordinal - 1]["replacement_state"] = "before_replace"
                    journal_outcome = _MutationOutcome()
                    journal_obs = _write_journal(
                        journal_resolved,
                        journal_payload,
                        verify_parent=(journal_resolved.parent, journal_parent_id),
                        expected=journal_obs,
                        outcome=journal_outcome,
                    )
                    if journal_obs.exists is not True or journal_outcome.post_verified is not True:
                        raise MetadataError("daily_metadata_concurrent_change")
                    _assert_journal_reloads(
                        journal_resolved, journal_payload, journal_obs,
                        code="daily_metadata_concurrent_change",
                    )
                    target_outcome = target_mutation_outcomes[ordinal - 1]
                    target_post = _atomic_replace_bytes(
                        target,
                        proposed,
                        cap=MAX_TARGET_BYTES,
                        temp_name=f".{target.name}.pkb-meta-{operation_id}-{ordinal:04d}.tmp",
                        verify_parent=(target.parent, target_parent_id),
                        expected=_ObservedLeaf(
                            exists=True,
                            parent_id=target_parent_id,
                            leaf_id=target_id,
                            sha256=_compute_sha256(before),
                            raw=before,
                        ),
                        outcome=target_outcome,
                    )
                    if target_outcome.post_verified is not True:
                        raise MetadataError("daily_metadata_concurrent_change")
                    target_forward_observations[ordinal - 1] = target_post
                    journal_payload["state"] = "target_after_replace"
                    entry = journal_payload["entries"][ordinal - 1]
                    entry["replacement_state"] = "after_replace_verified"
                    journal_outcome2 = _MutationOutcome()
                    journal_obs = _write_journal(
                        journal_resolved,
                        journal_payload,
                        verify_parent=(journal_resolved.parent, journal_parent_id),
                        expected=journal_obs,
                        outcome=journal_outcome2,
                    )
                    if journal_obs.exists is not True or journal_outcome2.post_verified is not True:
                        raise MetadataError("daily_metadata_concurrent_change")
                    _assert_journal_reloads(
                        journal_resolved, journal_payload, journal_obs,
                        code="daily_metadata_concurrent_change",
                    )
                journal_payload["state"] = "receipt_before_replace"
                journal_payload["active_entry_ordinal"] = None
                journal_outcome3 = _MutationOutcome()
                journal_obs = _write_journal(
                    journal_resolved,
                    journal_payload,
                    verify_parent=(journal_resolved.parent, journal_parent_id),
                    expected=journal_obs,
                    outcome=journal_outcome3,
                )
                if journal_obs.exists is not True or journal_outcome3.post_verified is not True:
                    raise MetadataError("daily_metadata_concurrent_change")
                _assert_journal_reloads(
                    journal_resolved, journal_payload, journal_obs,
                    code="daily_metadata_concurrent_change",
                )
                receipt_outcome = receipt_mutation_outcome
                receipt_post = _atomic_replace_bytes(
                    receipt_resolved,
                    receipt_data,
                    cap=MAX_RECEIPT_JSON_BYTES,
                    temp_name=f".{receipt_resolved.name}.pkb-meta-{operation_id}.tmp",
                    verify_parent=(receipt_resolved.parent, receipt_parent_id),
                    expected=receipt_before_obs,
                    outcome=receipt_outcome,
                )
                if receipt_outcome.post_verified is not True:
                    raise MetadataError("daily_metadata_concurrent_change")
                receipt_forward_observation = receipt_post
                journal_payload["state"] = "receipt_after_replace"
                journal_outcome4 = _MutationOutcome()
                journal_obs = _write_journal(
                    journal_resolved,
                    journal_payload,
                    verify_parent=(journal_resolved.parent, journal_parent_id),
                    expected=journal_obs,
                    outcome=journal_outcome4,
                )
                if journal_obs.exists is not True or journal_outcome4.post_verified is not True:
                    raise MetadataError("daily_metadata_concurrent_change")
                _assert_journal_reloads(
                    journal_resolved, journal_payload, journal_obs,
                    code="daily_metadata_concurrent_change",
                )
                selected_topic_posts = {
                    selection.locator: post
                    for selection, post in zip(
                        plan.selections,
                        target_forward_observations,
                        strict=True,
                    )
                    if selection.kind == "topic" and post is not None
                }
                expected_topic_refs = tuple(
                    (locator, selected_topic_posts.get(locator, observation))
                    for locator, observation in second[5][2]
                )
                final_first = _capture_verify_snapshot(
                    vault_root,
                    review_root,
                    review_root_id,
                    plan_resolved,
                    approval_resolved,
                    receipt_resolved,
                    plan.scan_binding_sha256,
                    expected_topic_refs=expected_topic_refs,
                )
                final_second = _capture_verify_snapshot(
                    vault_root,
                    review_root,
                    review_root_id,
                    plan_resolved,
                    approval_resolved,
                    receipt_resolved,
                    plan.scan_binding_sha256,
                    expected_topic_refs=expected_topic_refs,
                )
                if (
                    final_first != final_second
                    or final_second[:3] != (plan, approval, receipt)
                    or final_second[3] != second[3]
                    or final_second[4] != second[4]
                ):
                    raise MetadataError("daily_metadata_concurrent_change")
                journal_payload["state"] = "committed"
                journal_payload["active_entry_ordinal"] = None
                journal_outcome5 = _MutationOutcome()
                journal_obs = _write_journal(
                    journal_resolved,
                    journal_payload,
                    verify_parent=(journal_resolved.parent, journal_parent_id),
                    expected=journal_obs,
                    outcome=journal_outcome5,
                )
                if journal_obs.exists is not True or journal_outcome5.post_verified is not True:
                    raise MetadataError("daily_metadata_concurrent_change")
                _assert_journal_reloads(
                    journal_resolved, journal_payload, journal_obs,
                    code="daily_metadata_concurrent_change",
                )
            except Exception as primary_exc:
                # Detected failure: roll back every recorded target and the
                # receipt to their before state before reporting.
                in_flight_unknown = _has_in_flight_unknown(
                    journal_payload,
                    prepared,
                    target_forward_observations,
                    target_mutation_outcomes,
                    receipt_resolved,
                    receipt_before_obs,
                    receipt_forward_observation,
                    receipt_mutation_outcome,
                )
                if in_flight_unknown is not None:
                    recovery_outcome = _MutationOutcome()
                    recovered_journal = _write_recovery_required_transition(
                        journal_resolved,
                        journal_payload,
                        expected=journal_obs,
                        outcome=recovery_outcome,
                    )
                    if (
                        in_flight_unknown == "foreign_replacement"
                        and recovered_journal is not None
                    ):
                        raise MetadataError(
                            "daily_metadata_recovery_required"
                        ) from primary_exc
                    raise MetadataError(
                        "daily_metadata_rollback_failed"
                    ) from primary_exc
                try:
                    rollback_closing = _rollback(
                        journal_payload,
                        prepared,
                        receipt_resolved,
                        review_root,
                        review_root_id=review_root_id,
                        receipt_parent_id=receipt_parent_id,
                        operation_id=operation_id,
                        backup_ownership=tuple(backup_ownership),
                        target_forward_observations=tuple(
                            target_forward_observations
                        ),
                        receipt_before_observation=receipt_before_obs,
                        receipt_forward_observation=receipt_forward_observation,
                    )
                except Exception as rollback_exc:
                    journal_payload["state"] = "recovery_required"
                    journal_payload["active_entry_ordinal"] = None
                    rec_outcome = _MutationOutcome()
                    try:
                        rec_written = _write_journal(
                            journal_resolved,
                            journal_payload,
                            verify_parent=(journal_resolved.parent, journal_parent_id),
                            expected=journal_obs,
                            outcome=rec_outcome,
                        )
                        _assert_journal_reloads(
                            journal_resolved, journal_payload, rec_written,
                            code="daily_metadata_recovery_required",
                        )
                    except Exception:
                        pass
                    raise MetadataError(
                        "daily_metadata_rollback_failed"
                    ) from rollback_exc
                journal_payload["state"] = "rolled_back"
                journal_payload["active_entry_ordinal"] = None
                try:
                    rb_outcome = _MutationOutcome()
                    rb_written = _write_journal(
                        journal_resolved,
                        journal_payload,
                        verify_parent=(journal_resolved.parent, journal_parent_id),
                        expected=journal_obs,
                        outcome=rb_outcome,
                    )
                    journal_obs = _assert_journal_reloads(
                        journal_resolved, journal_payload, rb_written,
                        code="daily_metadata_recovery_required",
                    )
                except Exception:
                    raise MetadataError(
                        "daily_metadata_rollback_failed"
                    ) from primary_exc
                try:
                    _rollback_final_closing(
                        prepared,
                        receipt_resolved,
                        receipt_before_obs,
                        rollback_closing,
                    )
                except Exception as closing_exc:
                    journal_payload["state"] = "recovery_required"
                    journal_payload["active_entry_ordinal"] = None
                    rec_outcome = _MutationOutcome()
                    try:
                        rec_written = _write_journal(
                            journal_resolved,
                            journal_payload,
                            verify_parent=(journal_resolved.parent, journal_parent_id),
                            expected=journal_obs,
                            outcome=rec_outcome,
                        )
                        journal_obs = _assert_journal_reloads(
                            journal_resolved,
                            journal_payload,
                            rec_written,
                            code="daily_metadata_recovery_required",
                        )
                    except Exception:
                        pass
                    raise MetadataError(
                        "daily_metadata_rollback_failed"
                    ) from closing_exc
                _cleanup_transaction_dir(
                    transaction_dir,
                    review_root,
                    transaction_root_id,
                    transaction_dir_id,
                    review_root_id=review_root_id,
                    operation_id=operation_id,
                    expected_child_names={
                        record.path.name for record in backup_ownership
                    },
                    ownership=tuple(backup_ownership),
                )
                raise MetadataError("daily_metadata_write_failed") from primary_exc
            _cleanup_transaction_dir(
                transaction_dir,
                review_root,
                transaction_root_id,
                transaction_dir_id,
                review_root_id=review_root_id,
                operation_id=operation_id,
                expected_child_names={record.path.name for record in backup_ownership},
                ownership=tuple(backup_ownership),
            )
            _reprove_roots(roots)
            _admit_lock_leaf_recheck(review_root, lock_acquired)
            return _make_apply_result(
                operation="apply",
                status="applied",
                plan_sha256=plan.plan_sha256,
                approval_sha256=approval.approval_sha256,
                receipt_sha256=journal_payload["receipt_sha256"],
                changed_locator_count=len(plan.selections),
                write_performed=bool(plan.selections) or True,
            )
    except KernelLockBusy as exc:
        raise MetadataError("daily_metadata_busy") from exc
    except MetadataError:
        _best_effort_lock_closing(review_root, lock_acquired)
        _best_effort_roots_closing(roots)
        raise
    except Exception as exc:
        _best_effort_lock_closing(review_root, lock_acquired)
        _best_effort_roots_closing(roots)
        if isinstance(exc, OSError) or "Lock" in type(exc).__name__:
            body_error = _metadata_error_from_exception_context(exc)
            if body_error is not None:
                raise MetadataError(body_error.code) from exc
            raise MetadataError("daily_metadata_lock_failed") from exc
        raise


@dataclass(frozen=True, slots=True)
class _RecoverArtifact:
    kind: Literal["target", "receipt"]
    ordinal: int | None
    path: Path
    action: Literal["none", "restore", "remove"]
    backup_path: Path | None
    backup_identity: tuple[int, int] | None
    before_sha256: str | None
    after_sha256: str
    parent_id: tuple[int, int]
    leaf_identity: tuple[int, int] | None = None


@dataclass(frozen=True, slots=True)
class _RecoverPlan:
    state_hint: str
    artifacts: tuple[_RecoverArtifact, ...]
    any_before: bool
    any_after: bool
    any_unknown: bool
    tx_root_id: tuple[int, int] | None = None
    tx_dir_id: tuple[int, int] | None = None
    manifest: tuple[_ManifestEntry, ...] = ()


_JOURNAL_TOP_KEYS = {
    "schema",
    "operation_id",
    "plan_sha256",
    "approval_sha256",
    "receipt_sha256",
    "receipt_locator",
    "receipt_backup_locator",
    "receipt_before_exists",
    "receipt_before_sha256",
    "receipt_after_sha256",
    "state",
    "active_entry_ordinal",
    "entries",
    "journal_sha256",
}

_JOURNAL_ENTRY_KEYS = {
    "target_locator",
    "before_exists",
    "before_sha256",
    "after_exists",
    "after_sha256",
    "backup_locator",
    "replacement_state",
}

def _is_canonical_backup_locator(
    locator: object,
    operation_id: str,
    *,
    expected_name: str | None = None,
) -> bool:
    """Lexical canonical shape of an operation-owned backup locator. Never
    touches the filesystem, so it stays verifiable after cleanup removed the
    leaf. Accepts only the frozen transaction layout names."""
    if not isinstance(locator, str) or not locator:
        return False
    if "\\" in locator or ":" in locator or locator.startswith("/"):
        return False
    try:
        parts = Path(locator).parts
    except (TypeError, ValueError):
        return False
    if len(parts) != 3 or parts[0] != TRANSACTION_ROOT_BASENAME:
        return False
    if parts[1] != operation_id or not re.fullmatch(r"[0-9a-f]{32}", parts[1]):
        return False
    if expected_name is not None:
        return parts[2] == expected_name
    return bool(re.fullmatch(r"(?:target-\d{4}\.before\.bin|receipt\.before\.bin)", parts[2]))


def _recover_validate_state_combo(
    payload: dict, state: str, entries: list, ordinal: object
) -> None:
    """Reject impossible state/ordinal/replacement-state combinations while
    accepting every real Phase C journal and recover-produced journal."""
    entry_states = [entry.get("replacement_state") for entry in entries]
    if state == "prepared":
        if ordinal is not None or any(rs != "pending" for rs in entry_states):
            raise MetadataError("daily_metadata_input_invalid")
    elif state == "target_before_replace":
        if ordinal is None or not (
            type(ordinal) is int and 1 <= ordinal <= len(entries)
        ):
            raise MetadataError("daily_metadata_input_invalid")
        if entry_states[ordinal - 1] not in {"before_replace", "rollback_before"}:
            raise MetadataError("daily_metadata_input_invalid")
    elif state == "target_after_replace":
        if ordinal is None or not (
            type(ordinal) is int and 1 <= ordinal <= len(entries)
        ):
            raise MetadataError("daily_metadata_input_invalid")
        if entry_states[ordinal - 1] not in {"after_replace_verified", "rollback_after_verified"}:
            raise MetadataError("daily_metadata_input_invalid")
    elif state in {"receipt_before_replace", "receipt_after_replace"}:
        if ordinal is not None or any(
            rs not in {
                "pending",
                "before_replace",
                "after_replace_verified",
                "rollback_before",
                "rollback_after_verified",
            }
            for rs in entry_states
        ):
            raise MetadataError("daily_metadata_input_invalid")
    elif state == "recovery_required":
        if ordinal is not None or any(
            rs not in {
                "pending",
                "before_replace",
                "after_replace_verified",
                "rollback_before",
                "rollback_after_verified",
                "unknown",
            }
            for rs in entry_states
        ):
            raise MetadataError("daily_metadata_input_invalid")
    elif state == "committed":
        if ordinal is not None or any(rs != "after_replace_verified" for rs in entry_states):
            raise MetadataError("daily_metadata_input_invalid")
    elif state == "rolled_back":
        if ordinal is not None or any(rs != "rollback_after_verified" for rs in entry_states):
            raise MetadataError("daily_metadata_input_invalid")


def _recover_validate_journal_shape(payload: dict) -> None:
    """Validate the exact closed journal schema (top-level and per-entry key
    sets), hash shapes, canonical backup locators, and the
    state/ordinal/replacement-state combination; raise
    daily_metadata_input_invalid otherwise."""
    if not isinstance(payload, dict):
        raise MetadataError("daily_metadata_input_invalid")
    if set(payload.keys()) != _JOURNAL_TOP_KEYS:
        raise MetadataError("daily_metadata_input_invalid")
    if payload.get("schema") != "pkb-daily-metadata-journal-v1":
        raise MetadataError("daily_metadata_input_invalid")
    opid = payload.get("operation_id")
    if not isinstance(opid, str) or not re.fullmatch(r"[0-9a-f]{32}", opid):
        raise MetadataError("daily_metadata_input_invalid")
    for key in ("plan_sha256", "approval_sha256", "receipt_sha256"):
        value = payload.get(key)
        if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
            raise MetadataError("daily_metadata_input_invalid")
    state = payload.get("state")
    if state not in {
        "prepared",
        "target_before_replace",
        "target_after_replace",
        "receipt_before_replace",
        "receipt_after_replace",
        "recovery_required",
        "committed",
        "rolled_back",
    }:
        raise MetadataError("daily_metadata_input_invalid")
    entries = payload.get("entries")
    if not isinstance(entries, list):
        raise MetadataError("daily_metadata_input_invalid")
    ordinal = payload.get("active_entry_ordinal")
    if ordinal is not None and not (
        type(ordinal) is int and 1 <= ordinal <= len(entries)
    ):
        raise MetadataError("daily_metadata_input_invalid")
    target_locators: set[str] = set()
    backup_locators: set[str] = set()
    for entry_ordinal, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry.keys()) != _JOURNAL_ENTRY_KEYS:
            raise MetadataError("daily_metadata_input_invalid")
        loc = _validate_target_locator_syntax(
            entry.get("target_locator"),
            code="daily_metadata_input_invalid",
        )
        if loc in target_locators:
            raise MetadataError("daily_metadata_input_invalid")
        target_locators.add(loc)
        b_exists = entry.get("before_exists")
        if not isinstance(b_exists, bool):
            raise MetadataError("daily_metadata_input_invalid")
        b_sha = entry.get("before_sha256")
        if b_exists:
            if not isinstance(b_sha, str) or not _SHA256_RE.fullmatch(b_sha):
                raise MetadataError("daily_metadata_input_invalid")
        elif b_sha is not None:
            raise MetadataError("daily_metadata_input_invalid")
        if entry.get("after_exists") is not True:
            raise MetadataError("daily_metadata_input_invalid")
        a_sha = entry.get("after_sha256")
        if not isinstance(a_sha, str) or not _SHA256_RE.fullmatch(a_sha):
            raise MetadataError("daily_metadata_input_invalid")
        b_loc = entry.get("backup_locator")
        if b_exists:
            if not _is_canonical_backup_locator(
                b_loc,
                opid,
                expected_name=f"target-{entry_ordinal:04d}.before.bin",
            ):
                raise MetadataError("daily_metadata_input_invalid")
            if b_loc in backup_locators:
                raise MetadataError("daily_metadata_input_invalid")
            backup_locators.add(b_loc)
        elif b_loc is not None:
            raise MetadataError("daily_metadata_input_invalid")
        r_state = entry.get("replacement_state")
        if r_state not in {
            "pending",
            "before_replace",
            "after_replace_verified",
            "rollback_before",
            "rollback_after_verified",
            "unknown",
        }:
            raise MetadataError("daily_metadata_input_invalid")
    r_loc = payload.get("receipt_locator")
    _validate_review_locator(
        r_loc,
        suffix=".receipt.json",
        code="daily_metadata_input_invalid",
    )
    r_b_exists = payload.get("receipt_before_exists")
    if not isinstance(r_b_exists, bool):
        raise MetadataError("daily_metadata_input_invalid")
    r_b_sha = payload.get("receipt_before_sha256")
    if r_b_exists:
        if not isinstance(r_b_sha, str) or not _SHA256_RE.fullmatch(r_b_sha):
            raise MetadataError("daily_metadata_input_invalid")
    elif r_b_sha is not None:
        raise MetadataError("daily_metadata_input_invalid")
    r_a_sha = payload.get("receipt_after_sha256")
    if not isinstance(r_a_sha, str) or not _SHA256_RE.fullmatch(r_a_sha):
        raise MetadataError("daily_metadata_input_invalid")
    r_b_loc = payload.get("receipt_backup_locator")
    if r_b_exists:
        if not _is_canonical_backup_locator(
            r_b_loc, opid, expected_name="receipt.before.bin"
        ):
            raise MetadataError("daily_metadata_input_invalid")
        if r_b_loc in backup_locators:
            raise MetadataError("daily_metadata_input_invalid")
    elif r_b_loc is not None:
        raise MetadataError("daily_metadata_input_invalid")
    _recover_validate_state_combo(payload, state, entries, ordinal)


def _recover_classify_artifact(
    *,
    exists: bool,
    sha256: str | None,
    before_exists: bool,
    before_sha256: str | None,
    after_exists: bool,
    after_sha256: str | None,
) -> Literal["before", "after", "unknown"]:
    """Pure byte/existence classification; never reads state flags."""
    if not exists:
        return "before" if not before_exists else "unknown"
    if before_exists and before_sha256 is not None and sha256 == before_sha256:
        return "before"
    if after_exists and after_sha256 is not None and sha256 == after_sha256:
        return "after"
    return "unknown"


def _recover_derive_tx(payload: dict, review_root: Path) -> Path:
    return review_root / TRANSACTION_ROOT_BASENAME / payload["operation_id"]


def _recover_validate_backup(
    review_root: Path,
    locator: str,
    before_sha: str,
    cap: int,
    operation_id: str,
    backup_identity: dict[str, tuple[int, int]],
    expected_parent_id: tuple[int, int],
    *,
    code: str = "daily_metadata_recovery_required",
) -> None:
    """Validate one required backup: canonical operation-bound locator, ordinary
    non-reparse leaf, bounded bytes, SHA == recorded before SHA; capture its
    stable (st_dev, st_ino) identity for this recovery pass. The fail code is
    state-dependent: terminal cleanup uses daily_metadata_cleanup_failed (the
    current-pass ownership cannot be proven), nonterminal recovery uses
    daily_metadata_recovery_required (the before state cannot be restored)."""
    backup = _admit_backup_locator(
        review_root, locator, operation_id, code=code
    )
    obs = _observe_leaf(backup, cap, code=code)
    if (
        obs.exists is not True
        or obs.parent_id != expected_parent_id
        or obs.leaf_id is None
        or obs.sha256 != before_sha
    ):
        raise MetadataError(code)
    backup_identity[locator] = obs.leaf_id


def _recover_preflight(
    payload: dict,
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    operation_id: str,
) -> _RecoverPlan:
    """Zero-write preflight: read-only transaction_dir manifest gate, validation
    of every required backup (bounded, identity, SHA == before), and byte-based
    classification of every target and the receipt. Raises recovery_required /
    size_limit_exceeded / cleanup_failed / input_invalid before any business write."""
    state = payload["state"]
    is_terminal = state in ("committed", "rolled_back")
    missing_transaction_code = (
        "daily_metadata_cleanup_failed"
        if is_terminal
        else "daily_metadata_recovery_required"
    )
    tx_root = review_root / TRANSACTION_ROOT_BASENAME
    tx_dir = _recover_derive_tx(payload, review_root)
    tx_present = os.path.lexists(tx_dir)
    tx_root_id: tuple[int, int] | None = None
    tx_dir_id: tuple[int, int] | None = None
    if tx_present or not is_terminal:
        if not os.path.lexists(tx_root):
            raise MetadataError(missing_transaction_code)
        if not os.path.lexists(tx_dir):
            raise MetadataError(missing_transaction_code)
        identity_code = (
            "daily_metadata_cleanup_failed"
            if is_terminal
            else "daily_metadata_recovery_required"
        )
        _require_plain_directory_chain(review_root, tx_dir, code=identity_code)
        if _require_ordinary_dir(review_root, code=identity_code) != review_root_id:
            raise MetadataError(identity_code)
        tx_root_id = _require_ordinary_dir(tx_root, code=identity_code)
        tx_dir_id = _require_ordinary_dir(tx_dir, code=identity_code)
        if tx_root_id == tx_dir_id:
            raise MetadataError(identity_code)
    expected = _expected_transaction_children(payload)
    observed: set[str] = set()
    if tx_present:
        try:
            with os.scandir(tx_dir) as it:
                children = [entry.name for entry in it if entry.name not in (".", "..")]
        except OSError:
            raise MetadataError(identity_code) from None
        if len(children) != len(set(children)):
            raise MetadataError("daily_metadata_cleanup_failed")
        observed = set(children)
        missing = expected - observed
        extra = observed - expected
        if extra:
            raise MetadataError("daily_metadata_cleanup_failed")
        # Terminal partial-cleanup re-entry: the current manifest may be a safe
        # subset of the frozen operation-owned manifest; only nonterminal states
        # require the full manifest.
        if missing and not is_terminal:
            raise MetadataError("daily_metadata_recovery_required")
    elif not is_terminal and expected:
        raise MetadataError("daily_metadata_recovery_required")

    admitted_targets = tuple(
        _admit_target_locator(
            vault_root,
            entry["target_locator"],
            code="daily_metadata_recovery_required",
        )
        for entry in payload["entries"]
    )

    backup_identity: dict[str, tuple[int, int]] = {}
    # Freeze each currently present backup's handle-bound identity and hash for
    # this recovery pass. Terminal failures preserve committed/rolled-back truth;
    # nonterminal failures mean the before state cannot be restored.
    backup_fail_code = (
        "daily_metadata_cleanup_failed" if is_terminal else "daily_metadata_recovery_required"
    )
    if os.path.lexists(tx_dir):
        if tx_dir_id is None:
            raise MetadataError(backup_fail_code)
        for entry in payload["entries"]:
            if entry["before_exists"] and Path(entry["backup_locator"]).name in observed:
                _recover_validate_backup(
                    review_root,
                    entry["backup_locator"],
                    entry["before_sha256"],
                    MAX_BACKUP_BYTES,
                    operation_id,
                    backup_identity,
                    tx_dir_id,
                    code=backup_fail_code,
                )
        if (
            payload["receipt_before_exists"]
            and Path(payload["receipt_backup_locator"]).name in observed
        ):
            _recover_validate_backup(
                review_root,
                payload["receipt_backup_locator"],
                payload["receipt_before_sha256"],
                MAX_RECEIPT_JSON_BYTES,
                operation_id,
                backup_identity,
                tx_dir_id,
                code=backup_fail_code,
            )

    artifacts: list[_RecoverArtifact] = []
    any_before = False
    any_after = False
    any_unknown = False
    for ordinal, (entry, target) in enumerate(
        zip(payload["entries"], admitted_targets, strict=True), 1
    ):
        parent_id = _require_ordinary_dir(target.parent, code="daily_metadata_recovery_required")
        b_sha = entry["before_sha256"]
        a_sha = entry["after_sha256"]
        try:
            observed_target = _observe_leaf(
                target, MAX_TARGET_BYTES, code="daily_metadata_recovery_required"
            )
        except MetadataError as exc:
            if exc.code == "daily_metadata_size_limit_exceeded":
                raise
            observed_target = None
        exists = observed_target is not None and observed_target.exists is True
        sha = observed_target.sha256 if observed_target is not None else None
        leaf_id = observed_target.leaf_id if observed_target is not None else None
        if observed_target is not None and observed_target.parent_id != parent_id:
            raise MetadataError("daily_metadata_recovery_required")
        cls = _recover_classify_artifact(
            exists=exists,
            sha256=sha,
            before_exists=bool(entry["before_exists"]),
            before_sha256=b_sha,
            after_exists=True,
            after_sha256=a_sha,
        )
        if observed_target is None:
            cls = "unknown"
        if cls == "before":
            any_before = True
            artifacts.append(
                _RecoverArtifact(
                    "target", ordinal, target, "none", None, None, b_sha, a_sha,
                    parent_id, leaf_id,
                )
            )
        elif cls == "after":
            any_after = True
            if entry["before_exists"]:
                if tx_present and Path(entry["backup_locator"]).name in observed:
                    backup_path = _admit_backup_locator(
                        review_root,
                        entry["backup_locator"],
                        operation_id,
                        code="daily_metadata_recovery_required",
                    )
                    artifacts.append(
                        _RecoverArtifact(
                            "target",
                            ordinal,
                            target,
                            "restore",
                            backup_path,
                            backup_identity[entry["backup_locator"]],
                            b_sha,
                            a_sha,
                            parent_id,
                            leaf_id,
                        )
                    )
                else:
                    artifacts.append(
                        _RecoverArtifact(
                            "target", ordinal, target, "none", None, None, b_sha, a_sha,
                            parent_id, leaf_id,
                        )
                    )
            else:
                artifacts.append(
                    _RecoverArtifact(
                        "target",
                        ordinal,
                        target,
                        "remove",
                        None,
                        None,
                        None,
                        a_sha,
                        parent_id,
                        leaf_id,
                    )
                )
        else:
            any_unknown = True
            artifacts.append(
                _RecoverArtifact(
                    "target", ordinal, target, "none", None, None, b_sha, a_sha,
                    parent_id, leaf_id,
                )
            )

    receipt_path = _admit_artifact_path(
        review_root,
        review_root / payload["receipt_locator"],
        suffix=".receipt.json",
        allow_missing=True,
    )
    r_parent_id = _require_ordinary_dir(
        receipt_path.parent, code="daily_metadata_recovery_required"
    )
    r_b_sha = payload["receipt_before_sha256"]
    r_a_sha = payload["receipt_after_sha256"]
    try:
        observed_receipt = _observe_leaf(
            receipt_path,
            MAX_RECEIPT_JSON_BYTES,
            code="daily_metadata_recovery_required",
        )
    except MetadataError as exc:
        if exc.code == "daily_metadata_size_limit_exceeded":
            raise
        observed_receipt = None
    r_exists = observed_receipt is not None and observed_receipt.exists is True
    r_sha = observed_receipt.sha256 if observed_receipt is not None else None
    r_leaf_id = observed_receipt.leaf_id if observed_receipt is not None else None
    if observed_receipt is not None and observed_receipt.parent_id != r_parent_id:
        raise MetadataError("daily_metadata_recovery_required")
    r_cls = _recover_classify_artifact(
        exists=r_exists,
        sha256=r_sha,
        before_exists=bool(payload["receipt_before_exists"]),
        before_sha256=r_b_sha,
        after_exists=True,
        after_sha256=r_a_sha,
    )
    if observed_receipt is None:
        r_cls = "unknown"
    if r_cls == "before":
        any_before = True
        artifacts.append(
            _RecoverArtifact(
                "receipt", None, receipt_path, "none", None, None, r_b_sha, r_a_sha,
                r_parent_id, r_leaf_id,
            )
        )
    elif r_cls == "after":
        any_after = True
        if payload["receipt_before_exists"]:
            if tx_present and Path(payload["receipt_backup_locator"]).name in observed:
                rb_path = _admit_backup_locator(
                    review_root,
                    payload["receipt_backup_locator"],
                    operation_id,
                    code="daily_metadata_recovery_required",
                )
                artifacts.append(
                    _RecoverArtifact(
                        "receipt",
                        None,
                        receipt_path,
                        "restore",
                        rb_path,
                        backup_identity[payload["receipt_backup_locator"]],
                        r_b_sha,
                        r_a_sha,
                        r_parent_id,
                        r_leaf_id,
                    )
                )
            else:
                artifacts.append(
                    _RecoverArtifact(
                        "receipt", None, receipt_path, "none", None, None,
                        r_b_sha, r_a_sha, r_parent_id, r_leaf_id,
                    )
                )
        else:
            artifacts.append(
                _RecoverArtifact(
                    "receipt",
                    None,
                    receipt_path,
                    "remove",
                    None,
                    None,
                    None,
                    r_a_sha,
                    r_parent_id,
                    r_leaf_id,
                )
            )
    else:
        any_unknown = True
        artifacts.append(
            _RecoverArtifact(
                "receipt", None, receipt_path, "none", None, None, r_b_sha, r_a_sha,
                r_parent_id, r_leaf_id,
            )
        )

    # Frozen expected operation-owned manifest: every backup present at preflight,
    # with its proven identity and before-state hash and its exact bounded cap.
    manifest_entries: list[_ManifestEntry] = []
    if tx_dir_id is not None:
        for entry in payload["entries"]:
            if entry["before_exists"] and entry["backup_locator"] in backup_identity:
                manifest_entries.append(
                    _ManifestEntry(
                        name=Path(entry["backup_locator"]).name,
                        is_dir=False,
                        is_reparse=False,
                        parent_id=tx_dir_id,
                        leaf_id=backup_identity[entry["backup_locator"]],
                        sha256=entry["before_sha256"],
                        cap=MAX_BACKUP_BYTES,
                    )
                )
        if (
            payload["receipt_before_exists"]
            and payload["receipt_backup_locator"] in backup_identity
        ):
            manifest_entries.append(
                _ManifestEntry(
                    name=Path(payload["receipt_backup_locator"]).name,
                    is_dir=False,
                    is_reparse=False,
                    parent_id=tx_dir_id,
                    leaf_id=backup_identity[payload["receipt_backup_locator"]],
                    sha256=payload["receipt_before_sha256"],
                    cap=MAX_RECEIPT_JSON_BYTES,
                )
            )

    return _RecoverPlan(
        state_hint=state,
        artifacts=tuple(artifacts),
        any_before=any_before,
        any_after=any_after,
        any_unknown=any_unknown,
        tx_root_id=tx_root_id,
        tx_dir_id=tx_dir_id,
        manifest=tuple(manifest_entries),
    )


def _recover_restore_target(
    entry: dict,
    target: Path,
    review_root: Path,
    operation_id: str,
    target_parent_id: tuple[int, int],
    *,
    expected_after_sha: str,
    backup_identity: tuple[int, int] | None,
    leaf_identity: tuple[int, int] | None,
    outcome: _MutationOutcome,
) -> _ObservedLeaf | None:
    """Verified recovery restore of one target. Refuses to clobber unknown bytes
    or a re-swapped object: the destination identity must equal the preflight
    capture and its bytes must still match the preflight AFTER hash; the backup
    must still match the captured identity and before hash. The destination
    mutation is driven through the caller-supplied fresh outcome. Returns the
    new authoritative post-mutation observation when a business mutation
    actually happened, None when the destination was already in the desired
    state. Removal is handle-bound (verified delete disposition), never a plain
    path unlink after verification."""
    _require_fresh_mutation_outcome(outcome)
    before_exists = bool(entry["before_exists"])
    if before_exists:
        current_obs = _observe_leaf(
            target, MAX_TARGET_BYTES, code="daily_metadata_recovery_required"
        )
        if (
            current_obs.exists is not True
            or current_obs.parent_id != target_parent_id
            or (leaf_identity is not None and current_obs.leaf_id != leaf_identity)
            or current_obs.sha256 != expected_after_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        before_sha = entry["before_sha256"]
        backup = _admit_backup_locator(
            review_root,
            entry["backup_locator"],
            operation_id,
            code="daily_metadata_recovery_required",
        )
        backup_obs = _observe_leaf(
            backup, MAX_BACKUP_BYTES, code="daily_metadata_recovery_required"
        )
        if (
            backup_obs.exists is not True
            or (backup_identity is not None and backup_obs.leaf_id != backup_identity)
            or backup_obs.sha256 != before_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        backup_bytes = backup_obs.raw
        if backup_bytes is None:
            raise MetadataError("daily_metadata_recovery_required")
        post = _atomic_replace_bytes(
            target,
            backup_bytes,
            cap=MAX_TARGET_BYTES,
            temp_name=f".{target.name}.pkb-meta-recover.tmp",
            verify_parent=(target.parent, target_parent_id),
            expected=current_obs,
            outcome=outcome,
            expected_code="daily_metadata_recovery_required",
        )
        if outcome.post_verified is not True:
            raise MetadataError("daily_metadata_recovery_required")
        if (
            post.exists is not True
            or post.parent_id != target_parent_id
            or post.sha256 != before_sha
            or post.raw != backup_bytes
        ):
            raise MetadataError("daily_metadata_recovery_required")
        return post
    else:
        current_obs = _observe_leaf(
            target, MAX_TARGET_BYTES, code="daily_metadata_recovery_required"
        )
        if current_obs.exists is False:
            return None
        if (
            current_obs.parent_id != target_parent_id
            or (leaf_identity is not None and current_obs.leaf_id != leaf_identity)
            or current_obs.sha256 != expected_after_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        _delete_verified_leaf_handle(
            target,
            _ManifestEntry(
                name=target.name,
                is_dir=False,
                is_reparse=False,
                parent_id=target_parent_id,
                leaf_id=leaf_identity if leaf_identity is not None else (0, 0),
                sha256=expected_after_sha,
                cap=MAX_TARGET_BYTES,
            ),
            code="daily_metadata_recovery_required",
            outcome=outcome,
        )
        post = _observe_leaf(
            target, MAX_TARGET_BYTES, code="daily_metadata_recovery_required"
        )
        if post.exists is not False or post.parent_id != target_parent_id:
            raise MetadataError("daily_metadata_recovery_required")
        outcome.post_verified = True
        return post


def _recover_restore_receipt(
    payload: dict,
    receipt_resolved: Path,
    review_root: Path,
    operation_id: str,
    receipt_parent_id: tuple[int, int],
    *,
    expected_after_sha: str,
    backup_identity: tuple[int, int] | None,
    leaf_identity: tuple[int, int] | None,
    outcome: _MutationOutcome,
) -> _ObservedLeaf | None:
    """Verified recovery restore of the receipt; mirrors _recover_restore_target.
    The nested receipt parent identity is re-verified, never the review root.
    Returns the new authoritative post-mutation observation or None."""
    _require_fresh_mutation_outcome(outcome)
    before_exists = bool(payload["receipt_before_exists"])
    if before_exists:
        current_obs = _observe_leaf(
            receipt_resolved,
            MAX_RECEIPT_JSON_BYTES,
            code="daily_metadata_recovery_required",
        )
        if (
            current_obs.exists is not True
            or current_obs.parent_id != receipt_parent_id
            or (leaf_identity is not None and current_obs.leaf_id != leaf_identity)
            or current_obs.sha256 != expected_after_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        before_sha = payload["receipt_before_sha256"]
        backup = _admit_backup_locator(
            review_root,
            payload["receipt_backup_locator"],
            operation_id,
            code="daily_metadata_recovery_required",
        )
        backup_obs = _observe_leaf(
            backup, MAX_RECEIPT_JSON_BYTES, code="daily_metadata_recovery_required"
        )
        if (
            backup_obs.exists is not True
            or (backup_identity is not None and backup_obs.leaf_id != backup_identity)
            or backup_obs.sha256 != before_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        backup_bytes = backup_obs.raw
        if backup_bytes is None:
            raise MetadataError("daily_metadata_recovery_required")
        post = _atomic_replace_bytes(
            receipt_resolved,
            backup_bytes,
            cap=MAX_RECEIPT_JSON_BYTES,
            temp_name=f".{receipt_resolved.name}.pkb-meta-recover.tmp",
            verify_parent=(receipt_resolved.parent, receipt_parent_id),
            expected=current_obs,
            outcome=outcome,
            expected_code="daily_metadata_recovery_required",
        )
        if outcome.post_verified is not True:
            raise MetadataError("daily_metadata_recovery_required")
        if (
            post.exists is not True
            or post.parent_id != receipt_parent_id
            or post.sha256 != before_sha
            or post.raw != backup_bytes
        ):
            raise MetadataError("daily_metadata_recovery_required")
        return post
    else:
        current_obs = _observe_leaf(
            receipt_resolved,
            MAX_RECEIPT_JSON_BYTES,
            code="daily_metadata_recovery_required",
        )
        if current_obs.exists is False:
            return None
        if (
            current_obs.parent_id != receipt_parent_id
            or (leaf_identity is not None and current_obs.leaf_id != leaf_identity)
            or current_obs.sha256 != expected_after_sha
        ):
            raise MetadataError("daily_metadata_recovery_required")
        _delete_verified_leaf_handle(
            receipt_resolved,
            _ManifestEntry(
                name=receipt_resolved.name,
                is_dir=False,
                is_reparse=False,
                parent_id=receipt_parent_id,
                leaf_id=leaf_identity if leaf_identity is not None else (0, 0),
                sha256=expected_after_sha,
                cap=MAX_RECEIPT_JSON_BYTES,
            ),
            code="daily_metadata_recovery_required",
            outcome=outcome,
        )
        post = _observe_leaf(
            receipt_resolved,
            MAX_RECEIPT_JSON_BYTES,
            code="daily_metadata_recovery_required",
        )
        if post.exists is not False or post.parent_id != receipt_parent_id:
            raise MetadataError("daily_metadata_recovery_required")
        outcome.post_verified = True
        return post


def _recover_mark_required(
    payload: dict,
    journal_resolved: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    *,
    expected: _ObservedLeaf,
    outcome: _MutationOutcome,
) -> _ObservedLeaf | None:
    """Best-effort durable recovery_required transition using a fresh outcome and
    a fresh-reload proof. The journal parent is re-proven against the caller's
    expected observation before the write. Returns the fresh observation when the
    transition is durably recorded, None otherwise. Callers keep the real mutation
    outcome and never infer state from the return value."""
    _require_fresh_mutation_outcome(outcome)
    return _write_recovery_required_transition(
        journal_resolved,
        payload,
        expected=expected,
        outcome=outcome,
    )


def _recover_journal_transition(
    journal_resolved: Path,
    payload: dict,
    *,
    expected: _ObservedLeaf,
    verify_parent: tuple[Path, tuple[int, int]],
    outcome: _MutationOutcome,
) -> _ObservedLeaf:
    """Durable journal checkpoint: write against the expected observation with a
    fresh outcome, then a fresh reload that proves the exact payload projection
    and the write-time observation identity. Returns the authoritative post
    observation. The caller supplies the fresh outcome so every phase flag remains
    inspectable even when the transition raises."""
    _require_fresh_mutation_outcome(outcome)
    written = _write_journal(
        journal_resolved,
        payload,
        verify_parent=verify_parent,
        expected=expected,
        outcome=outcome,
        expected_code="daily_metadata_recovery_required",
    )
    if written is None:
        # A monitoring wrapper may not forward the write observation; capture it
        # now so the reload can still prove observation-identity stability.
        written = _observe_leaf(
            journal_resolved, MAX_JOURNAL_JSON_BYTES, code="daily_metadata_recovery_required"
        )
    if written.exists is not True or outcome.post_verified is not True:
        raise MetadataError("daily_metadata_recovery_required")
    return _assert_journal_reloads(
        journal_resolved, payload, written,
        code="daily_metadata_recovery_required",
    )


def _recover_execute(
    plan: _RecoverPlan,
    payload: dict,
    journal_resolved: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    operation_id: str,
    *,
    expected: _ObservedLeaf,
    journal_parent_id: tuple[int, int],
) -> int:
    """Fixed-schema durable recovery transitions, normalization, final all-before
    re-verify, the rolled_back transition and a terminal closing re-validation.
    Every journal checkpoint and every destination restore drives a fresh
    _MutationOutcome; the returned count is the number of destinations actually
    mutated. The closing re-validation re-compares the journal observation and
    every artifact (parent, leaf identity, existence, bytes/hash) before cleanup,
    so a same-bytes/different-identity or parent replacement after the terminal
    write fails closed. On failure the caller fallback writes recovery_required
    when ANY journal checkpoint or destination syscall succeeded (the write may be
    unproven), and leaves the pre-existing journal untouched when nothing was
    attempted."""
    changed = 0
    mutations_happened = False
    any_checkpoint_syscall = False
    any_dest_syscall = False
    journal_obs = expected
    post_identity: dict = {}

    def _do_checkpoint() -> _ObservedLeaf:
        nonlocal journal_obs, any_checkpoint_syscall
        outcome = _MutationOutcome()
        try:
            journal_obs = _recover_journal_transition(
                journal_resolved,
                payload,
                expected=journal_obs,
                verify_parent=(journal_resolved.parent, journal_parent_id),
                outcome=outcome,
            )
        finally:
            if outcome.syscall_succeeded:
                any_checkpoint_syscall = True
        return journal_obs

    def _do_restore_target(art: _RecoverArtifact, entry: dict) -> _ObservedLeaf | None:
        nonlocal any_dest_syscall
        outcome = _MutationOutcome()
        try:
            post = _recover_restore_target(
                entry,
                art.path,
                review_root,
                operation_id,
                art.parent_id,
                expected_after_sha=art.after_sha256,
                backup_identity=art.backup_identity,
                leaf_identity=art.leaf_identity,
                outcome=outcome,
            )
        finally:
            if outcome.syscall_succeeded:
                any_dest_syscall = True
        return post

    def _do_restore_receipt(art: _RecoverArtifact) -> _ObservedLeaf | None:
        nonlocal any_dest_syscall
        outcome = _MutationOutcome()
        try:
            post = _recover_restore_receipt(
                payload,
                art.path,
                review_root,
                operation_id,
                art.parent_id,
                expected_after_sha=art.after_sha256,
                backup_identity=art.backup_identity,
                leaf_identity=art.leaf_identity,
                outcome=outcome,
            )
        finally:
            if outcome.syscall_succeeded:
                any_dest_syscall = True
        return post

    try:
        for art in plan.artifacts:
            if art.kind != "target" or art.action == "none":
                continue
            ordinal = art.ordinal
            entry = payload["entries"][ordinal - 1]
            payload["state"] = "target_before_replace"
            payload["active_entry_ordinal"] = ordinal
            entry["replacement_state"] = "rollback_before"
            _do_checkpoint()
            post = _do_restore_target(art, entry)
            if post is not None:
                mutations_happened = True
                changed += 1
                if post.exists:
                    post_identity[art] = post.leaf_id
            entry["replacement_state"] = "rollback_after_verified"
            payload["state"] = "target_after_replace"
            _do_checkpoint()
        for art in plan.artifacts:
            if art.kind != "receipt" or art.action == "none":
                continue
            payload["state"] = "receipt_before_replace"
            payload["active_entry_ordinal"] = None
            _do_checkpoint()
            post = _do_restore_receipt(art)
            if post is not None:
                mutations_happened = True
                changed += 1
                if post.exists:
                    post_identity[art] = post.leaf_id
            payload["state"] = "receipt_after_replace"
            _do_checkpoint()
        if any(
            entry.get("replacement_state") != "rollback_after_verified"
            for entry in payload["entries"]
        ):
            for entry in payload["entries"]:
                entry["replacement_state"] = "rollback_after_verified"
            _do_checkpoint()
        for art in plan.artifacts:
            cap = MAX_RECEIPT_JSON_BYTES if art.kind == "receipt" else MAX_TARGET_BYTES
            observation = _observe_leaf(
                art.path,
                cap,
                code="daily_metadata_recovery_required",
            )
            if observation.parent_id != art.parent_id:
                raise MetadataError("daily_metadata_recovery_required")
            cls = _recover_classify_artifact(
                exists=observation.exists,
                sha256=observation.sha256,
                before_exists=art.before_sha256 is not None,
                before_sha256=art.before_sha256,
                after_exists=True,
                after_sha256=art.after_sha256,
            )
            if cls != "before":
                raise MetadataError("daily_metadata_recovery_required")
        payload["state"] = "rolled_back"
        payload["active_entry_ordinal"] = None
        _do_checkpoint()
        # Terminal closing re-validation: the journal observation and every
        # artifact closing observation must still match before cleanup.
        closing_journal = _observe_leaf(
            journal_resolved, MAX_JOURNAL_JSON_BYTES, code="daily_metadata_recovery_required"
        )
        if closing_journal != journal_obs:
            raise MetadataError("daily_metadata_recovery_required")
        _recover_final_closing(plan, post_identity=post_identity)
    except BaseException:
        # A destination or journal-checkpoint syscall may have succeeded even when
        # a post verification or reload failed; that state must be reconciled with
        # recovery_required. A failure before any attempted syscall preserves the
        # pre-existing journal byte-for-byte.
        if mutations_happened or any_checkpoint_syscall or any_dest_syscall:
            fallback_outcome = _MutationOutcome()
            _recover_mark_required(
                payload,
                journal_resolved,
                review_root,
                review_root_id,
                expected=journal_obs,
                outcome=fallback_outcome,
            )
        raise
    return changed


def _dir_is_empty(path: Path) -> bool:
    """True when a directory has no children (ignoring . and ..). Any inability
    to enumerate is treated as non-empty (fail closed for cleanup decisions)."""
    try:
        with os.scandir(path) as it:
            for _entry in it:
                return False
        return True
    except OSError:
        return False


def _build_expected_manifest(plan: _RecoverPlan) -> tuple[_ManifestEntry, ...]:
    """Build the frozen expected operation-owned manifest from preflight-captured
    artifact backups. Only backups present at preflight (with a proven identity
    and before-state hash) are included; each carries its exact bounded cap
    (target backups use MAX_BACKUP_BYTES, receipt backups MAX_RECEIPT_JSON_BYTES)."""
    if plan.tx_dir_id is None:
        return ()
    entries: list[_ManifestEntry] = []
    for art in plan.artifacts:
        if art.backup_path is None or art.backup_identity is None:
            continue
        cap = MAX_RECEIPT_JSON_BYTES if art.kind == "receipt" else MAX_BACKUP_BYTES
        entries.append(
            _ManifestEntry(
                name=art.backup_path.name,
                is_dir=False,
                is_reparse=False,
                parent_id=plan.tx_dir_id,
                leaf_id=art.backup_identity,
                sha256=art.before_sha256,
                cap=cap,
            )
        )
    return tuple(entries)


def _recover_cleanup(
    plan: _RecoverPlan,
    payload: dict,
    tx_dir: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    operation_id: str,
) -> None:
    """Verified partial cleanup of operation-owned backups. The current manifest
    may be any safe subset of the frozen operation-owned manifest (enabling
    terminal partial-cleanup re-entry after a crash), but no extra child is
    allowed. Every present child is fully verified (name/type/reparse/parent/
    identity/hash/cap) against the frozen expected manifest and then deleted via
    a single verified handle; any mismatch preserves all unconfirmed leaves and
    fails closed."""
    if not os.path.lexists(tx_dir):
        return
    if plan.tx_root_id is None or plan.tx_dir_id is None:
        raise MetadataError("daily_metadata_cleanup_failed")
    tx_root = tx_dir.parent
    if _require_ordinary_dir(tx_root, code="daily_metadata_cleanup_failed") != plan.tx_root_id:
        raise MetadataError("daily_metadata_cleanup_failed")
    if _require_ordinary_dir(tx_dir, code="daily_metadata_cleanup_failed") != plan.tx_dir_id:
        raise MetadataError("daily_metadata_cleanup_failed")
    if _require_ordinary_dir(review_root, code="daily_metadata_cleanup_failed") != review_root_id:
        raise MetadataError("daily_metadata_cleanup_failed")
    expected = plan.manifest
    expected_by_name = {e.name: e for e in expected}
    try:
        with os.scandir(tx_dir) as it:
            children = sorted(e.name for e in it if e.name not in (".", ".."))
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    if len(children) != len(set(children)):
        raise MetadataError("daily_metadata_cleanup_failed")
    for name in children:
        if name not in expected_by_name:
            raise MetadataError("daily_metadata_cleanup_failed")
    # Full field verification of every present child before any deletion.
    for name in children:
        entry = expected_by_name[name]
        try:
            st = os.stat(tx_dir / name, follow_symlinks=False)
        except OSError:
            raise MetadataError("daily_metadata_cleanup_failed") from None
        identity = (int(st.st_dev), int(getattr(st, "st_ino", 0)))
        is_reparse = _reparse_from_stat(st, code="daily_metadata_cleanup_failed")
        is_dir = stat.S_ISDIR(st.st_mode)
        if is_dir != entry.is_dir or is_reparse != entry.is_reparse:
            raise MetadataError("daily_metadata_cleanup_failed")
        if identity != entry.leaf_id:
            raise MetadataError("daily_metadata_cleanup_failed")
    # Delete each verified child through one verified handle (bytes/hash proven
    # there; a mismatch preserves the leaf and fails closed).
    for name in children:
        _delete_verified_leaf_handle(
            tx_dir / name, expected_by_name[name], code="daily_metadata_cleanup_failed"
        )
    try:
        with os.scandir(tx_dir) as it:
            remaining = [e.name for e in it if e.name not in (".", "..")]
    except OSError:
        raise MetadataError("daily_metadata_cleanup_failed") from None
    if remaining:
        raise MetadataError("daily_metadata_cleanup_failed")
    _delete_directory_handle_safe(tx_dir, plan.tx_dir_id, code="daily_metadata_cleanup_failed")
    if _dir_is_empty(tx_root):
        _delete_directory_handle_safe(
            tx_root, plan.tx_root_id, code="daily_metadata_cleanup_failed"
        )


def _recover_terminal_revalidate(
    payload: dict,
    journal_resolved: Path,
    *,
    expected: _ObservedLeaf,
) -> _ObservedLeaf:
    """Re-verify the terminal journal immediately before cleanup: it must still
    be a stable ordinary file that reloads to the exact payload projection.
    Missing, mutated, or identity-changed journals fail closed with
    recovery_required and the terminal journal is left untouched."""
    obs = _observe_leaf(
        journal_resolved, MAX_JOURNAL_JSON_BYTES, code="daily_metadata_recovery_required"
    )
    if obs.exists is not True or obs != expected:
        raise MetadataError("daily_metadata_recovery_required")
    try:
        loaded = _decode_journal_raw(obs.raw)
    except MetadataError:
        raise MetadataError("daily_metadata_recovery_required") from None
    if _journal_projection(loaded) != _journal_projection(payload):
        raise MetadataError("daily_metadata_recovery_required")
    return obs


def _recover_final_closing(
    plan: _RecoverPlan,
    *,
    post_identity: dict,
    expect: Literal["after", "before"] = "before",
) -> None:
    """Per-artifact closing re-validation before terminal cleanup: each artifact's
    parent identity, leaf identity, existence and bytes/hash must all still match
    the post-mutation authoritative observation (restored/removed) or the frozen
    preflight observation (unchanged). A same-bytes/different-identity swap or a
    parent replacement fails closed with recovery_required."""
    for art in plan.artifacts:
        cap = MAX_RECEIPT_JSON_BYTES if art.kind == "receipt" else MAX_TARGET_BYTES
        expected_id = post_identity.get(art, art.leaf_identity)
        expected_exists = True if expect == "after" else art.before_sha256 is not None
        expected_sha = art.after_sha256 if expect == "after" else art.before_sha256
        obs = _observe_leaf(art.path, cap, code="daily_metadata_recovery_required")
        if obs.parent_id != art.parent_id:
            raise MetadataError("daily_metadata_recovery_required")
        if expected_exists:
            if (
                obs.exists is not True
                or obs.sha256 != expected_sha
                or (expected_id is not None and obs.leaf_id != expected_id)
            ):
                raise MetadataError("daily_metadata_recovery_required")
        elif obs.exists is not False:
            raise MetadataError("daily_metadata_recovery_required")


def _capture_recover_dry_run_snapshot(
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    journal_path: Path,
) -> tuple[dict, _RecoverPlan, _ObservedLeaf]:
    """Bracket one complete recovery preflight with one stable journal handle."""
    journal_observation = _observe_leaf(
        journal_path,
        MAX_JOURNAL_JSON_BYTES,
        code="daily_metadata_concurrent_change",
    )
    if journal_observation.exists is not True or journal_observation.raw is None:
        raise MetadataError("daily_metadata_concurrent_change")
    payload = _decode_journal_raw(journal_observation.raw)
    _recover_validate_journal_shape(payload)
    operation_id = payload["operation_id"]
    plan = _recover_preflight(
        payload,
        vault_root,
        review_root,
        review_root_id,
        operation_id,
    )
    closing_observation = _observe_leaf(
        journal_path,
        MAX_JOURNAL_JSON_BYTES,
        code="daily_metadata_concurrent_change",
    )
    if closing_observation != journal_observation:
        raise MetadataError("daily_metadata_concurrent_change")
    try:
        closing_payload = _decode_journal_raw(closing_observation.raw)
    except MetadataError:
        raise MetadataError("daily_metadata_concurrent_change") from None
    if closing_payload != payload:
        raise MetadataError("daily_metadata_concurrent_change")
    return payload, plan, journal_observation


def _recover_dry_run(
    vault_root: Path, review_root: Path, journal_path: Path
) -> MetadataApplyResult:
    """Lockless, zero-write recovery report driven by actual bytes/existence."""
    roots = _admit_roots(vault_root, review_root)
    try:
        journal_resolved = _admit_artifact_path(
            roots.review_resolved,
            journal_path,
            suffix=".journal.json",
            allow_missing=False,
        )
        first = _capture_recover_dry_run_snapshot(
            roots.vault_resolved,
            roots.review_resolved,
            roots.review_root_id,
            journal_resolved,
        )
        second = _capture_recover_dry_run_snapshot(
            roots.vault_resolved,
            roots.review_resolved,
            roots.review_root_id,
            journal_resolved,
        )
        if first != second:
            raise MetadataError("daily_metadata_concurrent_change")
        payload, plan, _journal_observation = second
        state = payload["state"]
        base = dict(
            plan_sha256=payload.get("plan_sha256", ""),
            approval_sha256=payload.get("approval_sha256", ""),
            receipt_sha256=payload.get("receipt_sha256", ""),
        )
        needs_recovery = plan.any_unknown
        if state == "committed":
            if plan.any_before or plan.any_unknown:
                needs_recovery = True
        elif state == "rolled_back":
            if plan.any_after or plan.any_unknown:
                needs_recovery = True
        elif plan.any_after:
            needs_recovery = True
        if needs_recovery:
            return _make_apply_result(
                operation="recover",
                status="recovery_required",
                exit_code=1,
                write_performed=False,
                **base,
            )
        return _make_apply_result(
            operation="recover",
            status="not_attempted",
            exit_code=0,
            write_performed=False,
            **base,
        )
    finally:
        _reprove_roots(roots)


def _recover_locked_body(
    vault_root: Path,
    review_root: Path,
    review_root_id: tuple[int, int],
    journal_path: Path,
) -> MetadataApplyResult:
    """Explicit recovery under the review-root lock."""
    journal_resolved = _admit_artifact_path(
        review_root, journal_path, suffix=".journal.json", allow_missing=False
    )
    journal_obs = _observe_leaf(
        journal_resolved, MAX_JOURNAL_JSON_BYTES, code="daily_metadata_recovery_required"
    )
    if journal_obs.exists is not True or journal_obs.raw is None:
        raise MetadataError("daily_metadata_recovery_required")
    payload = _decode_journal_raw(journal_obs.raw)
    _recover_validate_journal_shape(payload)
    operation_id = payload["operation_id"]
    tx_dir = _recover_derive_tx(payload, review_root)
    plan = _recover_preflight(payload, vault_root, review_root, review_root_id, operation_id)
    state = payload["state"]
    base = dict(
        plan_sha256=payload.get("plan_sha256", ""),
        approval_sha256=payload.get("approval_sha256", ""),
        receipt_sha256=payload.get("receipt_sha256", ""),
    )
    if state == "committed":
        if plan.any_before or plan.any_unknown:
            raise MetadataError("daily_metadata_recovery_required")
        _recover_terminal_revalidate(
            payload, journal_resolved, expected=journal_obs
        )
        _recover_final_closing(plan, post_identity={}, expect="after")
        _recover_cleanup(plan, payload, tx_dir, review_root, review_root_id, operation_id)
        return _make_apply_result(
            operation="recover", status="not_attempted", write_performed=False, **base
        )
    if state == "rolled_back":
        if plan.any_after or plan.any_unknown:
            raise MetadataError("daily_metadata_recovery_required")
        _recover_terminal_revalidate(
            payload, journal_resolved, expected=journal_obs
        )
        _recover_final_closing(plan, post_identity={}, expect="before")
        _recover_cleanup(plan, payload, tx_dir, review_root, review_root_id, operation_id)
        return _make_apply_result(
            operation="recover", status="not_attempted", write_performed=False, **base
        )
    if plan.any_unknown:
        raise MetadataError("daily_metadata_recovery_required")
    if not plan.any_after:
        any_checkpoint_syscall = False

        def _all_before_checkpoint() -> None:
            nonlocal journal_obs, any_checkpoint_syscall
            outcome = _MutationOutcome()
            try:
                journal_obs = _recover_journal_transition(
                    journal_resolved,
                    payload,
                    expected=journal_obs,
                    verify_parent=(journal_resolved.parent, journal_obs.parent_id),
                    outcome=outcome,
                )
            finally:
                if outcome.syscall_succeeded:
                    any_checkpoint_syscall = True

        try:
            # Enter the schema-valid recovery_required state before normalizing
            # replacement flags. A prepared/target checkpoint cannot carry
            # rollback_after_verified entries under the closed state matrix.
            _recover_final_closing(plan, post_identity={}, expect="before")
            if any(
                entry.get("replacement_state") != "rollback_after_verified"
                for entry in payload["entries"]
            ):
                payload["state"] = "recovery_required"
                payload["active_entry_ordinal"] = None
                _all_before_checkpoint()
                for entry in payload["entries"]:
                    entry["replacement_state"] = "rollback_after_verified"
            payload["state"] = "rolled_back"
            payload["active_entry_ordinal"] = None
            _all_before_checkpoint()
            closing_journal = _observe_leaf(
                journal_resolved,
                MAX_JOURNAL_JSON_BYTES,
                code="daily_metadata_recovery_required",
            )
            if closing_journal != journal_obs:
                raise MetadataError("daily_metadata_recovery_required")
            _recover_final_closing(plan, post_identity={}, expect="before")
        except BaseException:
            if any_checkpoint_syscall:
                fallback_outcome = _MutationOutcome()
                _recover_mark_required(
                    payload,
                    journal_resolved,
                    review_root,
                    review_root_id,
                    expected=journal_obs,
                    outcome=fallback_outcome,
                )
            raise
        _recover_cleanup(plan, payload, tx_dir, review_root, review_root_id, operation_id)
        return _make_apply_result(
            operation="recover", status="not_attempted", write_performed=False, **base
        )
    changed = _recover_execute(
        plan,
        payload,
        journal_resolved,
        review_root,
        review_root_id,
        operation_id,
        expected=journal_obs,
        journal_parent_id=journal_obs.parent_id,
    )
    _recover_cleanup(plan, payload, tx_dir, review_root, review_root_id, operation_id)
    return _make_apply_result(
        operation="recover",
        status="recovered",
        write_performed=True,
        changed_locator_count=changed,
        **base,
    )


def recover_metadata_transaction(
    vault_root: Path,
    review_root: Path,
    journal_path: Path,
    *,
    dry_run: bool = True,
) -> MetadataApplyResult:
    """Preview or restore a journaled transaction from its before-state backups."""
    from personal_rag.profile_locks import KernelLock, KernelLockBusy

    if dry_run:
        return _recover_dry_run(vault_root, review_root, journal_path)
    roots = _admit_roots(vault_root, review_root)
    vault_resolved = roots.vault_resolved
    review_resolved = roots.review_resolved
    review_root_id = roots.review_root_id
    lock_path = review_resolved / LOCK_BASENAME
    lock_before = _admit_lock_leaf(review_resolved)
    try:
        with KernelLock(lock_path, blocking=False):
            # Lock acquire-first: the lock leaf must exist, be ordinary/non-reparse
            # and equal the acquire-time frozen identity before any business read.
            lock_acquired = _admit_lock_leaf_recheck(review_resolved, lock_before)
            _reprove_roots(roots)
            body_exc: BaseException | None = None
            try:
                return _recover_locked_body(
                    vault_resolved, review_resolved, review_root_id, journal_path
                )
            except BaseException as exc:
                body_exc = exc
                raise
            finally:
                # Closing reproof/recheck on every exit path; never masks the body exception.
                try:
                    _reprove_roots(roots)
                    _admit_lock_leaf_recheck(review_resolved, lock_acquired)
                except BaseException:
                    if body_exc is None:
                        raise
    except KernelLockBusy as exc:
        raise MetadataError("daily_metadata_busy") from exc
    except MetadataError:
        raise
    except Exception as exc:
        if isinstance(exc, OSError) or "Lock" in type(exc).__name__:
            body_error = _metadata_error_from_exception_context(exc)
            if body_error is not None:
                raise MetadataError(body_error.code) from exc
            raise MetadataError("daily_metadata_lock_failed") from exc
        raise
