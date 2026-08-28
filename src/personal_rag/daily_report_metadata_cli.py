"""Command line surface for the reviewed daily metadata workflow."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from personal_rag.daily_report_metadata import (
    LOCK_BASENAME,
    MetadataError,
    _admit_lock_leaf,
    _admit_lock_leaf_recheck,
    _admit_roots,
    _build_metadata_review_plan_locked,
    _metadata_error_from_exception_context,
    _reprove_roots,
    apply_metadata_review,
    build_metadata_review_plan,
    create_metadata_approval,
    recover_metadata_transaction,
    verify_metadata_receipt,
)


def _path(value: str) -> Path:
    return Path(value)


class _CliError(Exception):
    """Raised instead of argparse usage output; mapped to invalid_arguments."""


class _CliParser(argparse.ArgumentParser):
    """Argument parser whose usage/error path never leaks to stdout/stderr."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        raise _CliError(message)


class _DupValue(argparse.Action):
    """Reject a duplicate single-value option."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("default", argparse.SUPPRESS)
        super().__init__(*args, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        if self.dest in vars(namespace):
            parser.error(f"duplicate option: {option_string}")
        setattr(namespace, self.dest, values)


class _DupFlag(argparse.Action):
    """Reject a duplicate flag and store a fixed const value."""

    def __init__(self, *args, const=True, **kwargs):
        kwargs.setdefault("nargs", 0)
        kwargs.setdefault("default", argparse.SUPPRESS)
        self._const = const
        super().__init__(*args, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        if self.dest in vars(namespace):
            parser.error(f"duplicate option: {option_string}")
        setattr(namespace, self.dest, self._const)


def _add_json(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action=_DupFlag, const=True, required=True)


def _plan_json(plan) -> dict:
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
        "plan_sha256": plan.plan_sha256,
        "write_performed": plan.write_performed,
    }


def _approval_json(approval) -> dict:
    return {
        "schema": approval.schema,
        "plan_sha256": approval.plan_sha256,
        "review_id": approval.review_id,
        "reviewed_on": approval.reviewed_on.isoformat(),
        "decision": approval.decision,
        "approval_sha256": approval.approval_sha256,
    }


def _receipt_json(receipt) -> dict:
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
        "receipt_sha256": receipt.receipt_sha256,
    }


def _result_json(result) -> dict:
    return {
        "schema": result.schema,
        "operation": result.operation,
        "apply_status": result.apply_status,
        "write_performed": result.write_performed,
        "plan_sha256": result.plan_sha256,
        "approval_sha256": result.approval_sha256,
        "receipt_sha256": result.receipt_sha256,
        "changed_locator_count": result.changed_locator_count,
        "errors": [
            {"code": item.code, "severity": item.severity, "item_ordinal": item.item_ordinal}
            for item in result.errors
        ],
        "warnings": [
            {"code": item.code, "severity": item.severity, "item_ordinal": item.item_ordinal}
            for item in result.warnings
        ],
        "exit_code": result.exit_code,
    }


def _add_roots(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vault-root", action=_DupValue, required=True, type=_path)
    parser.add_argument("--review-root", action=_DupValue, required=True, type=_path)


def _build_parser() -> argparse.ArgumentParser:
    parser = _CliParser(prog="python -m personal_rag.daily_report_metadata_cli")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_CliParser)

    plan = commands.add_parser("plan")
    _add_roots(plan)
    _add_json(plan)
    plan.add_argument("--selection", action=_DupValue, required=True, type=_path)
    plan.add_argument("--output", action=_DupValue, type=_path)
    plan.add_argument(
        "--expected-scan-binding", dest="expected_scan_binding_sha256", action=_DupValue
    )

    approve = commands.add_parser("approve")
    _add_json(approve)
    approve.add_argument("--review-root", action=_DupValue, required=True, type=_path)
    approve.add_argument("--plan", action=_DupValue, required=True, type=_path)
    approve.add_argument("--review-id", action=_DupValue, required=True)
    approve.add_argument("--reviewed-on", action=_DupValue, required=True)
    approve.add_argument("--output", action=_DupValue, required=True, type=_path)
    appr_group = approve.add_mutually_exclusive_group()
    appr_group.add_argument("--apply", dest="apply", action=_DupFlag, const=True)

    apply = commands.add_parser("apply")
    _add_roots(apply)
    _add_json(apply)
    apply.add_argument("--plan", action=_DupValue, required=True, type=_path)
    apply.add_argument("--approval", action=_DupValue, required=True, type=_path)
    apply.add_argument("--receipt", action=_DupValue, required=True, type=_path)
    apply.add_argument("--journal", action=_DupValue, required=True, type=_path)
    apply_group = apply.add_mutually_exclusive_group()
    apply_group.add_argument("--dry-run", dest="dry_run", action=_DupFlag, const=True)
    apply_group.add_argument("--apply", dest="dry_run", action=_DupFlag, const=False)

    verify = commands.add_parser("verify")
    _add_roots(verify)
    _add_json(verify)
    verify.add_argument("--plan", action=_DupValue, required=True, type=_path)
    verify.add_argument("--approval", action=_DupValue, required=True, type=_path)
    verify.add_argument("--receipt", action=_DupValue, required=True, type=_path)
    verify.add_argument(
        "--expected-scan-binding", dest="expected_scan_binding_sha256", action=_DupValue
    )

    recover = commands.add_parser("recover")
    _add_roots(recover)
    _add_json(recover)
    recover.add_argument("--journal", action=_DupValue, required=True, type=_path)
    recover_group = recover.add_mutually_exclusive_group()
    recover_group.add_argument("--dry-run", dest="dry_run", action=_DupFlag, const=True)
    recover_group.add_argument("--apply", dest="dry_run", action=_DupFlag, const=False)
    return parser


def _run(args: argparse.Namespace) -> tuple[dict, int]:
    if args.command == "plan":
        expected = getattr(args, "expected_scan_binding_sha256", None)
        if getattr(args, "output", None) is None:
            plan = build_metadata_review_plan(
                args.vault_root,
                args.review_root,
                args.selection,
                expected_scan_binding_sha256=expected,
            )
        else:
            from personal_rag.profile_locks import KernelLock, KernelLockBusy

            # Both roots are frozen together and re-proven at lock entry and at
            # closing; lock acquire-first stays the first step inside the lock.
            roots = _admit_roots(args.vault_root, args.review_root)
            vault_resolved = roots.vault_resolved
            review_resolved = roots.review_resolved
            review_root_id = roots.review_root_id
            lock_path = review_resolved / LOCK_BASENAME
            lock_before = _admit_lock_leaf(review_resolved)
            try:
                with KernelLock(lock_path, blocking=False):
                    # Lock acquire-first: lock leaf must exist and equal the
                    # acquire-time frozen identity before any business read.
                    lock_acquired = _admit_lock_leaf_recheck(review_resolved, lock_before)
                    _reprove_roots(roots)
                    body_exc: BaseException | None = None
                    try:
                        plan = _build_metadata_review_plan_locked(
                            vault_resolved,
                            review_resolved,
                            review_root_id,
                            args.selection,
                            args.output,
                            expected_scan_binding_sha256=expected,
                        )
                    except BaseException as exc:
                        body_exc = exc
                        raise
                    finally:
                        # Closing reproof/recheck on every exit path; never masks
                        # the body exception.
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
        return _plan_json(plan), 0

    if args.command == "approve":
        reviewed_on = date.fromisoformat(args.reviewed_on)
        if reviewed_on.isoformat() != args.reviewed_on:
            raise ValueError("reviewed_on must use canonical YYYY-MM-DD")
        approval = create_metadata_approval(
            args.review_root,
            args.plan,
            review_id=args.review_id,
            reviewed_on=reviewed_on,
            output_path=args.output,
            dry_run=not getattr(args, "apply", False),
        )
        return _approval_json(approval), 0

    if args.command == "apply":
        result = apply_metadata_review(
            args.vault_root,
            args.review_root,
            args.plan,
            args.approval,
            args.receipt,
            args.journal,
            dry_run=getattr(args, "dry_run", True),
        )
        return _result_json(result), result.exit_code

    if args.command == "verify":
        if getattr(args, "expected_scan_binding_sha256", None) is None:
            raise MetadataError("daily_metadata_invalid_arguments")
        receipt = verify_metadata_receipt(
            args.vault_root,
            args.review_root,
            args.plan,
            args.approval,
            args.receipt,
            expected_scan_binding_sha256=args.expected_scan_binding_sha256,
        )
        return _receipt_json(receipt), 0

    result = recover_metadata_transaction(
        args.vault_root,
        args.review_root,
        args.journal,
        dry_run=getattr(args, "dry_run", True),
    )
    return _result_json(result), result.exit_code


_EXIT_ONE_CODES = {
    "daily_metadata_review_required",
    "daily_metadata_conflict",
    "daily_metadata_write_failed",
    "daily_metadata_rollback_failed",
    "daily_metadata_cleanup_failed",
    "daily_metadata_recovery_required",
    "daily_metadata_busy",
}


def _emit_error(code: str) -> int:
    """Emit one safe JSON object plus one fixed code on stderr; return the
    mapped exit class. Never leaks paths, bodies, review ids, or reprs."""
    sys.stdout.write(json.dumps({"code": code}, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stderr.write(code + "\n")
    return 1 if code in _EXIT_ONE_CODES else 2


def main(argv: list[str] | None = None) -> int:
    try:
        args = _build_parser().parse_args(argv)
    except _CliError:
        return _emit_error("daily_metadata_invalid_arguments")
    except SystemExit as exc:
        return int(exc.code) if exc.code is not None else 0
    try:
        payload, exit_code = _run(args)
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
        return exit_code
    except MetadataError as error:
        return _emit_error(error.code)
    except (ValueError, OSError):
        return _emit_error("daily_metadata_invalid_arguments")
    except Exception:
        return _emit_error("daily_metadata_cli_failed")


if __name__ == "__main__":
    raise SystemExit(main())
