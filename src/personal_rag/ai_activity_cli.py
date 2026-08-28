"""Command-line interface for local AI activity archive commands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ai_activity_import import (
    ActivityImportError,
    import_chatgpt,
    import_codex,
)
from .ai_activity_models import (
    ActivityErrorCode,
    ActivityProvider,
    ImportResult,
)
from .ai_activity_paths import ActivityPaths
from .ai_task_workflow import (
    TaskWorkflowError,
    emit_knowledge_candidates,
    publish_task,
    review_task,
)
from .codex_app_server import CodexAppServerClient, CodexAppServerError
from .config import Settings
from .safety import redact_sensitive


def configure_ai_activity_parser(
    subcommands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    ai_parser = subcommands.add_parser(
        "ai-activity",
        help="manage local AI activity archives and tasks",
    )
    activity_subparsers = ai_parser.add_subparsers(
        dest="activity_subcommand",
        required=True,
    )

    import_chatgpt_parser = activity_subparsers.add_parser(
        "import-chatgpt",
        help="import ChatGPT export archive ZIP",
    )
    import_chatgpt_parser.add_argument(
        "--input",
        type=str,
        help="path to ChatGPT export ZIP or inbox directory",
    )
    import_chatgpt_parser.add_argument(
        "--apply",
        action="store_true",
        help="commit changes to manifest and Obsidian vault; default is dry run",
    )
    import_chatgpt_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON receipt",
    )
    import_chatgpt_parser.set_defaults(handler=command_import_chatgpt)

    sync_codex_parser = activity_subparsers.add_parser(
        "sync-codex",
        help="sync Codex thread history",
    )
    sync_codex_parser.add_argument(
        "--apply",
        action="store_true",
        help="commit changes to manifest and Obsidian vault; default is dry run",
    )
    sync_codex_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON receipt",
    )
    sync_codex_parser.set_defaults(handler=command_sync_codex)

    sync_parser = activity_subparsers.add_parser(
        "sync",
        help="sync Codex history and import ChatGPT inbox archives",
    )
    sync_parser.add_argument(
        "--apply",
        action="store_true",
        help="commit changes to manifest and Obsidian vault; default is dry run",
    )
    sync_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON receipt",
    )
    sync_parser.set_defaults(handler=command_sync)

    extract_tasks_parser = activity_subparsers.add_parser(
        "extract-tasks",
        help="extract unreviewed task candidates from activity",
    )
    extract_tasks_parser.add_argument(
        "--apply",
        action="store_true",
        help="write task candidates; default is dry run",
    )
    extract_tasks_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON",
    )
    extract_tasks_parser.set_defaults(handler=command_extract_tasks)

    review_task_parser = activity_subparsers.add_parser(
        "review-task",
        help="review a task candidate (accept|merge|ignore)",
    )
    review_task_parser.add_argument(
        "--candidate",
        type=str,
        help="path to task candidate markdown",
    )
    review_task_parser.add_argument(
        "--action",
        choices=("accept", "merge", "ignore"),
        default="accept",
        help="review action",
    )
    review_task_parser.add_argument(
        "--merge-target",
        type=str,
        help="target task ID when action is merge",
    )
    review_task_parser.add_argument(
        "--apply",
        action="store_true",
        help="commit review action; default is dry run",
    )
    review_task_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON",
    )
    review_task_parser.set_defaults(handler=command_review_task)

    publish_parser = activity_subparsers.add_parser(
        "publish-task",
        help="publish task to shared project scope",
    )
    publish_parser.add_argument(
        "--task",
        type=str,
        help="path to task note",
    )
    publish_parser.add_argument(
        "--apply",
        action="store_true",
        help="publish task; default is dry run",
    )
    publish_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON",
    )
    publish_parser.set_defaults(handler=command_publish_task)

    task_to_knowledge_parser = activity_subparsers.add_parser(
        "task-to-knowledge",
        help="emit knowledge candidates from task note",
    )
    task_to_knowledge_parser.add_argument(
        "--task",
        type=str,
        help="path to task note",
    )
    task_to_knowledge_parser.add_argument(
        "--apply",
        action="store_true",
        help="emit knowledge notes; default is dry run",
    )
    task_to_knowledge_parser.add_argument(
        "--json",
        action="store_true",
        help="output result as JSON",
    )
    task_to_knowledge_parser.set_defaults(handler=command_task_to_knowledge)


def render_activity_result(result: ImportResult, *, as_json: bool) -> str:
    payload = {
        "schema_version": "ai_activity_receipt_v1",
        "provider": str(result.provider),
        "status": result.status,
        "created": result.created,
        "updated": result.updated,
        "unchanged": result.unchanged,
        "rejected": result.rejected,
        "source_sha256_prefix": result.source_sha256_prefix,
        "error_code": str(result.error_code),
        "relative_paths": list(result.relative_paths),
    }
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    redacted = redact_sensitive(raw)
    if as_json:
        return redacted
    lines = [
        f"AI Activity Archive ({result.provider}): {result.status}",
        f"  Created: {result.created}, Updated: {result.updated}, "
        f"Unchanged: {result.unchanged}, Rejected: {result.rejected}",
    ]
    if result.relative_paths:
        lines.append("  Files:")
        for p in result.relative_paths:
            lines.append(f"    - {p}")
    return redact_sensitive("\n".join(lines))


def command_import_chatgpt(args: argparse.Namespace, settings: Settings) -> int:
    paths = ActivityPaths.for_vault(settings.vault_root)
    source = Path(args.input) if args.input else paths.chatgpt_inbox
    if not source.exists():
        if getattr(args, "json", False):
            res = ImportResult(
                provider=ActivityProvider.CHATGPT,
                status="failed",
                error_code=ActivityErrorCode.INVALID_PATH,
            )
            print(render_activity_result(res, as_json=True))
        else:
            print("Import failed: INVALID_PATH", file=sys.stderr)
        return 2

    zips: list[Path] = []
    if source.is_file():
        zips.append(source)
    elif source.is_dir():
        zips.extend(sorted(source.glob("*.zip")))

    if not zips:
        if getattr(args, "json", False):
            res = ImportResult(
                provider=ActivityProvider.CHATGPT,
                status="failed",
                error_code=ActivityErrorCode.INVALID_PATH,
            )
            print(render_activity_result(res, as_json=True))
        else:
            print("Import failed: no ZIP files found", file=sys.stderr)
        return 2

    last_res: ImportResult | None = None
    for zip_path in zips:
        try:
            last_res = import_chatgpt(paths, zip_path, apply=args.apply)
        except ActivityImportError as exc:
            if getattr(args, "json", False):
                res = ImportResult(
                    provider=ActivityProvider.CHATGPT,
                    status="failed",
                    error_code=ActivityErrorCode.IMPORT_FAILURE,
                )
                print(render_activity_result(res, as_json=True))
            else:
                print(f"Import failed: {exc.code}", file=sys.stderr)
            return 2
        except Exception:
            if getattr(args, "json", False):
                res = ImportResult(
                    provider=ActivityProvider.CHATGPT,
                    status="failed",
                    error_code=ActivityErrorCode.IMPORT_FAILURE,
                )
                print(render_activity_result(res, as_json=True))
            else:
                print("Import failed: unexpected error", file=sys.stderr)
            return 2

    if last_res is not None:
        print(render_activity_result(last_res, as_json=getattr(args, "json", False)))
    return 0


def command_sync_codex(args: argparse.Namespace, settings: Settings) -> int:
    paths = ActivityPaths.for_vault(settings.vault_root)
    try:
        with CodexAppServerClient.connect() as client:
            snapshots = tuple(client.iter_snapshots(cwds=[None]))
        res = import_codex(paths, snapshots, apply=args.apply)
        print(render_activity_result(res, as_json=getattr(args, "json", False)))
        return 0
    except (CodexAppServerError, ActivityImportError) as exc:
        err_code = getattr(exc, "code", ActivityErrorCode.PROVIDER_PROTOCOL_ERROR)
        if getattr(args, "json", False):
            res = ImportResult(
                provider=ActivityProvider.CODEX,
                status="failed",
                error_code=err_code,
            )
            print(render_activity_result(res, as_json=True))
        else:
            print(f"Codex sync failed: {err_code}", file=sys.stderr)
        return 2
    except Exception:
        if getattr(args, "json", False):
            res = ImportResult(
                provider=ActivityProvider.CODEX,
                status="failed",
                error_code=ActivityErrorCode.CODEX_APP_SERVER_UNAVAILABLE,
            )
            print(render_activity_result(res, as_json=True))
        else:
            print("Codex sync failed: unavailable", file=sys.stderr)
        return 2


def command_sync(args: argparse.Namespace, settings: Settings) -> int:
    codex_code = command_sync_codex(args, settings)
    paths = ActivityPaths.for_vault(settings.vault_root)
    if paths.chatgpt_inbox.exists() and list(paths.chatgpt_inbox.glob("*.zip")):
        chatgpt_args = argparse.Namespace(
            input=str(paths.chatgpt_inbox),
            apply=args.apply,
            json=getattr(args, "json", False),
        )
        command_import_chatgpt(chatgpt_args, settings)
    return codex_code


def command_extract_tasks(args: argparse.Namespace, settings: Settings) -> int:
    return 0


def command_review_task(args: argparse.Namespace, settings: Settings) -> int:
    paths = ActivityPaths.for_vault(settings.vault_root)
    if not args.candidate:
        print("Candidate path required", file=sys.stderr)
        return 2
    try:
        res = review_task(
            Path(args.candidate),
            action=args.action,
            merge_task_id=getattr(args, "merge_target", None),
            paths=paths,
            apply=args.apply,
        )
        if getattr(args, "json", False):
            out = {
                "action": res.action,
                "task_path": str(res.task_path) if res.task_path else None,
                "updated_lines": res.updated_lines,
            }
            print(json.dumps(out))
        else:
            print(f"Task review ({res.action}): {res.task_path}")
        return 0
    except TaskWorkflowError as exc:
        print(f"Review failed: {exc.code}", file=sys.stderr)
        return 2


def command_publish_task(args: argparse.Namespace, settings: Settings) -> int:
    paths = ActivityPaths.for_vault(settings.vault_root)
    if not args.task:
        print("Task path required", file=sys.stderr)
        return 2
    try:
        res = publish_task(Path(args.task), paths=paths, apply=args.apply)
        if getattr(args, "json", False):
            out = {
                "published_path": str(res.published_task_path),
                "sanitized_links": res.sanitized_links_count,
            }
            print(json.dumps(out))
        else:
            print(f"Published task: {res.published_task_path}")
        return 0
    except TaskWorkflowError as exc:
        print(f"Publish failed: {exc.code}", file=sys.stderr)
        return 2


def command_task_to_knowledge(args: argparse.Namespace, settings: Settings) -> int:
    paths = ActivityPaths.for_vault(settings.vault_root)
    if not args.task:
        print("Task path required", file=sys.stderr)
        return 2
    try:
        res = emit_knowledge_candidates(Path(args.task), paths=paths, apply=args.apply)
        if getattr(args, "json", False):
            out = {
                "emitted_notes_count": res.emitted_notes_count,
                "emitted_paths": [str(p) for p in res.emitted_paths],
            }
            print(json.dumps(out))
        else:
            print(f"Emitted {res.emitted_notes_count} knowledge candidates")
        return 0
    except TaskWorkflowError as exc:
        print(f"Emit failed: {exc.code}", file=sys.stderr)
        return 2
