"""Command-line interface for scanning, indexing, and asking questions."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

from .config import Settings
from .daily_report_index import (
    DailyIndexError,
    render_index_dry_run_json,
    update_daily_index,
)
from .daily_report_models import render_safe_json
from .daily_report_quality import (
    DailyReportQualityError,
    check_daily_report,
    render_daily_report_json,
    render_daily_report_text,
)
from .daily_report_trace import (
    DailyTraceError,
    load_verified_daily_impact_context,
    render_impact_trace_json,
    render_impact_trace_markdown,
    trace_daily_impact,
)
from .documents import _decode_text, iter_document_paths
from .profile_status import profile_statuses
from .profile_types import ProfileName
from .rag_eval import (
    EvalMode,
    EvalRequest,
    RagEvalError,
    render_json,
    render_text,
    run_rag_evaluation,
)
from .report_completion import (
    ReportCompletionError,
    ReportCompletionQualityFailed,
    ReportCompletionRequest,
    complete_report,
    render_report_completion_json,
    render_report_completion_text,
)
from .report_followup import (
    ReportFollowupError,
    ReportFollowupRequest,
    audit_report_followup,
    render_report_followup_json,
    render_report_followup_text,
)
from .report_quality import (
    ReportQualityError,
    ReportQualityRequest,
    check_report,
    render_report_quality_json,
    render_report_quality_text,
)
from .safety import redact_sensitive, scan_sensitive


class _DailyReportCliArgumentError(RuntimeError):
    pass


class _DailyReportCliOutputError(RuntimeError):
    pass


def _sources(values: list[str] | None, settings: Settings) -> list[Path]:
    if not values:
        return settings.source_dirs
    return [Path(value).expanduser().absolute() for value in values]


def _print_warnings(warnings: list[str], limit: int = 20) -> None:
    if not warnings:
        return
    print(f"\n警告（显示前 {min(limit, len(warnings))}/{len(warnings)} 条）：")
    for warning in warnings[:limit]:
        print(f"- {warning}")


def command_scan(args: argparse.Namespace, settings: Settings) -> int:
    warnings: list[str] = []
    paths = list(iter_document_paths(_sources(args.source, settings), warnings=warnings))
    extensions = Counter(path.suffix.casefold() for path in paths)
    total_bytes = 0
    unreadable = 0
    for path in paths:
        try:
            total_bytes += path.stat().st_size
        except OSError:
            unreadable += 1
    print(f"候选文档：{len(paths)} 个，{total_bytes / 1024 / 1024:.2f} MiB")
    for extension, count in sorted(extensions.items()):
        print(f"  {extension or '<无扩展名>'}: {count}")
    if unreadable:
        print(f"无法读取大小：{unreadable} 个")
    _print_warnings(warnings)
    return 0


_REDACTABLE_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".csv", ".json"})


def _iter_redactable_files(roots: list[Path]) -> Iterator[Path]:
    """Yield rewritable text files under ``roots``, skipping hidden subpaths."""

    for root in roots:
        if root.is_file():
            if root.suffix.casefold() in _REDACTABLE_SUFFIXES:
                yield root
            continue
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.casefold() not in _REDACTABLE_SUFFIXES:
                continue
            if any(part.startswith(".") for part in path.relative_to(root).parts):
                continue
            yield path


def command_redact(args: argparse.Namespace, settings: Settings) -> int:
    if args.text is not None:
        print(redact_sensitive(args.text, replacement=args.placeholder))
        kinds = Counter(finding.kind for finding in scan_sensitive(args.text))
        if kinds:
            summary = "；".join(f"{kind} {count}" for kind, count in sorted(kinds.items()))
            print(f"（检测到：{summary}）", file=sys.stderr)
        else:
            print("（未检测到敏感信息）", file=sys.stderr)
        return 0

    if args.apply and not args.path:
        print("--apply 需要显式指定文件或目录，拒绝对整个来源目录批量改写。")
        return 2

    files = list(_iter_redactable_files(_sources(args.path, settings)))
    if not files:
        print("没有找到可处理的文本文件（支持 .md/.markdown/.txt/.csv/.json）。")
        return 0

    totals: Counter[str] = Counter()
    changed = 0
    for path in files:
        try:
            original = _decode_text(path.read_bytes(), path, None)
        except OSError as exc:
            print(f"无法读取 {path}：{exc}")
            continue
        findings = scan_sensitive(original)
        if not findings:
            continue
        changed += 1
        kinds = Counter(finding.kind for finding in findings)
        totals.update(kinds)
        print(f"\n{path}")
        for kind, count in sorted(kinds.items()):
            preview = next(finding.preview for finding in findings if finding.kind == kind)
            print(f"  {kind} ×{count}   例：{preview}")
        if args.apply:
            redacted = redact_sensitive(original, replacement=args.placeholder)
            target = path if args.in_place else path.with_name(
                f"{path.stem}.redacted{path.suffix}"
            )
            target.write_text(redacted, encoding="utf-8")
            print(f"  -> 已写出 {target}")

    if not changed:
        print("未发现敏感信息。")
        return 0
    summary = "；".join(f"{kind} {count}" for kind, count in sorted(totals.items()))
    mode = "已写出脱敏文件" if args.apply else "仅扫描，未改动（加 --apply 写出脱敏版）"
    print(f"\n共 {changed} 个文件命中：{summary}。{mode}。")
    return 0


def command_draft(args: argparse.Namespace, settings: Settings) -> int:
    """Generate a weekly review draft from daily reports and recent knowledge cards."""
    from .draft import draft_weekly_review
    from .model_providers import load_provider_registry
    from .provider_clients import CloudClientPool, create_cloud_text_completer

    if args.dry_run:
        try:
            result = draft_weekly_review(
                settings.vault_root,
                complete_text=None,
                days=args.days,
                dry_run=True,
            )
        except Exception as exc:
            print(f"草稿生成失败：{exc}", file=sys.stderr)
            return 1
    else:
        provider = load_provider_registry(settings).active
        if not provider.api_key:
            print(
                f"错误：未配置当前模型供应商 API Key（{provider.api_key_env}），无法生成草稿。",
                file=sys.stderr,
            )
            return 2
        pool = CloudClientPool(settings)
        try:
            with pool.acquire() as lease:
                result = draft_weekly_review(
                    settings.vault_root,
                    complete_text=create_cloud_text_completer(
                        lease.snapshot,
                        lease,
                    ),
                    days=args.days,
                    dry_run=False,
                )
        except Exception as exc:
            print(f"草稿生成失败：{exc}", file=sys.stderr)
            return 1
        finally:
            pool.close()

    print(f"草稿已生成：{result.path}")
    print(
        f"覆盖范围：{result.daily_reports_count} 份日报，"
        f"{result.knowledge_cards_count} 张知识卡片。"
    )
    if args.dry_run:
        print("（干运行模式：未调用 LLM，未写出文件）")
    return 0


def command_triage(args: argparse.Namespace, settings: Settings) -> int:
    """Score and optionally move notes in 00_Inbox/ using LLM-based triage."""
    from .model_providers import load_provider_registry
    from .provider_clients import CloudClientPool, create_cloud_text_completer
    from .triage import apply_triage, iter_inbox_files, triage_note

    vault_root = settings.vault_root
    provider = load_provider_registry(settings).active
    api_key = provider.api_key
    if not api_key:
        print(
            f"错误：未配置当前模型供应商 API Key（{provider.api_key_env}），无法执行 LLM 评分。",
            file=sys.stderr,
        )
        return 2

    files = iter_inbox_files(vault_root)
    if not files:
        print("00_Inbox/ 中没有可处理的笔记。")
        return 0

    print(f"找到 {len(files)} 个笔记，开始评分…\n")
    pool = CloudClientPool(settings)
    try:
        with pool.acquire() as lease:
            complete_text = create_cloud_text_completer(lease.snapshot, lease)
            results = []
            for path in files:
                result = triage_note(
                    path,
                    vault_root,
                    complete_text=complete_text,
                )
                results.append(result)
                if result.has_error:
                    status_str = f"跳过（{result.error}）"
                else:
                    target = result.target_dir or "留原位"
                    status_str = (
                        f"[{result.grade}] 得分={result.score}  "
                        f"目标={target}  原因：{result.reason}"
                    )
                print(f"  {path.relative_to(vault_root)}  →  {status_str}")
    finally:
        pool.close()

    if not args.apply:
        print("\n（干运行模式，未移动或修改任何文件；加 --apply 执行。）")
        return 0

    audit_path = vault_root / "data" / "audit" / "triage.jsonl"
    outcomes = apply_triage(vault_root, results, dry_run=False, audit_path=audit_path)
    moved = sum(1 for _, new, status in outcomes if status == "moved")
    skipped = sum(1 for _, _, status in outcomes if status.startswith("skip"))
    print(f"\n完成：{moved} 个文件已移动，{skipped} 个跳过。审计日志：{audit_path}")
    return 0


def command_serve(args: argparse.Namespace, _settings: Settings) -> int:
    import uvicorn

    from .server import app

    print(f"Web 界面：http://{args.host}:{args.port}  （Ctrl+C 停止）")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def command_desktop(args: argparse.Namespace, _settings: Settings) -> int:
    from .desktop import main as desktop_main

    forwarded = ["--host", args.host, "--port", str(args.port)]
    return desktop_main(forwarded)


def command_status(args: argparse.Namespace, settings: Settings) -> int:
    statuses = profile_statuses(settings)
    profile = ProfileName(args.profile)
    payload = {"profile": profile.value, **statuses[profile.value]}
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return 0


def command_index(args: argparse.Namespace, settings: Settings) -> int:
    from .runtime import create_profile_indexer

    indexer = create_profile_indexer(settings)
    sources = [Path(value).expanduser().absolute() for value in args.source or ()]
    result = indexer.build(ProfileName(args.profile), sources=sources or None)
    print(json.dumps(result.model_dump(), ensure_ascii=False, sort_keys=True))
    return 0


def command_eval_rag(args: argparse.Namespace, settings: Settings) -> int:
    try:
        execution = run_rag_evaluation(
            settings,
            EvalRequest(
                dataset_root=Path(args.dataset),
                mode=EvalMode(args.mode),
                case_ids=tuple(args.case or ()),
                tags=tuple(args.tag or ()),
                baseline=Path(args.baseline) if args.baseline else None,
                output=Path(args.output) if args.output else None,
                json_output=bool(args.json),
            ),
        )
    except RagEvalError as error:
        print(error.code, file=sys.stderr)
        return 2
    print(render_json(execution) if args.json else render_text(execution))
    return execution.exit_code


def command_check_report(args: argparse.Namespace, settings: Settings) -> int:
    try:
        result = check_report(
            settings,
            ReportQualityRequest(
                report_path=Path(args.report),
                rag_evidence_path=Path(args.rag_evidence),
            ),
        )
    except ReportQualityError as error:
        print(error.code, file=sys.stderr)
        return 2
    print(
        render_report_quality_json(result)
        if args.json
        else render_report_quality_text(result)
    )
    return 0 if result.passed else 1


def command_complete_report(args: argparse.Namespace, settings: Settings) -> int:
    try:
        result = complete_report(
            settings,
            ReportCompletionRequest(
                report_path=Path(args.report),
                rag_evidence_path=Path(args.rag_evidence),
            ),
        )
    except ReportCompletionQualityFailed as error:
        print(
            render_report_quality_json(error.result)
            if args.json
            else render_report_quality_text(error.result)
        )
        return 1
    except (ReportCompletionError, ReportQualityError) as error:
        print(error.code, file=sys.stderr)
        return 2
    print(
        render_report_completion_json(result)
        if args.json
        else render_report_completion_text(result)
    )
    return 0


def command_audit_report_followup(args: argparse.Namespace, settings: Settings) -> int:
    try:
        result = audit_report_followup(
            settings,
            ReportFollowupRequest(report_path=Path(args.report)),
        )
    except ReportFollowupError as error:
        print(error.code, file=sys.stderr)
        return 2
    print(
        render_report_followup_json(result)
        if args.json
        else render_report_followup_text(result)
    )
    return result.exit_code


def _emit_daily_payload(payload: str) -> None:
    sys.stdout.write(payload.rstrip("\r\n") + "\n")


def _emit_daily_error(args: argparse.Namespace, code: str, exit_code: int = 2) -> None:
    if getattr(args, "json", False):
        payload = {
            "schema_version": 1,
            "command": args.command,
            "error_code": code,
            "exit_code": exit_code,
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stderr.write(f"{code}\n")


def _is_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        attributes = os.stat(path, follow_symlinks=False).st_file_attributes
    except (AttributeError, OSError):
        return False
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _contains_personal_memory(path: Path) -> bool:
    return any(part.casefold() == "personal_memory" for part in path.parts)


def _is_safe_output_name(name: str) -> bool:
    if not name or name in {".", ".."} or ":" in name:
        return False
    if any(ord(character) < 32 for character in name):
        return False
    if name.endswith((".", " ")):
        return False
    stem = name.split(".", 1)[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL"}:
        return False
    if len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit():
        return False
    return True


def _require_plain_directory_chain(root: Path, target: Path) -> None:
    root = Path(os.path.abspath(root))
    target = Path(os.path.abspath(target))
    if not _is_relative_to(target, root):
        raise _DailyReportCliArgumentError
    current = root
    for part in (None, *target.relative_to(root).parts):
        if part is not None:
            current /= part
        if _is_reparse(current) or not current.is_dir():
            raise _DailyReportCliArgumentError


def _paths_overlap(left: Path, right: Path) -> bool:
    return _is_relative_to(left, right) or _is_relative_to(right, left)


def _admit_candidate_root(settings: Settings, raw_value: str) -> Path:
    try:
        if (
            not raw_value
            or raw_value != raw_value.strip()
            or "://" in raw_value
            or raw_value.startswith(("\\\\", "//"))
            or any(ord(character) < 32 for character in raw_value)
        ):
            raise _DailyReportCliArgumentError
        raw_path = Path(raw_value).expanduser()
        if not raw_path.is_absolute() or any(part == ".." for part in raw_path.parts):
            raise _DailyReportCliArgumentError
        if any(
            part != raw_path.anchor and not _is_safe_output_name(part)
            for part in raw_path.parts
        ):
            raise _DailyReportCliArgumentError
        candidate = Path(os.path.abspath(raw_path))
        if _contains_personal_memory(candidate):
            raise _DailyReportCliArgumentError
        _require_plain_directory_chain(Path(candidate.anchor), candidate)
        resolved_candidate = candidate.resolve(strict=True)
        for protected in (settings.vault_root, settings.personal_profile_root):
            protected_path = Path(os.path.abspath(protected))
            resolved_protected = protected_path.resolve(strict=False)
            if _paths_overlap(candidate, protected_path) or _paths_overlap(
                resolved_candidate,
                resolved_protected,
            ):
                raise _DailyReportCliArgumentError
    except _DailyReportCliArgumentError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise _DailyReportCliArgumentError from None
    return candidate


def _directory_identity(path: Path) -> tuple[int, int]:
    stat_result = os.stat(path, follow_symlinks=False)
    if not os.path.isdir(path) or _is_reparse(path):
        raise _DailyReportCliOutputError
    return (stat_result.st_dev, stat_result.st_ino)


def _admit_output_path(
    settings: Settings,
    args: argparse.Namespace,
) -> tuple[Path, Path, tuple[int, int]]:
    raw_path = Path(args.output).expanduser()
    if any(part == ".." for part in raw_path.parts):
        raise _DailyReportCliArgumentError
    vault_root = Path(os.path.abspath(settings.vault_root))
    output_root = vault_root / "data" / "cli-output"
    candidate = raw_path if raw_path.is_absolute() else Path.cwd() / raw_path
    candidate = Path(os.path.abspath(candidate))
    if _contains_personal_memory(candidate) or not _is_relative_to(candidate, output_root):
        raise _DailyReportCliArgumentError
    if not _is_safe_output_name(candidate.name):
        raise _DailyReportCliArgumentError
    expected_suffix = (
        ".json"
        if args.json
        else ".md"
        if args.command == "trace-daily-impact"
        else ".txt"
    )
    if candidate.suffix.casefold() != expected_suffix:
        raise _DailyReportCliArgumentError
    try:
        resolved_root = output_root.resolve(strict=True)
        resolved_candidate = candidate.resolve(strict=False)
        if not _is_relative_to(resolved_candidate, resolved_root):
            raise _DailyReportCliArgumentError
        _require_plain_directory_chain(vault_root, candidate.parent)
        if not candidate.parent.is_dir():
            raise _DailyReportCliArgumentError
        parent_identity = _directory_identity(candidate.parent)
        if os.path.lexists(candidate) and (not candidate.is_file() or _is_reparse(candidate)):
            raise _DailyReportCliArgumentError
    except _DailyReportCliArgumentError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise _DailyReportCliArgumentError from None
    return candidate, candidate.parent, parent_identity


def _cleanup_output_temp(temp_path: Path | None, parent: Path, identity: tuple[int, int]) -> None:
    if temp_path is None:
        return
    try:
        if _directory_identity(parent) != identity:
            return
        if temp_path.exists() and not _is_reparse(temp_path):
            temp_path.unlink()
    except OSError:
        pass


def _write_output_artifact(
    output_path: Path,
    parent: Path,
    parent_identity: tuple[int, int],
    payload: str,
) -> None:
    raw = (payload.rstrip("\r\n") + "\n").encode("utf-8")
    temp_path: Path | None = None
    try:
        if _directory_identity(parent) != parent_identity:
            raise OSError
        fd, name = tempfile.mkstemp(prefix=f".{output_path.name}.", suffix=".tmp", dir=parent)
        temp_path = Path(name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if temp_path.read_bytes() != raw:
            raise OSError
        if hashlib.sha256(temp_path.read_bytes()).digest() != hashlib.sha256(raw).digest():
            raise OSError
        if _directory_identity(parent) != parent_identity:
            raise OSError
        os.replace(temp_path, output_path)
        temp_path = None
    except Exception as error:
        _cleanup_output_temp(temp_path, parent, parent_identity)
        if isinstance(error, _DailyReportCliOutputError):
            raise
        raise _DailyReportCliOutputError from None


def _prepare_output(
    settings: Settings,
    args: argparse.Namespace,
) -> tuple[Path, Path, tuple[int, int]] | None:
    if args.output is None:
        return None
    return _admit_output_path(settings, args)


def _emit_or_write_payload(
    args: argparse.Namespace,
    payload: str,
    output: tuple[Path, Path, tuple[int, int]] | None,
) -> None:
    if output is None:
        _emit_daily_payload(payload)
        return
    _write_output_artifact(*output, payload)
    _emit_daily_payload(payload)


def _finding_code(finding: object) -> str:
    code = getattr(finding, "code", finding)
    return str(getattr(code, "value", code))


def _finding_codes(findings: object) -> str:
    values = [
        (
            _finding_code(finding),
            getattr(finding, "item_ordinal", None) is None,
            getattr(finding, "item_ordinal", 0) or 0,
        )
        for finding in findings
    ]
    codes = [code for code, _, _ in sorted(values)]
    return ",".join(codes) if codes else "none"


def _render_index_text(result: object) -> str:
    if result.operation == "dry_run":
        status = "DRY-RUN"
    elif result.apply_status == "applied":
        status = "APPLIED"
    else:
        status = "REFUSED"
    exit_code = 1 if result.errors or result.apply_status == "refused" else 0
    return "\n".join(
        (
            f"Daily index update: {status}",
            f"Write performed: {str(bool(result.write_performed)).lower()}",
            f"Matched reports: {result.matched_file_count}",
            f"Observed candidates: {result.observed_candidate_count}",
            f"Indexed candidates: {result.indexed_candidate_count}",
            f"Errors: {_finding_codes(result.errors)}",
            f"Warnings: {_finding_codes(result.warnings)}",
            f"Exit code: {exit_code}",
        )
    )


def command_check_daily_report(args: argparse.Namespace, settings: Settings) -> int:
    if args.candidate_root is not None and args.output is not None:
        raise _DailyReportCliArgumentError
    output = _prepare_output(settings, args)
    vault_root = (
        _admit_candidate_root(settings, args.candidate_root)
        if args.candidate_root is not None
        else settings.vault_root
    )
    result = check_daily_report(
        vault_root,
        Path(args.report),
        previous_reports=(),
    )
    payload = render_daily_report_json(result) if args.json else render_daily_report_text(result)
    _emit_or_write_payload(args, payload, output)
    return 1 if result.errors else 0


def _parse_daily_date(value: str) -> date:
    if len(value) != 10 or value != value.strip() or value[4] != "-" or value[7] != "-":
        raise _DailyReportCliArgumentError
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise _DailyReportCliArgumentError from None
    if parsed.isoformat() != value:
        raise _DailyReportCliArgumentError
    return parsed


def command_update_daily_index(args: argparse.Namespace, settings: Settings) -> int:
    if args.apply and args.output is not None:
        raise _DailyReportCliArgumentError
    output = _prepare_output(settings, args)
    result = update_daily_index(settings.vault_root, dry_run=not args.apply)
    if result.operation == "dry_run":
        payload = render_index_dry_run_json(result) if args.json else _render_index_text(result)
    else:
        payload = render_safe_json(result) if args.json else _render_index_text(result)
    _emit_or_write_payload(args, payload, output)
    return 1 if result.errors or result.apply_status == "refused" else 0


def command_trace_daily_impact(args: argparse.Namespace, settings: Settings) -> int:
    start = _parse_daily_date(args.start)
    end = _parse_daily_date(args.end)
    if start > end:
        raise _DailyReportCliArgumentError
    output = _prepare_output(settings, args)
    context = load_verified_daily_impact_context(settings.vault_root)
    result = trace_daily_impact(
        settings.vault_root,
        start,
        end,
        context=context,
        dry_run=True,
    )
    payload = (
        render_impact_trace_json(result)
        if args.json
        else render_impact_trace_markdown(result)
    )
    _emit_or_write_payload(args, payload, output)
    return 0


def _run_daily_command(args: argparse.Namespace, settings: Settings) -> int:
    if args.command == "check-daily-report":
        return command_check_daily_report(args, settings)
    if args.command == "update-daily-index":
        return command_update_daily_index(args, settings)
    if args.command == "trace-daily-impact":
        return command_trace_daily_impact(args, settings)
    raise _DailyReportCliArgumentError


def stream_chat_http(settings: Settings, body: dict[str, Any]) -> Iterable[dict[str, Any]]:
    import urllib.request

    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        settings.chat_api_url,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        for line in response:
            text = line.decode("utf-8").strip()
            if text.startswith("data:"):
                yield json.loads(text.removeprefix("data:").strip())


def command_ask(args: argparse.Namespace, settings: Settings) -> int:
    question = args.question or input("Question: ").strip()
    if not question:
        print("question must not be empty", file=sys.stderr)
        return 2
    body = {
        "profile": ProfileName(args.profile).value,
        "question": question,
        "history": [],
        "retrieval_only": bool(args.retrieval_only),
        "as_me": bool(args.as_me),
    }
    if args.response_mode is not None:
        body["response_mode"] = args.response_mode
    else:
        body["deep"] = bool(args.deep)
    failed = False
    for event in stream_chat_http(settings, body):
        kind = event.get("type")
        if kind == "token":
            print(str(event.get("text", "")), end="")
        elif kind in {"progress", "timing"}:
            continue
        elif kind == "sources":
            print(json.dumps(event, ensure_ascii=False, sort_keys=True))
        elif kind == "error":
            failed = True
            print(str(event.get("message", "error")), file=sys.stderr)
        elif kind == "done":
            print(
                json.dumps(
                    {"generated": bool(event.get("generated"))},
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
    return 2 if failed else 0


class _ReportCompletionArgumentParser(argparse.ArgumentParser):
    def parse_args(
        self,
        args: list[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> argparse.Namespace:
        values = sys.argv[1:] if args is None else args
        self._parsing_report_completion = "complete-report" in values
        self._daily_command = next(
            (value for value in values if value in _NEW_DAILY_COMMANDS),
            None,
        )
        self._daily_json_requested = "--json" in values
        parsed = super().parse_args(args, namespace)
        _validate_daily_namespace(self, parsed)
        return parsed

    def error(self, message: str) -> None:
        if getattr(self, "_daily_command", None) is not None:
            _emit_daily_parser_error(
                self,
                self._daily_command,
                getattr(self, "_daily_json_requested", False),
            )
            return
        if not (
            self.prog.endswith(" complete-report")
            or getattr(self, "_parsing_report_completion", False)
        ):
            super().error(message)
            return
        self.print_usage(sys.stderr)
        self.exit(
            2,
            f"{self.prog}: error: invalid arguments; "
            "required options: --report --rag-evidence\n",
        )


_NEW_DAILY_COMMANDS = frozenset(
    {"check-daily-report", "update-daily-index", "trace-daily-impact"}
)


def _validate_daily_namespace(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> None:
    command = getattr(args, "command", None)
    if command == "check-daily-report" and (
        args.candidate_root is not None and args.output is not None
    ):
        _emit_daily_parser_error(parser, command, getattr(args, "json", False))
    if command == "update-daily-index" and args.apply and args.output is not None:
        _emit_daily_parser_error(parser, command, getattr(args, "json", False))
    if command != "trace-daily-impact":
        return
    try:
        start = date.fromisoformat(args.start)
        end = date.fromisoformat(args.end)
    except (TypeError, ValueError):
        _emit_daily_parser_error(parser, command, getattr(args, "json", False))
    if start.isoformat() != args.start or end.isoformat() != args.end or start > end:
        _emit_daily_parser_error(parser, command, getattr(args, "json", False))


def _emit_daily_parser_error(
    parser: argparse.ArgumentParser,
    command: str,
    json_requested: bool,
) -> NoReturn:
    if json_requested:
        payload = {
            "schema_version": 1,
            "command": command,
            "error_code": "daily_report_cli_invalid_arguments",
            "exit_code": 2,
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stderr.write("daily_report_cli_invalid_arguments\n")
    parser.exit(2)


class _DailyReportArgumentParser(_ReportCompletionArgumentParser):
    def parse_known_args(
        self,
        args: list[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> tuple[argparse.Namespace, list[str]]:
        values = sys.argv[1:] if args is None else args
        self._daily_json_requested = "--json" in values
        return super().parse_known_args(args, namespace)

    def error(self, message: str) -> None:
        command = getattr(self, "_daily_command", None)
        if command is None:
            super().error(message)
            return
        _emit_daily_parser_error(
            self,
            command,
            getattr(self, "_daily_json_requested", False),
        )


class _UniqueStoreAction(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"duplicate option: {option_string}")
        setattr(namespace, self.dest, values)


class _UniqueStoreTrueAction(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        _values: str,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, False):
            parser.error(f"duplicate option: {option_string}")
        setattr(namespace, self.dest, True)


def _add_unique_value(parser: argparse.ArgumentParser, name: str, **kwargs: Any) -> None:
    parser.add_argument(name, action=_UniqueStoreAction, **kwargs)


def _add_unique_flag(parser: argparse.ArgumentParser, name: str, **kwargs: Any) -> None:
    parser.add_argument(
        name,
        action=_UniqueStoreTrueAction,
        nargs=0,
        const=True,
        default=False,
        **kwargs,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _ReportCompletionArgumentParser(
        description="Local Obsidian RAG knowledge base"
    )
    subcommands = parser.add_subparsers(
        dest="command",
        required=True,
        parser_class=_DailyReportArgumentParser,
    )

    scan = subcommands.add_parser("scan", help="scan source files without indexing")
    scan.add_argument("--source", action="append")
    scan.set_defaults(handler=command_scan)

    redact = subcommands.add_parser("redact", help="detect or redact sensitive text")
    redact.add_argument("path", nargs="*")
    redact.add_argument("--text")
    redact.add_argument("--apply", action="store_true")
    redact.add_argument("--in-place", action="store_true")
    redact.add_argument("--placeholder", default="[REDACTED]")
    redact.set_defaults(handler=command_redact)

    profile_choices = [name.value for name in ProfileName]

    status = subcommands.add_parser("status", help="show one isolated profile status")
    status.add_argument("--profile", required=True, choices=profile_choices)
    status.set_defaults(handler=command_status)

    index = subcommands.add_parser("index", help="build one isolated profile generation")
    index.add_argument("--profile", required=True, choices=profile_choices)
    index.add_argument("--source", action="append")
    index.add_argument("--rebuild", action="store_true")
    index.add_argument("--warning-limit", type=int, default=20)
    index.set_defaults(handler=command_index)

    eval_rag = subcommands.add_parser(
        "eval-rag",
        help="evaluate fixed local AI research retrieval cases",
    )
    eval_rag.add_argument("--dataset", required=True)
    eval_rag.add_argument("--mode", choices=tuple(mode.value for mode in EvalMode), default="both")
    eval_rag.add_argument("--case", action="append")
    eval_rag.add_argument("--tag", action="append")
    eval_rag.add_argument("--baseline")
    eval_rag.add_argument("--output")
    eval_rag.add_argument("--json", action="store_true")
    eval_rag.set_defaults(handler=command_eval_rag)

    check_report_parser = subcommands.add_parser(
        "check-report",
        help="validate one AI research report against trusted RAG evidence",
    )
    check_report_parser.add_argument("--report", required=True)
    check_report_parser.add_argument("--rag-evidence", required=True)
    check_report_parser.add_argument("--json", action="store_true")
    check_report_parser.set_defaults(handler=command_check_report)

    complete_report_parser = subcommands.add_parser(
        "complete-report",
        help="validate and atomically complete one AI research report",
    )
    complete_report_parser.add_argument("--report", required=True)
    complete_report_parser.add_argument("--rag-evidence", required=True)
    complete_report_parser.add_argument("--json", action="store_true")
    complete_report_parser.set_defaults(handler=command_complete_report)

    audit_followup_parser = subcommands.add_parser(
        "audit-report-followup",
        help="audit read-only followups for one completed report",
    )
    audit_followup_parser.add_argument("--report", required=True)
    audit_followup_parser.add_argument("--json", action="store_true")
    audit_followup_parser.set_defaults(handler=command_audit_report_followup)

    ask = subcommands.add_parser("ask", help="query through the local FastAPI router")
    ask.add_argument("question", nargs="?")
    ask.add_argument("--profile", required=True, choices=profile_choices)
    ask.add_argument("--top-k", type=int)
    ask.add_argument("--retrieval-only", action="store_true")
    ask.add_argument("--as-me", action="store_true")
    ask.add_argument("--deep", action="store_true")
    ask.add_argument("--response-mode", choices=("fast", "deep"))
    ask.set_defaults(handler=command_ask)

    serve = subcommands.add_parser("serve", help="start FastAPI")
    serve.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "localhost"))
    serve.add_argument("--port", type=int, default=8010)
    serve.set_defaults(handler=command_serve)

    desktop = subcommands.add_parser(
        "desktop",
        help="start the native desktop app shell",
        description="Start Personal RAG as a desktop app",
    )
    desktop.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1",))
    desktop.add_argument("--port", type=int, default=8010)
    desktop.set_defaults(handler=command_desktop)

    triage = subcommands.add_parser("triage", help="score and file notes in 00_Inbox/")
    triage.add_argument("--apply", action="store_true", help="move files; default is dry run")
    triage.set_defaults(handler=command_triage)

    draft = subcommands.add_parser("draft", help="generate weekly review draft")
    draft.add_argument("--days", type=int, default=7, help="look-back window in days (default 7)")
    draft.add_argument("--dry-run", action="store_true", help="preview only, no LLM call")
    draft.set_defaults(handler=command_draft)

    check_daily = subcommands.add_parser(
        "check-daily-report",
        help="validate one daily report",
    )
    check_daily._daily_command = "check-daily-report"
    _add_unique_value(check_daily, "--report", required=True)
    _add_unique_value(check_daily, "--candidate-root")
    _add_unique_flag(check_daily, "--json")
    _add_unique_value(check_daily, "--output")

    update_index = subcommands.add_parser(
        "update-daily-index",
        help="check or update the daily report index",
    )
    update_index._daily_command = "update-daily-index"
    _add_unique_flag(update_index, "--json")
    update_modes = update_index.add_mutually_exclusive_group()
    _add_unique_flag(update_modes, "--apply")
    _add_unique_flag(update_modes, "--dry-run")
    _add_unique_value(update_index, "--output")

    trace = subcommands.add_parser(
        "trace-daily-impact",
        help="trace daily report impact over a date range",
    )
    trace._daily_command = "trace-daily-impact"
    _add_unique_value(trace, "--start", required=True)
    _add_unique_value(trace, "--end", required=True)
    _add_unique_flag(trace, "--json")
    _add_unique_flag(trace, "--dry-run")
    _add_unique_value(trace, "--output")

    from .ai_activity_cli import configure_ai_activity_parser

    configure_ai_activity_parser(subcommands)
    return parser


def main(argv: list[str] | None = None) -> int:
    args: argparse.Namespace | None = None
    try:
        try:
            args = build_parser().parse_args(argv)
        except SystemExit as exc:
            return int(exc.code or 0)
        if args.command in _NEW_DAILY_COMMANDS:
            try:
                settings = Settings.from_env()
                return int(_run_daily_command(args, settings))
            except _DailyReportCliOutputError:
                _emit_daily_error(args, "daily_report_cli_output_failed", 1)
                return 1
            except _DailyReportCliArgumentError:
                _emit_daily_error(args, "daily_report_cli_invalid_arguments")
                return 2
            except (DailyReportQualityError, DailyIndexError, DailyTraceError) as error:
                _emit_daily_error(args, error.code)
                return 2
            except Exception:
                _emit_daily_error(args, "daily_report_cli_failed")
                return 2
        settings = Settings.from_env()
        return int(args.handler(args, settings))
    except Exception as exc:
        private_fallbacks = {
            "check-report": "report_check_failed",
            "complete-report": "report_completion_failed",
            "audit-report-followup": "report_followup_failed",
        }
        if args is not None and args.command in private_fallbacks:
            print(private_fallbacks[args.command], file=sys.stderr)
            return 2
        if args is not None and getattr(args, "command", None) == "ai-activity":
            print("ai_activity_failed", file=sys.stderr)
            return 2
        print(f"操作失败（{type(exc).__name__}）：{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
