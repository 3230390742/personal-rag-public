"""Fixed, privacy-bounded retrieval evaluation contracts."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import time
import unicodedata
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Literal

import portalocker
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from personal_rag.profile_manifest import canonical_json_bytes
from personal_rag.profile_types import ProfileName, make_path_identity
from personal_rag.response_modes import ResponseMode, ResponsePolicy, resolve_response_policy
from personal_rag.safe_capture import UnsafeSourceHandle, UnstableSource, capture_file
from personal_rag.safety import scan_sensitive
from personal_rag.source_policy import (
    AiResearchPolicy,
    UnsafeFrontmatter,
    load_bounded_frontmatter,
)
from personal_rag.strict_json import strict_json_loads

if TYPE_CHECKING:
    from collections.abc import Mapping

    from personal_rag.config import Settings
    from personal_rag.models import SearchHit
    from personal_rag.profile_runtime import ProfileUnavailable
    from personal_rag.rerank import Reranker
    from personal_rag.retrieval_service import RetrievalService

_SAFE_TOKEN = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_DATASET_VERSION = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MODEL_IDENTIFIER = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._/-]*$")
_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:[/\\]")
_REPORT_FAILURES = frozenset(
    {
        "fast_hit_rate_at_4",
        "fast_mrr_at_4",
        "deep_hit_rate_at_8",
        "deep_ndcg_at_8",
        "deep_ndcg_at_4_min_delta",
    }
)
_BASELINE_DELTA_KEYS = (
    "fast_hit_rate",
    "fast_mrr",
    "fast_ndcg",
    "fast_median_ms",
    "fast_p95_ms",
    "deep_hit_rate",
    "deep_mrr",
    "deep_ndcg",
    "deep_median_ms",
    "deep_p95_ms",
)
_SOURCE_TREE_PATHS = (
    ".gitattributes",
    "pyproject.toml",
    "uv.lock",
    "src/personal_rag",
    "evals/rag/ai_research-v1",
)
_OFFLINE_MODEL_ENVIRONMENT = ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")
_MAX_REPORT_BYTES = 10 * 1024 * 1024


class RagEvalError(RuntimeError):
    _CODES = {
        "eval_dataset_invalid",
        "eval_profile_forbidden",
        "eval_source_outside_vault",
        "eval_source_missing",
        "eval_profile_unavailable",
        "eval_profile_busy",
        "eval_policy_mismatch",
        "eval_reranker_unavailable",
        "eval_baseline_incompatible",
        "eval_evidence_invalid",
        "eval_gate_failed",
        "eval_report_write_failed",
    }

    def __init__(self, code: str) -> None:
        self.code = code if code in self._CODES else "eval_dataset_invalid"
        super().__init__(self.code)


class EvalDifficulty(StrEnum):
    DIRECT = "direct"
    PARAPHRASE = "paraphrase"
    MULTI_SOURCE = "multi_source"


class EvalRelevance(StrEnum):
    PRIMARY = "primary"
    SUPPORTING = "supporting"


class EvalMode(StrEnum):
    FAST = "fast"
    DEEP = "deep"
    BOTH = "both"


class _ClosedModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
    )


class GoldSource(_ClosedModel):
    locator: str
    relevance: EvalRelevance


class RagEvalCase(_ClosedModel):
    case_id: str
    question: str
    difficulty: EvalDifficulty
    tags: tuple[str, ...]
    relevant_sources: tuple[GoldSource, ...]


class EvalCutoffs(_ClosedModel):
    fast: int = Field(ge=1)
    deep: int = Field(ge=1)
    comparison: int = Field(ge=1)


class EvalThresholds(_ClosedModel):
    fast_hit_rate_at_4: float = Field(ge=0.0, le=1.0)
    fast_mrr_at_4: float = Field(ge=0.0, le=1.0)
    deep_hit_rate_at_8: float = Field(ge=0.0, le=1.0)
    deep_ndcg_at_8: float = Field(ge=0.0, le=1.0)
    deep_ndcg_at_4_min_delta: float = Field(ge=-1.0, le=1.0)


class GateConfig(_ClosedModel):
    schema_version: Literal[1]
    dataset_version: str
    profile: str
    cutoffs: EvalCutoffs
    thresholds: EvalThresholds


class RagEvalDataset(_ClosedModel):
    cases: tuple[RagEvalCase, ...]
    gate: GateConfig
    cases_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    gate_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class RankedDocument(_ClosedModel):
    locator: str


class CaseMetrics(_ClosedModel):
    case_id: str
    cutoff: int = Field(ge=1)
    hit: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    mrr: float = Field(ge=0.0, le=1.0)
    ndcg: float = Field(ge=0.0, le=1.0)
    missing_gold_locators: tuple[str, ...]
    ranked_locators: tuple[str, ...]


class ModeMetrics(_ClosedModel):
    cutoff: int = Field(ge=1)
    hit_rate: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    mrr: float = Field(ge=0.0, le=1.0)
    ndcg: float = Field(ge=0.0, le=1.0)
    common_ndcg: float = Field(ge=0.0, le=1.0)
    median_ms: float = Field(ge=0.0)
    p95_ms: int = Field(ge=0)
    per_case: dict[str, CaseMetrics]

    @model_validator(mode="after")
    def _case_keys_match(self) -> ModeMetrics:
        if any(key != value.case_id for key, value in self.per_case.items()):
            raise ValueError("per-case metrics must be keyed by case id")
        return self


class GateResult(_ClosedModel):
    evaluated: bool
    passed: bool | None
    failures: tuple[str, ...]


class ReportPolicy(_ClosedModel):
    top_k: int = Field(ge=1)
    candidate_k: int = Field(ge=1)
    use_reranker: bool


class ReportContext(_ClosedModel):
    created_at: datetime
    git_commit: str
    source_tree_sha256: str
    dataset_version: str
    cases_sha256: str
    gate_sha256: str
    evaluated_case_count: int = Field(ge=1)
    profile: str
    index_generation: str
    embedding_model: str
    embedding_revision: str
    reranker_model: str
    reranker_revision: str
    fast_policy: ReportPolicy | None
    deep_policy: ReportPolicy | None
    fast_metrics: ModeMetrics | None
    deep_metrics: ModeMetrics | None
    fast_vector_ms: tuple[int, ...]
    deep_vector_ms: tuple[int, ...]
    deep_rerank_ms: tuple[int, ...]
    reranker_warmup_ms: int | None = Field(ge=0)
    fast_cache_hits: int = Field(ge=0)
    deep_cache_hits: int = Field(ge=0)
    deep_rerank_applied: bool
    common_cutoff: int = Field(ge=1)
    gate: GateResult


class EvalRequest(_ClosedModel):
    dataset_root: Path
    mode: EvalMode = EvalMode.BOTH
    case_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    baseline: Path | None = None
    output: Path | None = None
    json_output: bool = False


class EvalExecution(_ClosedModel):
    report_path: Path
    payload: dict[str, object]
    exit_code: int = Field(ge=0, le=2)


class TrustedRagEvalReport(_ClosedModel):
    payload: dict[str, object]
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class _ModeRun:
    policy: ResponsePolicy
    metrics: ModeMetrics
    vector_ms: tuple[int, ...]
    rerank_ms: tuple[int, ...]
    cache_hits: int
    rerank_applied: bool


@dataclass(frozen=True, slots=True)
class _TrustedDatasetContract:
    dataset_version: str
    case_count: int
    difficulty_counts: tuple[int, int, int]
    cutoffs: tuple[int, int, int]


_TRUSTED_DATASETS: dict[tuple[str, str], _TrustedDatasetContract] = {
    (
        "f83a77ca757b92143af05192c11d7cb56b3621efc988344229d965631404f248",
        "182549747aa9a92ce665adb7a1ea1b917e85a25efd5867de1443f7e6cd944391",
    ): _TrustedDatasetContract(
        dataset_version="ai_research-v1",
        case_count=20,
        difficulty_counts=(7, 7, 6),
        cutoffs=(4, 8, 4),
    ),
    (
        "8a8d177b1f068ddf7263d305d63ede1591db9f731a4c1442e171b0d21bee68dd",
        "c8aafa9166cb9a5cd116266fafe4a6fa12ee92efdd1c3477eeab2f17ab94a019",
    ): _TrustedDatasetContract(
        dataset_version="ai_research-v2",
        case_count=20,
        difficulty_counts=(7, 7, 6),
        cutoffs=(4, 8, 4),
    ),
}


def load_rag_eval_dataset(
    root: Path,
    *,
    vault_root: Path,
    policy: AiResearchPolicy | None = None,
) -> RagEvalDataset:
    """Load and admit an immutable evaluation dataset without opening a runtime."""

    dataset_root = Path(os.path.abspath(root))
    if not _is_plain_directory(dataset_root):
        raise RagEvalError("eval_dataset_invalid")

    try:
        cases_capture = capture_file(
            dataset_root / "cases.jsonl", expected_root=dataset_root
        )
        gate_capture = capture_file(dataset_root / "gate.json", expected_root=dataset_root)
        cases = _parse_cases(cases_capture.raw)
        gate = _parse_gate(gate_capture.raw)
    except RagEvalError:
        raise
    except (OSError, UnicodeError, ValueError, ValidationError, UnsafeSourceHandle):
        raise RagEvalError("eval_dataset_invalid") from None

    if gate.profile != "ai_research":
        raise RagEvalError("eval_profile_forbidden")
    if not _DATASET_VERSION.fullmatch(gate.dataset_version):
        raise RagEvalError("eval_dataset_invalid")

    active_policy = policy or AiResearchPolicy()
    _validate_cases(cases)
    for case in cases:
        for source in case.relevant_sources:
            _admit_source(
                locator=source.locator,
                vault_root=vault_root,
                policy=active_policy,
            )

    return RagEvalDataset(
        cases=cases,
        gate=gate,
        cases_sha256=hashlib.sha256(cases_capture.raw).hexdigest(),
        gate_sha256=hashlib.sha256(gate_capture.raw).hexdigest(),
    )


def rank_documents(hits: Sequence[SearchHit]) -> tuple[RankedDocument, ...]:
    """Collapse chunk hits into first-seen document ranks."""

    ranked: list[RankedDocument] = []
    identities: set[str] = set()
    for hit in hits:
        if "relative_path" in hit.metadata:
            locator = hit.metadata["relative_path"]
            if not isinstance(locator, str) or not locator:
                raise ValueError("relative path metadata must be a nonempty string")
        else:
            locator = hit.source_path.as_posix()
        identity = _source_identity(locator)
        if identity in identities:
            continue
        identities.add(identity)
        ranked.append(RankedDocument(locator=locator))
    return tuple(ranked)


def score_case(
    case: RagEvalCase,
    ranked: Sequence[RankedDocument],
    *,
    cutoff: int,
) -> CaseMetrics:
    """Score one case at a document-level cutoff."""

    if cutoff < 1:
        raise ValueError("cutoff must be positive")
    gold: dict[str, tuple[str, int]] = {}
    for source in case.relevant_sources:
        relevance = 2 if source.relevance is EvalRelevance.PRIMARY else 1
        gold[_source_identity(source.locator)] = (source.locator, relevance)

    selected = tuple(ranked[:cutoff])
    seen_ranked: set[str] = set()
    ranked_locators: list[str] = []
    relevances: list[int] = []
    hit_identities: set[str] = set()
    first_relevant_rank: int | None = None
    for document in selected:
        identity = _source_identity(document.locator)
        if identity in seen_ranked:
            continue
        seen_ranked.add(identity)
        ranked_locators.append(document.locator)
        relevance = gold.get(identity, ("", 0))[1]
        relevances.append(relevance)
        if relevance:
            hit_identities.add(identity)
            if first_relevant_rank is None:
                first_relevant_rank = len(ranked_locators)

    ideal = sorted((value[1] for value in gold.values()), reverse=True)[:cutoff]
    ideal_dcg = _dcg(ideal)
    missing = tuple(
        locator
        for identity, (locator, _relevance) in gold.items()
        if identity not in hit_identities
    )
    return CaseMetrics(
        case_id=case.case_id,
        cutoff=cutoff,
        hit=1.0 if hit_identities else 0.0,
        recall=len(hit_identities) / len(gold),
        mrr=0.0 if first_relevant_rank is None else 1.0 / first_relevant_rank,
        ndcg=0.0 if ideal_dcg == 0.0 else _dcg(relevances) / ideal_dcg,
        missing_gold_locators=missing,
        ranked_locators=tuple(ranked_locators),
    )


def aggregate_metrics(
    results: Sequence[CaseMetrics],
    *,
    latencies: Sequence[int],
) -> ModeMetrics:
    """Create macro metrics and latency summaries for one retrieval mode."""

    if not results or len(results) != len(latencies):
        raise ValueError("case metrics and latency values are required")
    if any(value < 0 for value in latencies):
        raise ValueError("latency values must be nonnegative")
    cutoffs = {result.cutoff for result in results}
    if len(cutoffs) != 1:
        raise ValueError("case metric cutoffs must match")
    per_case = {result.case_id: result for result in results}
    if len(per_case) != len(results):
        raise ValueError("case metric ids must be unique")

    count = len(results)
    ndcg = sum(result.ndcg for result in results) / count
    return ModeMetrics(
        cutoff=next(iter(cutoffs)),
        hit_rate=sum(result.hit for result in results) / count,
        recall=sum(result.recall for result in results) / count,
        mrr=sum(result.mrr for result in results) / count,
        ndcg=ndcg,
        common_ndcg=ndcg,
        median_ms=float(statistics.median(latencies)),
        p95_ms=_nearest_rank_percentile(latencies, 0.95),
        per_case=per_case,
    )


def evaluate_quality_gate(
    dataset: RagEvalDataset,
    *,
    fast: ModeMetrics | None,
    deep: ModeMetrics | None,
    diagnostic: bool,
) -> GateResult:
    """Evaluate only the closed versioned quality checks."""

    if diagnostic:
        return GateResult(evaluated=False, passed=None, failures=())
    if fast is None or deep is None:
        raise ValueError("a full quality gate requires both modes")
    if fast.cutoff != dataset.gate.cutoffs.fast or deep.cutoff != dataset.gate.cutoffs.deep:
        raise ValueError("mode cutoffs do not match the quality gate")

    thresholds = dataset.gate.thresholds
    checks = {
        "fast_hit_rate_at_4": _at_least(
            fast.hit_rate, thresholds.fast_hit_rate_at_4
        ),
        "fast_mrr_at_4": _at_least(fast.mrr, thresholds.fast_mrr_at_4),
        "deep_hit_rate_at_8": _at_least(
            deep.hit_rate, thresholds.deep_hit_rate_at_8
        ),
        "deep_ndcg_at_8": _at_least(deep.ndcg, thresholds.deep_ndcg_at_8),
        "deep_ndcg_at_4_min_delta": _at_least(
            deep.common_ndcg - fast.common_ndcg,
            thresholds.deep_ndcg_at_4_min_delta,
        ),
    }
    failures = tuple(sorted(key for key, passed in checks.items() if not passed))
    return GateResult(evaluated=True, passed=not failures, failures=failures)


def build_report_payload(
    context: ReportContext,
    *,
    baseline_deltas: Mapping[str, float] | None = None,
    baseline_identity: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Build the only persisted retrieval-evaluation report schema."""

    try:
        _validate_report_context(context)
        normalized_deltas = _baseline_deltas(baseline_deltas)
        normalized_baseline_identity = _baseline_identity(baseline_identity)
        fast = _mode_payload(
            policy=context.fast_policy,
            metrics=context.fast_metrics,
            vector_ms=context.fast_vector_ms,
            rerank_ms=(),
            cache_hits=context.fast_cache_hits,
            rerank_applied=False,
        )
        deep = _mode_payload(
            policy=context.deep_policy,
            metrics=context.deep_metrics,
            vector_ms=context.deep_vector_ms,
            rerank_ms=context.deep_rerank_ms,
            cache_hits=context.deep_cache_hits,
            rerank_applied=context.deep_rerank_applied,
        )
        common_delta = (
            None
            if context.fast_metrics is None or context.deep_metrics is None
            else context.deep_metrics.common_ndcg - context.fast_metrics.common_ndcg
        )
        payload: dict[str, object] = {
            "schema_version": 1,
            "evaluator_version": "1.0",
            "created_at": context.created_at.astimezone(UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "git_commit": context.git_commit,
            "dataset": {
                "version": context.dataset_version,
                "cases_sha256": context.cases_sha256,
                "gate_sha256": context.gate_sha256,
                "evaluated_case_count": context.evaluated_case_count,
            },
            "runtime": {
                "profile": context.profile,
                "source_tree_sha256": context.source_tree_sha256,
                "index_generation": context.index_generation,
                "embedding": {
                    "model": context.embedding_model,
                    "revision": context.embedding_revision,
                },
                "reranker": {
                    "model": context.reranker_model,
                    "revision": context.reranker_revision,
                    "warmup_ms": context.reranker_warmup_ms,
                },
                "query_expansion_evaluated": False,
            },
            "modes": {"fast": fast, "deep": deep},
            "comparison": {
                "common_cutoff": context.common_cutoff,
                "deep_ndcg_minus_fast": common_delta,
                "baseline_deltas": normalized_deltas,
                "baseline_identity": normalized_baseline_identity,
            },
            "gate": {
                "evaluated": context.gate.evaluated,
                "passed": context.gate.passed,
                "failures": list(context.gate.failures),
            },
        }
        _validate_report_payload(payload)
        return payload
    except RagEvalError:
        raise
    except Exception:
        raise RagEvalError("eval_report_write_failed") from None


def write_rag_eval_report(path: Path, payload: Mapping[str, object]) -> Path:
    """Atomically publish one validated canonical report."""

    target = Path(os.path.abspath(path))
    temporary: Path | None = None
    try:
        _validate_report_payload(payload)
        raw = canonical_json_bytes(payload)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        descriptor = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            raise
        os.replace(temporary, target)
        temporary = None
        return path
    except RagEvalError:
        raise
    except Exception:
        raise RagEvalError("eval_report_write_failed") from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def load_compatible_baseline(
    path: Path,
    *,
    cases_sha256: str,
    gate_sha256: str,
) -> Mapping[str, object]:
    """Load a report only when its immutable dataset identity matches."""

    try:
        parsed, _raw = _capture_rag_eval_report(path)
        dataset = parsed["dataset"]
        if (
            parsed["schema_version"] != 1
            or dataset["cases_sha256"] != cases_sha256
            or dataset["gate_sha256"] != gate_sha256
        ):
            raise ValueError("baseline identity mismatch")
        modes = parsed["modes"]
        gate = parsed["gate"]
        if (
            gate["evaluated"] is not True
            or modes["fast"] is None
            or modes["deep"] is None
        ):
            raise ValueError("baseline must contain a complete quality gate")
        contract = _TRUSTED_DATASETS.get((cases_sha256, gate_sha256))
        if contract is not None and dataset["evaluated_case_count"] != contract.case_count:
            raise ValueError("baseline case count does not match the trusted dataset")
        if contract is not None:
            _validate_trusted_baseline(parsed, contract)
        return parsed
    except Exception:
        raise RagEvalError("eval_baseline_incompatible") from None


def _capture_rag_eval_report(path: Path) -> tuple[dict[str, object], bytes]:
    source = Path(os.path.abspath(path))
    captured = capture_file(source, expected_root=source.parent)
    if len(captured.raw) > _MAX_REPORT_BYTES:
        raise ValueError("report exceeds size limit")
    parsed = strict_json_loads(captured.raw.decode("utf-8"))
    _validate_report_payload(parsed)
    return parsed, captured.raw


def load_trusted_rag_eval_report(path: Path) -> TrustedRagEvalReport:
    """Load one complete, passed report for the registered fixed dataset."""

    try:
        payload, raw = _capture_rag_eval_report(path)
        dataset = payload["dataset"]
        cases_sha256 = dataset["cases_sha256"]
        gate_sha256 = dataset["gate_sha256"]
        contract = _TRUSTED_DATASETS.get((cases_sha256, gate_sha256))
        if (
            contract is None
            or dataset["version"] != contract.dataset_version
            or dataset["evaluated_case_count"] != contract.case_count
        ):
            raise ValueError("report dataset is not trusted")
        modes = payload["modes"]
        gate = payload["gate"]
        if (
            modes["fast"] is None
            or modes["deep"] is None
            or gate != {"evaluated": True, "passed": True, "failures": []}
        ):
            raise ValueError("report is not a passed Both gate")
        _validate_trusted_baseline(payload, contract)
        return TrustedRagEvalReport(
            payload=payload,
            sha256=hashlib.sha256(raw).hexdigest(),
        )
    except Exception:
        raise RagEvalError("eval_evidence_invalid") from None


def compare_baseline(
    current: Mapping[str, object],
    baseline: Mapping[str, object],
) -> Mapping[str, float]:
    """Compare only aggregate quality and latency numbers."""

    try:
        _validate_report_payload(current)
        _validate_report_payload(baseline)
        deltas: dict[str, float] = {}
        for mode in ("fast", "deep"):
            current_metrics = current["modes"][mode]["metrics"]
            baseline_metrics = baseline["modes"][mode]["metrics"]
            for metric in ("hit_rate", "mrr", "ndcg", "median_ms", "p95_ms"):
                key = f"{mode}_{metric}"
                deltas[key] = float(current_metrics[metric]) - float(
                    baseline_metrics[metric]
                )
        return deltas
    except Exception:
        raise RagEvalError("eval_baseline_incompatible") from None


def default_report_path(
    settings: Settings,
    dataset_version: str,
    *,
    now: datetime | None = None,
) -> Path:
    """Return the ignored audit path for one UTC evaluation run."""

    if not _DATASET_VERSION.fullmatch(dataset_version):
        raise RagEvalError("eval_dataset_invalid")
    created = now or datetime.now(UTC)
    if created.tzinfo is None:
        raise RagEvalError("eval_report_write_failed")
    stamp = created.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return settings.data_dir / "audit" / "rag-eval" / f"{dataset_version}-{stamp}.json"


def create_profile_runtime(settings: Settings, *, local_files_only: bool) -> object:
    from personal_rag.runtime import create_profile_runtime as implementation

    return implementation(settings, local_files_only=local_files_only)


def load_reranker(settings: Settings, *, local_files_only: bool) -> Reranker | None:
    from personal_rag.rerank import load_reranker as implementation

    return implementation(settings, local_files_only=local_files_only)


def RetrievalService(*args: object, **kwargs: object) -> object:
    from personal_rag.retrieval_service import RetrievalService as implementation

    return implementation(*args, **kwargs)


def _create_eval_runtime(settings: Settings) -> object:

    return create_profile_runtime(settings, local_files_only=True)


def _load_eval_reranker(settings: Settings) -> Reranker | None:
    return load_reranker(settings, local_files_only=True)


def run_rag_evaluation(
    settings: Settings,
    request: EvalRequest,
    *,
    runtime_factory: Callable[[Settings], object] = _create_eval_runtime,
    reranker_factory: Callable[[Settings], Reranker | None] = _load_eval_reranker,
    clock: Callable[[], float] = time.perf_counter,
) -> EvalExecution:
    """Run a local, retrieval-only evaluation against one immutable generation."""

    from personal_rag.profile_runtime import ProfileUnavailable

    dataset = load_rag_eval_dataset(
        request.dataset_root,
        vault_root=settings.vault_root,
    )
    cases = _select_cases(dataset.cases, request.case_ids, request.tags)
    diagnostic = (
        request.mode is not EvalMode.BOTH or bool(request.case_ids) or bool(request.tags)
    )
    if diagnostic and request.baseline is not None:
        raise RagEvalError("eval_baseline_incompatible")
    if not diagnostic:
        _require_trusted_dataset(dataset)
        git_commit, source_tree_sha256 = _git_source_identity()
    else:
        git_commit, source_tree_sha256 = _git_source_identity(require_clean=False)
    baseline = (
        None
        if request.baseline is None
        else load_compatible_baseline(
            request.baseline,
            cases_sha256=dataset.cases_sha256,
            gate_sha256=dataset.gate_sha256,
        )
    )
    run_fast = request.mode in {EvalMode.FAST, EvalMode.BOTH}
    run_deep = request.mode in {EvalMode.DEEP, EvalMode.BOTH}
    fast_policy = _resolve_eval_policy(settings, ResponseMode.FAST) if run_fast else None
    deep_policy = _resolve_eval_policy(settings, ResponseMode.DEEP) if run_deep else None
    if fast_policy is not None and fast_policy.top_k != dataset.gate.cutoffs.fast:
        raise RagEvalError("eval_policy_mismatch")
    if deep_policy is not None and deep_policy.top_k != dataset.gate.cutoffs.deep:
        raise RagEvalError("eval_policy_mismatch")
    if deep_policy is not None and not deep_policy.use_reranker:
        raise RagEvalError("eval_reranker_unavailable")

    runtime: object | None = None
    services: list[RetrievalService] = []
    unowned_reranker: Reranker | None = None
    fast_run: _ModeRun | None = None
    deep_run: _ModeRun | None = None
    generation = ""
    reranker_warmup_ms: int | None = None
    previous_model_environment = _force_offline_model_environment()
    try:
        try:
            runtime = runtime_factory(settings)
        except ProfileUnavailable as error:
            raise RagEvalError(
                "eval_profile_busy" if _has_lock_cause(error) else "eval_profile_unavailable"
            ) from None
        except Exception:
            raise RagEvalError("eval_profile_unavailable") from None
        try:
            with runtime.acquire(ProfileName.AI_RESEARCH) as runtime_lease:  # type: ignore[attr-defined]
                generation = str(runtime_lease.generation)
                runtime_lease.store.query("知识库预热", top_k=1)
                if fast_policy is not None:
                    fast_service = RetrievalService(reranker=None, clock=clock)
                    services.append(fast_service)
                    fast_run = _run_mode(
                        service=fast_service,
                        runtime_lease=runtime_lease,
                        cases=cases,
                        policy=fast_policy,
                        common_cutoff=dataset.gate.cutoffs.comparison,
                        require_rerank=False,
                    )
                if deep_policy is not None:
                    try:
                        unowned_reranker = reranker_factory(settings)
                    except Exception:
                        raise RagEvalError("eval_reranker_unavailable") from None
                    if unowned_reranker is None:
                        raise RagEvalError("eval_reranker_unavailable")
                    warmup_started = clock()
                    try:
                        warmed = unowned_reranker.prewarm()
                    except Exception:
                        raise RagEvalError("eval_reranker_unavailable") from None
                    if not warmed:
                        raise RagEvalError("eval_reranker_unavailable")
                    reranker_warmup_ms = _elapsed_ms(warmup_started, clock())
                    deep_service = RetrievalService(
                        reranker=unowned_reranker,
                        clock=clock,
                    )
                    services.append(deep_service)
                    unowned_reranker = None
                    deep_run = _run_mode(
                        service=deep_service,
                        runtime_lease=runtime_lease,
                        cases=cases,
                        policy=deep_policy,
                        common_cutoff=dataset.gate.cutoffs.comparison,
                        require_rerank=True,
                    )
        except ProfileUnavailable as error:
            raise RagEvalError(
                "eval_profile_busy" if _has_lock_cause(error) else "eval_profile_unavailable"
            ) from None
        except RagEvalError:
            raise
        except Exception:
            raise RagEvalError("eval_profile_unavailable") from None
    finally:
        for service in reversed(services):
            try:
                service.close()
            except Exception:
                pass
        if unowned_reranker is not None:
            _close_reranker(unowned_reranker)
        if runtime is not None:
            try:
                runtime.close()  # type: ignore[attr-defined]
            except Exception:
                pass
        _restore_model_environment(previous_model_environment)

    gate = evaluate_quality_gate(
        dataset,
        fast=None if fast_run is None else fast_run.metrics,
        deep=None if deep_run is None else deep_run.metrics,
        diagnostic=diagnostic,
    )
    context = ReportContext(
        created_at=datetime.now(UTC),
        git_commit=git_commit,
        source_tree_sha256=source_tree_sha256,
        dataset_version=dataset.gate.dataset_version,
        cases_sha256=dataset.cases_sha256,
        gate_sha256=dataset.gate_sha256,
        evaluated_case_count=len(cases),
        profile="ai_research",
        index_generation=generation,
        embedding_model=settings.embedding_model,
        embedding_revision=settings.embedding_revision or "default",
        reranker_model=settings.rerank_model,
        reranker_revision=settings.rerank_revision or "default",
        fast_policy=None if fast_run is None else _report_policy(fast_run.policy),
        deep_policy=None if deep_run is None else _report_policy(deep_run.policy),
        fast_metrics=None if fast_run is None else fast_run.metrics,
        deep_metrics=None if deep_run is None else deep_run.metrics,
        fast_vector_ms=() if fast_run is None else fast_run.vector_ms,
        deep_vector_ms=() if deep_run is None else deep_run.vector_ms,
        deep_rerank_ms=() if deep_run is None else deep_run.rerank_ms,
        reranker_warmup_ms=reranker_warmup_ms,
        fast_cache_hits=0 if fast_run is None else fast_run.cache_hits,
        deep_cache_hits=0 if deep_run is None else deep_run.cache_hits,
        deep_rerank_applied=False if deep_run is None else deep_run.rerank_applied,
        common_cutoff=dataset.gate.cutoffs.comparison,
        gate=gate,
    )
    payload = build_report_payload(context)
    if baseline is not None:
        payload = build_report_payload(
            context,
            baseline_deltas=compare_baseline(payload, baseline),
            baseline_identity=_report_identity(baseline),
        )
    report_path = request.output or default_report_path(
        settings, dataset.gate.dataset_version
    )
    write_rag_eval_report(report_path, payload)
    return EvalExecution(
        report_path=report_path,
        payload=payload,
        exit_code=1 if gate.evaluated and gate.passed is False else 0,
    )


def render_json(execution: EvalExecution) -> str:
    """Render one machine-readable object without the filesystem report path."""

    return json.dumps(
        {"exit_code": execution.exit_code, "report": execution.payload},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def render_text(execution: EvalExecution) -> str:
    """Render aggregate metrics and closed gate state for a human terminal."""

    report = execution.payload
    dataset = report["dataset"]
    lines = [
        "RAG retrieval evaluation",
        f"Dataset: {dataset['version']} ({dataset['evaluated_case_count']} cases)",
        "Mode       Hit      MRR      nDCG     Median(ms)  P95(ms)",
    ]
    for mode in ("fast", "deep"):
        value = report["modes"][mode]
        if value is None:
            continue
        metrics = value["metrics"]
        lines.append(
            f"{mode.title():<10} {metrics['hit_rate']:.3f}    {metrics['mrr']:.3f}    "
            f"{metrics['ndcg']:.3f}    {metrics['median_ms']:>10.1f}  {metrics['p95_ms']:>7}"
        )
    comparison = report["comparison"]
    baseline_identity = comparison.get("baseline_identity")
    if baseline_identity is not None:
        lines.extend(
            [
                f"Baseline commit: {baseline_identity['git_commit']}",
                f"Baseline source tree: {baseline_identity['source_tree_sha256']}",
                f"Baseline generation: {baseline_identity['index_generation']}",
                "Baseline embedding: "
                f"{baseline_identity['embedding']['model']}@"
                f"{baseline_identity['embedding']['revision']}",
                "Baseline reranker: "
                f"{baseline_identity['reranker']['model']}@"
                f"{baseline_identity['reranker']['revision']}",
            ]
        )
    if comparison["baseline_deltas"] is not None:
        lines.append("Baseline deltas (current - baseline):")
        for key, value in comparison["baseline_deltas"].items():
            lines.append(f"  {key}: {value:+.3f}")
    gate = report["gate"]
    if not gate["evaluated"]:
        lines.append("Gate: DIAGNOSTIC (not evaluated)")
    elif gate["passed"]:
        lines.append("Gate: PASS")
    else:
        lines.append("Gate: FAIL")
        lines.extend(f"  failed: {failure}" for failure in gate["failures"])
    return "\n".join(lines)


def _select_cases(
    cases: Sequence[RagEvalCase],
    case_ids: Sequence[str],
    tags: Sequence[str],
) -> tuple[RagEvalCase, ...]:
    known_ids = {case.case_id for case in cases}
    known_tags = {tag for case in cases for tag in case.tags}
    if (
        len(set(case_ids)) != len(case_ids)
        or len(set(tags)) != len(tags)
        or any(not _SAFE_TOKEN.fullmatch(value) for value in (*case_ids, *tags))
        or any(value not in known_ids for value in case_ids)
        or any(value not in known_tags for value in tags)
    ):
        raise RagEvalError("eval_dataset_invalid")
    requested_ids = set(case_ids)
    requested_tags = set(tags)
    selected = tuple(
        case
        for case in cases
        if (not requested_ids or case.case_id in requested_ids)
        and (not requested_tags or bool(requested_tags.intersection(case.tags)))
    )
    if not selected:
        raise RagEvalError("eval_dataset_invalid")
    return selected


def _resolve_eval_policy(settings: Settings, mode: ResponseMode) -> ResponsePolicy:
    return resolve_response_policy(
        profile=ProfileName.AI_RESEARCH,
        response_mode=mode,
        legacy_deep=False,
        legacy_expand_query=False,
        auto_reasoner=settings.auto_reasoner,
        looks_hard=False,
        use_local=False,
        fast_top_k=settings.fast_top_k,
        top_k=settings.retrieval_top_k,
        rerank_enabled=settings.rerank_enabled,
        candidate_k=settings.rerank_candidate_k,
    )


def _run_mode(
    *,
    service: RetrievalService,
    runtime_lease: object,
    cases: Sequence[RagEvalCase],
    policy: ResponsePolicy,
    common_cutoff: int,
    require_rerank: bool,
) -> _ModeRun:
    native_results: list[CaseMetrics] = []
    common_results: list[CaseMetrics] = []
    vector_ms: list[int] = []
    rerank_ms: list[int] = []
    cache_hits = 0
    rerank_applied = True if require_rerank else False
    with service.acquire() as retrieval:
        for case in cases:
            result = retrieval.search(
                runtime_lease,
                ProfileName.AI_RESEARCH,
                case.question,
                policy,
            )
            if result.cache_hit:
                cache_hits += 1
                raise RagEvalError("eval_policy_mismatch")
            if require_rerank and (
                not result.rerank_applied or result.fallback_code is not None
            ):
                raise RagEvalError("eval_reranker_unavailable")
            ranked = rank_documents(result.hits)
            native_results.append(score_case(case, ranked, cutoff=policy.top_k))
            common_results.append(score_case(case, ranked, cutoff=common_cutoff))
            vector_ms.append(result.vector_search_ms)
            rerank_ms.append(result.rerank_ms)
    metrics = aggregate_metrics(
        native_results,
        latencies=tuple(
            vector + rerank for vector, rerank in zip(vector_ms, rerank_ms, strict=True)
        ),
    )
    metrics = metrics.model_copy(
        update={
            "common_ndcg": sum(result.ndcg for result in common_results)
            / len(common_results)
        }
    )
    return _ModeRun(
        policy=policy,
        metrics=metrics,
        vector_ms=tuple(vector_ms),
        rerank_ms=tuple(rerank_ms),
        cache_hits=cache_hits,
        rerank_applied=rerank_applied,
    )


def _report_policy(policy: ResponsePolicy) -> ReportPolicy:
    return ReportPolicy(
        top_k=policy.top_k,
        candidate_k=policy.candidate_k,
        use_reranker=policy.use_reranker,
    )


def _elapsed_ms(started: float, ended: float) -> int:
    return max(0, round((ended - started) * 1000))


def _has_lock_cause(error: ProfileUnavailable) -> bool:
    current: BaseException | None = error.__cause__
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, portalocker.exceptions.LockException):
            return True
        current = current.__cause__
    return False


def _close_reranker(reranker: Reranker) -> None:
    close = getattr(reranker, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _force_offline_model_environment() -> dict[str, str | None]:
    previous = {name: os.environ.get(name) for name in _OFFLINE_MODEL_ENVIRONMENT}
    for name in _OFFLINE_MODEL_ENVIRONMENT:
        os.environ[name] = "1"
    return previous


def _restore_model_environment(previous: Mapping[str, str | None]) -> None:
    for name in _OFFLINE_MODEL_ENVIRONMENT:
        value = previous[name]
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def _git_source_identity(*, require_clean: bool = True) -> tuple[str, str]:
    repository = Path(__file__).resolve().parents[2]
    try:
        before_commit = _run_git(repository, "rev-parse", "HEAD").decode(
            "ascii"
        ).strip()
        if not _HEX40.fullmatch(before_commit):
            raise ValueError("invalid Git commit")
        if require_clean and _source_tree_status(repository):
            raise ValueError("evaluation source tree is dirty")

        listed = _run_git(
            repository,
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            *_SOURCE_TREE_PATHS,
        )
        relative_paths = sorted(
            item.decode("utf-8") for item in listed.split(b"\0") if item
        )
        if not relative_paths:
            raise ValueError("evaluation source tree is empty")

        digest = hashlib.sha256(b"rag-eval-source-tree-v1\0")
        for relative in relative_paths:
            normalized = Path(relative).as_posix()
            raw_path = normalized.encode("utf-8")
            captured = capture_file(repository / Path(relative), expected_root=repository)
            digest.update(len(raw_path).to_bytes(8, "big"))
            digest.update(raw_path)
            digest.update(len(captured.raw).to_bytes(8, "big"))
            digest.update(captured.raw)

        after_commit = _run_git(repository, "rev-parse", "HEAD").decode("ascii").strip()
        if after_commit != before_commit:
            raise ValueError("Git commit changed during source capture")
        if require_clean and _source_tree_status(repository):
            raise ValueError("evaluation source tree changed during source capture")
        return before_commit, digest.hexdigest()
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
        raise RagEvalError("eval_report_write_failed") from None


def _run_git(repository: Path, *arguments: str) -> bytes:
    result = subprocess.run(
        ["git", *arguments],
        cwd=repository,
        capture_output=True,
        check=False,
        timeout=10,
    )
    if result.returncode != 0:
        raise RagEvalError("eval_report_write_failed")
    return result.stdout


def _source_tree_status(repository: Path) -> bytes:
    return _run_git(
        repository,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--",
        *_SOURCE_TREE_PATHS,
    )


def require_trusted_rag_eval_dataset(dataset: RagEvalDataset) -> None:
    """Admit one loaded dataset against the immutable built-in registry."""

    _require_trusted_dataset(dataset)


def _require_trusted_dataset(dataset: RagEvalDataset) -> None:
    contract = _TRUSTED_DATASETS.get(
        (dataset.cases_sha256, dataset.gate_sha256)
    )
    difficulty_counts = tuple(
        sum(case.difficulty is difficulty for case in dataset.cases)
        for difficulty in EvalDifficulty
    )
    cutoffs = (
        dataset.gate.cutoffs.fast,
        dataset.gate.cutoffs.deep,
        dataset.gate.cutoffs.comparison,
    )
    if (
        contract is None
        or dataset.gate.dataset_version != contract.dataset_version
        or len(dataset.cases) != contract.case_count
        or difficulty_counts != contract.difficulty_counts
        or cutoffs != contract.cutoffs
    ):
        raise RagEvalError("eval_dataset_invalid")


def _dcg(relevances: Sequence[int]) -> float:
    return sum(
        ((2**relevance) - 1) / math.log2(rank + 2)
        for rank, relevance in enumerate(relevances)
    )


def _nearest_rank_percentile(values: Sequence[int], percentile: float) -> int:
    if not values:
        raise ValueError("latency values are required")
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return ordered[index]


def _at_least(value: float, threshold: float) -> bool:
    return value > threshold or math.isclose(value, threshold, rel_tol=0.0, abs_tol=1e-12)


def _validate_report_context(context: ReportContext) -> None:
    if context.created_at.tzinfo is None:
        raise ValueError("report timestamp must be timezone-aware")
    if not _HEX40.fullmatch(context.git_commit):
        raise ValueError("invalid git commit")
    if not _HEX64.fullmatch(context.source_tree_sha256):
        raise ValueError("invalid source tree hash")
    if not _DATASET_VERSION.fullmatch(context.dataset_version):
        raise ValueError("invalid dataset version")
    if not _HEX64.fullmatch(context.cases_sha256) or not _HEX64.fullmatch(
        context.gate_sha256
    ):
        raise ValueError("invalid dataset hash")
    if context.profile != "ai_research":
        raise ValueError("invalid report profile")
    for value in (
        context.index_generation,
        context.embedding_model,
        context.embedding_revision,
        context.reranker_model,
        context.reranker_revision,
    ):
        _validate_model_identifier(value)
    if any(value < 0 for value in (*context.fast_vector_ms, *context.deep_vector_ms)):
        raise ValueError("vector timings must be nonnegative")
    if any(value < 0 for value in context.deep_rerank_ms):
        raise ValueError("rerank timings must be nonnegative")
    if any(failure not in _REPORT_FAILURES for failure in context.gate.failures):
        raise ValueError("invalid quality failure code")
    if context.gate.evaluated and context.gate.passed is None:
        raise ValueError("evaluated gate must have a result")
    if not context.gate.evaluated and context.gate.passed is not None:
        raise ValueError("diagnostic gate cannot have a result")


def _validate_model_identifier(value: str) -> None:
    if (
        not _MODEL_IDENTIFIER.fullmatch(value)
        or value.startswith("/")
        or ".." in value
        or "\\" in value
        or _DRIVE_PREFIX.match(value)
        or any(character.isspace() or ord(character) < 32 for character in value)
    ):
        raise ValueError("invalid model identifier")


def _mode_payload(
    *,
    policy: ReportPolicy | None,
    metrics: ModeMetrics | None,
    vector_ms: Sequence[int],
    rerank_ms: Sequence[int],
    cache_hits: int,
    rerank_applied: bool,
) -> dict[str, object] | None:
    if policy is None and metrics is None:
        return None
    if policy is None or metrics is None or metrics.cutoff != policy.top_k:
        raise ValueError("report mode policy and metrics must match")
    return {
        "policy": {
            "top_k": policy.top_k,
            "candidate_k": policy.candidate_k,
            "use_reranker": policy.use_reranker,
        },
        "metrics": {
            "hit_rate": metrics.hit_rate,
            "recall": metrics.recall,
            "mrr": metrics.mrr,
            "ndcg": metrics.ndcg,
            "common_ndcg": metrics.common_ndcg,
            "median_ms": metrics.median_ms,
            "p95_ms": metrics.p95_ms,
        },
        "timings": {
            "vector": _timing_payload(vector_ms),
            "rerank": _timing_payload(rerank_ms) if rerank_ms else None,
        },
        "cache_hits": cache_hits,
        "rerank_applied": rerank_applied,
        "case_failures": [
            {
                "case_id": case.case_id,
                "missing_gold_locators": list(case.missing_gold_locators),
                "ranked_locators": list(case.ranked_locators),
            }
            for case in metrics.per_case.values()
            if case.missing_gold_locators
        ],
    }


def _timing_payload(values: Sequence[int]) -> dict[str, float | int]:
    if not values or any(value < 0 for value in values):
        raise ValueError("timing values are required")
    return {
        "median_ms": float(statistics.median(values)),
        "p95_ms": _nearest_rank_percentile(values, 0.95),
    }


def _baseline_deltas(
    values: Mapping[str, float] | None,
) -> dict[str, float] | None:
    if values is None:
        return None
    if set(values) != set(_BASELINE_DELTA_KEYS):
        raise ValueError("baseline delta fields are invalid")
    result = {key: float(values[key]) for key in _BASELINE_DELTA_KEYS}
    if any(not math.isfinite(value) for value in result.values()):
        raise ValueError("baseline deltas must be finite")
    return result


def _report_identity(report: Mapping[str, object]) -> dict[str, object]:
    runtime = report["runtime"]
    return {
        "git_commit": report["git_commit"],
        "source_tree_sha256": runtime["source_tree_sha256"],
        "index_generation": runtime["index_generation"],
        "embedding": {
            "model": runtime["embedding"]["model"],
            "revision": runtime["embedding"]["revision"],
        },
        "reranker": {
            "model": runtime["reranker"]["model"],
            "revision": runtime["reranker"]["revision"],
        },
    }


def _baseline_identity(value: object) -> dict[str, object] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {
        "git_commit",
        "source_tree_sha256",
        "index_generation",
        "embedding",
        "reranker",
    }:
        raise ValueError("baseline identity is invalid")
    if not isinstance(value["git_commit"], str) or not _HEX40.fullmatch(
        value["git_commit"]
    ):
        raise ValueError("baseline commit is invalid")
    if not isinstance(value["source_tree_sha256"], str) or not _HEX64.fullmatch(
        value["source_tree_sha256"]
    ):
        raise ValueError("baseline source tree is invalid")
    if not isinstance(value["index_generation"], str):
        raise ValueError("baseline generation is invalid")
    _validate_model_identifier(value["index_generation"])
    result: dict[str, object] = {
        "git_commit": value["git_commit"],
        "source_tree_sha256": value["source_tree_sha256"],
        "index_generation": value["index_generation"],
    }
    for key in ("embedding", "reranker"):
        model = value[key]
        if not isinstance(model, dict) or set(model) != {"model", "revision"}:
            raise ValueError("baseline model identity is invalid")
        if not isinstance(model["model"], str) or not isinstance(
            model["revision"], str
        ):
            raise ValueError("baseline model identity is invalid")
        _validate_model_identifier(model["model"])
        _validate_model_identifier(model["revision"])
        result[key] = {"model": model["model"], "revision": model["revision"]}
    return result


def _validate_report_payload(payload: object) -> None:
    if not isinstance(payload, dict) or set(payload) != {
        "schema_version",
        "evaluator_version",
        "created_at",
        "git_commit",
        "dataset",
        "runtime",
        "modes",
        "comparison",
        "gate",
    }:
        raise ValueError("report schema is invalid")
    if payload["schema_version"] != 1 or payload["evaluator_version"] != "1.0":
        raise ValueError("report version is invalid")
    if not isinstance(payload["git_commit"], str) or not _HEX40.fullmatch(
        payload["git_commit"]
    ):
        raise ValueError("report commit is invalid")
    if not isinstance(payload["created_at"], str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", payload["created_at"]
    ):
        raise ValueError("report timestamp is invalid")
    _validate_dataset_payload(payload["dataset"])
    _validate_runtime_payload(payload["runtime"])
    _validate_modes_payload(payload["modes"])
    _validate_comparison_payload(payload["comparison"])
    _validate_gate_payload(payload["gate"])
    _scan_safe_strings(payload)


def _validate_dataset_payload(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {
        "version",
        "cases_sha256",
        "gate_sha256",
        "evaluated_case_count",
    }:
        raise ValueError("report dataset is invalid")
    if not isinstance(value["version"], str) or not _DATASET_VERSION.fullmatch(
        value["version"]
    ):
        raise ValueError("report dataset version is invalid")
    if not isinstance(value["cases_sha256"], str) or not _HEX64.fullmatch(
        value["cases_sha256"]
    ):
        raise ValueError("report cases hash is invalid")
    if not isinstance(value["gate_sha256"], str) or not _HEX64.fullmatch(
        value["gate_sha256"]
    ):
        raise ValueError("report gate hash is invalid")
    if type(value["evaluated_case_count"]) is not int or value["evaluated_case_count"] < 1:
        raise ValueError("report case count is invalid")


def _validate_runtime_payload(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {
        "profile",
        "source_tree_sha256",
        "index_generation",
        "embedding",
        "reranker",
        "query_expansion_evaluated",
    }:
        raise ValueError("report runtime is invalid")
    if value["profile"] != "ai_research" or value["query_expansion_evaluated"] is not False:
        raise ValueError("report runtime boundary is invalid")
    if not isinstance(value["source_tree_sha256"], str) or not _HEX64.fullmatch(
        value["source_tree_sha256"]
    ):
        raise ValueError("report source tree hash is invalid")
    if not isinstance(value["index_generation"], str):
        raise ValueError("report generation is invalid")
    _validate_model_identifier(value["index_generation"])
    embedding = value["embedding"]
    reranker = value["reranker"]
    if not isinstance(embedding, dict) or set(embedding) != {"model", "revision"}:
        raise ValueError("report embedding identity is invalid")
    if not isinstance(reranker, dict) or set(reranker) != {
        "model",
        "revision",
        "warmup_ms",
    }:
        raise ValueError("report reranker identity is invalid")
    for identifier in (
        embedding["model"],
        embedding["revision"],
        reranker["model"],
        reranker["revision"],
    ):
        if not isinstance(identifier, str):
            raise ValueError("report model identity is invalid")
        _validate_model_identifier(identifier)
    if reranker["warmup_ms"] is not None and (
        type(reranker["warmup_ms"]) is not int or reranker["warmup_ms"] < 0
    ):
        raise ValueError("report reranker warmup is invalid")


def _validate_modes_payload(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {"fast", "deep"}:
        raise ValueError("report modes are invalid")
    for mode in ("fast", "deep"):
        item = value[mode]
        if item is None:
            continue
        if not isinstance(item, dict) or set(item) != {
            "policy",
            "metrics",
            "timings",
            "cache_hits",
            "rerank_applied",
            "case_failures",
        }:
            raise ValueError("report mode is invalid")
        _validate_mode_policy(item["policy"])
        _validate_mode_metrics(item["metrics"])
        _validate_mode_timings(item["timings"])
        if type(item["cache_hits"]) is not int or item["cache_hits"] < 0:
            raise ValueError("report cache count is invalid")
        if type(item["rerank_applied"]) is not bool:
            raise ValueError("report rerank state is invalid")
        failures = item["case_failures"]
        if not isinstance(failures, list):
            raise ValueError("report case failures are invalid")
        for failure in failures:
            _validate_case_failure(failure)


def _validate_mode_policy(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {
        "top_k",
        "candidate_k",
        "use_reranker",
    }:
        raise ValueError("report policy is invalid")
    if type(value["top_k"]) is not int or value["top_k"] < 1:
        raise ValueError("report top k is invalid")
    if type(value["candidate_k"]) is not int or value["candidate_k"] < 1:
        raise ValueError("report candidate k is invalid")
    if type(value["use_reranker"]) is not bool:
        raise ValueError("report reranker policy is invalid")


def _validate_mode_metrics(value: object) -> None:
    quality = {"hit_rate", "recall", "mrr", "ndcg", "common_ndcg"}
    keys = {*quality, "median_ms", "p95_ms"}
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("report metrics are invalid")
    for key in quality:
        number = value[key]
        if (
            type(number) not in {int, float}
            or not math.isfinite(float(number))
            or not 0 <= number <= 1
        ):
            raise ValueError("report metric value is invalid")
    if (
        type(value["median_ms"]) not in {int, float}
        or not math.isfinite(float(value["median_ms"]))
        or value["median_ms"] < 0
        or type(value["p95_ms"]) is not int
        or value["p95_ms"] < 0
    ):
        raise ValueError("report latency metric is invalid")


def _validate_mode_timings(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {"vector", "rerank"}:
        raise ValueError("report timings are invalid")
    _validate_timing(value["vector"])
    if value["rerank"] is not None:
        _validate_timing(value["rerank"])


def _validate_timing(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {"median_ms", "p95_ms"}:
        raise ValueError("report timing summary is invalid")
    median = value["median_ms"]
    if (
        type(median) not in {int, float}
        or not math.isfinite(float(median))
        or median < 0
    ):
        raise ValueError("report median is invalid")
    if type(value["p95_ms"]) is not int or value["p95_ms"] < 0:
        raise ValueError("report p95 is invalid")


def _validate_case_failure(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {
        "case_id",
        "missing_gold_locators",
        "ranked_locators",
    }:
        raise ValueError("report case failure is invalid")
    if not isinstance(value["case_id"], str) or not _SAFE_TOKEN.fullmatch(value["case_id"]):
        raise ValueError("report case id is invalid")
    for key in ("missing_gold_locators", "ranked_locators"):
        locators = value[key]
        if not isinstance(locators, list) or not all(
            isinstance(locator, str) for locator in locators
        ):
            raise ValueError("report locators are invalid")
        for locator in locators:
            _source_identity(locator)


def _validate_comparison_payload(value: object) -> None:
    required = {
        "common_cutoff",
        "deep_ndcg_minus_fast",
        "baseline_deltas",
    }
    if not isinstance(value, dict):
        raise ValueError("report comparison is invalid")
    keys = frozenset(value)
    if keys not in {frozenset(required), frozenset((*required, "baseline_identity"))}:
        raise ValueError("report comparison is invalid")
    if type(value["common_cutoff"]) is not int or value["common_cutoff"] < 1:
        raise ValueError("report common cutoff is invalid")
    delta = value["deep_ndcg_minus_fast"]
    if delta is not None and (type(delta) not in {int, float} or not math.isfinite(delta)):
        raise ValueError("report comparison delta is invalid")
    _baseline_deltas(value["baseline_deltas"])
    _baseline_identity(value.get("baseline_identity"))


def _validate_gate_payload(value: object) -> None:
    if not isinstance(value, dict) or set(value) != {"evaluated", "passed", "failures"}:
        raise ValueError("report gate is invalid")
    if type(value["evaluated"]) is not bool or value["passed"] not in {True, False, None}:
        raise ValueError("report gate state is invalid")
    if value["evaluated"] and value["passed"] is None:
        raise ValueError("report gate result is missing")
    if not value["evaluated"] and value["passed"] is not None:
        raise ValueError("diagnostic report cannot pass a gate")
    failures = value["failures"]
    if not isinstance(failures, list) or any(item not in _REPORT_FAILURES for item in failures):
        raise ValueError("report gate failures are invalid")


def _scan_safe_strings(value: object) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            _scan_safe_strings(key)
            _scan_safe_strings(nested)
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            _scan_safe_strings(nested)
        return
    if not isinstance(value, str):
        return
    if scan_sensitive(value):
        raise ValueError("report contains sensitive data")
    lowered = value.casefold()
    if any(term in lowered for term in ("token", "api_key", "authorization", "password", "secret")):
        raise ValueError("report contains a forbidden term")
    if (
        value.startswith(("/", "\\"))
        or _DRIVE_PREFIX.match(value)
        or any(ord(character) < 32 for character in value)
    ):
        raise ValueError("report contains an unsafe path or control character")


def _validate_trusted_baseline(
    report: Mapping[str, object],
    contract: _TrustedDatasetContract,
) -> None:
    modes = report["modes"]
    comparison = report["comparison"]
    fast = modes["fast"]
    deep = modes["deep"]
    fast_policy = fast["policy"]
    deep_policy = deep["policy"]
    expected_fast, expected_deep, expected_common = contract.cutoffs
    if (
        fast_policy["top_k"] != expected_fast
        or fast_policy["candidate_k"] != expected_fast
        or fast_policy["use_reranker"] is not False
        or fast["rerank_applied"] is not False
        or fast["timings"]["rerank"] is not None
        or deep_policy["top_k"] != expected_deep
        or deep_policy["candidate_k"] < expected_deep
        or deep_policy["use_reranker"] is not True
        or deep["rerank_applied"] is not True
        or deep["timings"]["rerank"] is None
        or fast["cache_hits"] != 0
        or deep["cache_hits"] != 0
        or comparison["common_cutoff"] != expected_common
    ):
        raise ValueError("trusted baseline execution semantics are invalid")


def _parse_cases(raw: bytes) -> tuple[RagEvalCase, ...]:
    text = raw.decode("utf-8")
    physical_lines = text.splitlines()
    if not physical_lines or any(not line.strip() for line in physical_lines):
        raise RagEvalError("eval_dataset_invalid")
    cases: list[RagEvalCase] = []
    for line in physical_lines:
        parsed = strict_json_loads(line)
        encoded = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        cases.append(RagEvalCase.model_validate_json(encoded))
    return tuple(cases)


def _parse_gate(raw: bytes) -> GateConfig:
    parsed = strict_json_loads(raw.decode("utf-8"))
    encoded = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
    return GateConfig.model_validate_json(encoded)


def _validate_cases(cases: tuple[RagEvalCase, ...]) -> None:
    if not cases:
        raise RagEvalError("eval_dataset_invalid")
    case_ids: set[str] = set()
    questions: set[str] = set()
    for case in cases:
        if not _SAFE_TOKEN.fullmatch(case.case_id) or case.case_id in case_ids:
            raise RagEvalError("eval_dataset_invalid")
        case_ids.add(case.case_id)

        normalized_question = _normalize_question(case.question)
        if not normalized_question or normalized_question in questions:
            raise RagEvalError("eval_dataset_invalid")
        questions.add(normalized_question)

        normalized_tags = tuple(_normalize_token(tag) for tag in case.tags)
        if (
            not normalized_tags
            or any(not _SAFE_TOKEN.fullmatch(tag) for tag in case.tags)
            or len(set(normalized_tags)) != len(normalized_tags)
        ):
            raise RagEvalError("eval_dataset_invalid")

        if not case.relevant_sources or not any(
            source.relevance is EvalRelevance.PRIMARY
            for source in case.relevant_sources
        ):
            raise RagEvalError("eval_dataset_invalid")
        if (
            case.difficulty is EvalDifficulty.MULTI_SOURCE
            and len(case.relevant_sources) < 2
        ):
            raise RagEvalError("eval_dataset_invalid")

        identities: set[str] = set()
        for source in case.relevant_sources:
            try:
                identity = _source_identity(source.locator)
            except ValueError:
                raise RagEvalError("eval_source_outside_vault") from None
            if identity in identities:
                raise RagEvalError("eval_dataset_invalid")
            identities.add(identity)


def _admit_source(
    *,
    locator: str,
    vault_root: Path,
    policy: AiResearchPolicy,
) -> None:
    try:
        _source_identity(locator)
    except ValueError:
        raise RagEvalError("eval_source_outside_vault") from None
    if not locator.endswith(".md") or not policy.pre_read(locator).allowed:
        raise RagEvalError("eval_policy_mismatch")

    source_path = vault_root / Path(locator)
    try:
        policy.validate_requested_source(vault_root, source_path)
    except FileNotFoundError:
        raise RagEvalError("eval_source_missing") from None
    except (OSError, ValueError):
        if not source_path.exists():
            raise RagEvalError("eval_source_missing") from None
        raise RagEvalError("eval_source_outside_vault") from None

    try:
        captured = capture_file(source_path, expected_root=vault_root)
    except UnsafeSourceHandle:
        if not source_path.exists():
            raise RagEvalError("eval_source_missing") from None
        raise RagEvalError("eval_source_outside_vault") from None
    except UnstableSource:
        raise RagEvalError("eval_dataset_invalid") from None

    try:
        text = captured.raw.decode("utf-8")
        metadata = load_bounded_frontmatter(_frontmatter(text))
    except (UnicodeError, UnsafeFrontmatter, ValueError):
        raise RagEvalError("eval_dataset_invalid") from None
    if not policy.post_parse(locator, metadata).allowed:
        raise RagEvalError("eval_policy_mismatch")


def _source_identity(locator: str) -> str:
    if "\\" in locator:
        raise ValueError("source locator must use forward slashes")
    identity = make_path_identity("vault-main-v1", locator)
    if not identity.relative_path.endswith(".md"):
        raise ValueError("source locator must identify Markdown")
    return identity.document_id_hash


def _frontmatter(text: str) -> str:
    lines = text.splitlines()
    if not lines or lines[0] != "---":
        raise ValueError("source frontmatter is missing")
    try:
        end = lines.index("---", 1)
    except ValueError:
        raise ValueError("source frontmatter is unterminated") from None
    return "\n".join(lines[1:end])


def _normalize_question(question: str) -> str:
    return " ".join(unicodedata.normalize("NFC", question).split()).casefold()


def _normalize_token(token: str) -> str:
    return unicodedata.normalize("NFC", token).casefold()


def _is_plain_directory(path: Path) -> bool:
    try:
        attributes = path.lstat().st_file_attributes  # type: ignore[attr-defined]
        is_reparse = bool(attributes & 0x400)
    except (AttributeError, OSError):
        is_reparse = path.is_symlink()
    return path.is_dir() and not path.is_symlink() and not is_reparse
