import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { ApiError, type ReportApi } from "./api";
import type {
  ReportApiErrorCode,
  ReportBucket,
  ReportFollowupFailure,
  ReportFollowupResult,
  ReportInventory,
  ReportQualityFailure,
  ReportQualityResult,
  ReportSummary,
} from "./report-types";

type QualityState =
  | { state: "idle" }
  | { state: "loading"; reportId: string }
  | { state: "ready"; reportId: string; result: ReportQualityResult }
  | { state: "error"; reportId: string; code: string };

type BusyAction = "open" | "quality" | "complete" | "audit" | null;

type ReportSession = {
  modifiedAt: string;
  quality: QualityState;
  followup: ReportFollowupResult | null;
};

const ERROR_MESSAGES: Record<ReportApiErrorCode, string> = {
  report_inventory_unavailable: "报告清单暂不可用",
  report_not_found: "报告已移动或不再可用",
  report_invalid: "报告不满足安全准入要求",
  report_evidence_unavailable: "当前检索证据不可用",
  report_confirmation_required: "需要明确确认后才能完成",
  report_changed: "报告状态已变化",
  report_completion_busy: "另一项完成操作正在进行",
  report_destination_conflict: "已完成目录中存在同名报告",
  report_quality_failed: "完成前的质量复核未通过",
  report_followup_unavailable: "后续审计暂不可用，可重试",
  report_open_unavailable: "打开功能暂不可用",
  report_center_failed: "报告中心暂不可用",
};

const QUALITY_MESSAGES: Record<ReportQualityFailure, string> = {
  missing_conclusion_summary: "缺少结论摘要",
  missing_research_scope: "缺少研究范围",
  missing_limitations: "缺少局限性说明",
  missing_references: "缺少参考资料",
  insufficient_primary_sources: "一手来源不足",
  missing_knowledge_evidence: "缺少知识卡证据",
  duplicate_required_section: "必要章节重复",
  citation_reference_mismatch: "正文引用与参考资料不一致",
  frontmatter_reference_mismatch: "属性来源与参考资料不一致",
  broken_wikilink: "存在无效知识库链接",
  forbidden_evidence_link: "报告包含不允许公开的证据链接",
};

const FOLLOWUP_MESSAGES: Record<ReportFollowupFailure, string> = {
  report_not_completed: "报告尚未处于已完成状态",
  stale_backlinks: "仍有旧草稿反向链接",
  index_missing_completed: "索引尚未包含完成稿",
  index_contains_draft: "索引仍包含草稿",
  index_content_stale: "索引内容已过期",
  eval_dataset_stale: "固定评测集需要更新",
  current_evidence_missing: "当前 evidence 缺失",
};

function apiErrorCode(error: unknown): string {
  return error instanceof ApiError ? error.code : "report_center_failed";
}

function errorMessage(code: string): string {
  return code in ERROR_MESSAGES
    ? ERROR_MESSAGES[code as ReportApiErrorCode]
    : ERROR_MESSAGES.report_center_failed;
}

function formatModified(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "时间未知";
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function ReportCenter({ api, onBack }: { api: ReportApi; onBack: () => void }) {
  const [inventory, setInventory] = useState<ReportInventory | null>(null);
  const [inventoryError, setInventoryError] = useState<string | null>(null);
  const [bucket, setBucket] = useState<ReportBucket>("draft");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inventoryVersion, setInventoryVersion] = useState(0);
  const [inventoryBusy, setInventoryBusy] = useState(true);
  const [quality, setQuality] = useState<QualityState>({ state: "idle" });
  const [followup, setFollowup] = useState<ReportFollowupResult | null>(null);
  const [busyAction, setBusyAction] = useState<BusyAction>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const requestSequence = useRef(0);
  const inventorySequence = useRef(0);
  const bucketRef = useRef<ReportBucket>("draft");
  const selectedIdRef = useRef<string | null>(null);
  const completeButtonRef = useRef<HTMLButtonElement>(null);
  const recheckButtonRef = useRef<HTMLButtonElement>(null);
  const cancelButtonRef = useRef<HTMLButtonElement>(null);
  const modalRef = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef(false);
  const completedHeadingRef = useRef<HTMLHeadingElement>(null);
  const sessionsRef = useRef(new Map<string, ReportSession>());
  const focusCompletedRef = useRef(false);

  const reports = bucket === "draft" ? inventory?.drafts ?? [] : inventory?.completed ?? [];
  const selectedReport = useMemo(
    () => reports.find((report) => report.id === selectedId) ?? null,
    [reports, selectedId],
  );

  const setSelection = useCallback((reportId: string | null) => {
    if (reportId === selectedIdRef.current) return;
    const previousId = selectedIdRef.current;
    if (previousId && sessionsRef.current.get(previousId)?.quality.state === "loading") {
      sessionsRef.current.delete(previousId);
    }
    requestSequence.current += 1;
    setBusyAction((current) => (current === "complete" ? current : null));
    selectedIdRef.current = reportId;
    setSelectedId(reportId);
    const session = reportId ? sessionsRef.current.get(reportId) : undefined;
    setQuality(session?.quality ?? { state: "idle" });
    setFollowup(session?.followup ?? null);
    setActionError(null);
    setNotice(null);
  }, []);

  const loadQuality = useCallback(
    async (reportId: string): Promise<void> => {
    const sequence = ++requestSequence.current;
    setBusyAction("quality");
    const report = [...(inventory?.drafts ?? []), ...(inventory?.completed ?? [])].find(
      (item) => item.id === reportId,
    );
    if (report) {
      sessionsRef.current.set(reportId, {
        modifiedAt: report.modified_at,
        quality: { state: "loading", reportId },
        followup: sessionsRef.current.get(reportId)?.followup ?? null,
      });
    }
    setQuality({ state: "loading", reportId });
      setActionError(null);
      try {
        const result = await api.checkReport(reportId);
        if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
        const report = [...(inventory?.drafts ?? []), ...(inventory?.completed ?? [])].find(
          (item) => item.id === reportId,
        );
        if (report) {
          sessionsRef.current.set(reportId, {
            modifiedAt: report.modified_at,
            quality: { state: "ready", reportId, result },
            followup: sessionsRef.current.get(reportId)?.followup ?? null,
          });
        }
        setQuality({ state: "ready", reportId, result });
      } catch (error) {
        if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
        const state = { state: "error" as const, reportId, code: apiErrorCode(error) };
        const report = [...(inventory?.drafts ?? []), ...(inventory?.completed ?? [])].find(
          (item) => item.id === reportId,
        );
        if (report) {
          sessionsRef.current.set(reportId, {
            modifiedAt: report.modified_at,
            quality: state,
            followup: sessionsRef.current.get(reportId)?.followup ?? null,
          });
        }
        setQuality(state);
      } finally {
        if (sequence === requestSequence.current) {
          setBusyAction((current) => (current === "quality" ? null : current));
        }
      }
    },
    [api, inventory],
  );

  const refreshInventory = useCallback(
    async (preferred?: {
      report: ReportSummary;
      followup: ReportFollowupResult;
      replacedDraftId: string;
    }) => {
      const sequence = ++inventorySequence.current;
      requestSequence.current += 1;
      setConfirmOpen(false);
      setInventoryBusy(true);
      setBusyAction((current) => (current === "complete" ? current : null));
      setInventoryError(null);
      setActionError(null);
      sessionsRef.current.clear();
      setQuality({ state: "idle" });
      setFollowup(null);
      try {
        const result = await api.getReports();
        if (sequence !== inventorySequence.current) return;
        let next = result;
        if (preferred && !result.completed.some((item) => item.id === preferred.report.id)) {
          next = {
            ...result,
            drafts: result.drafts.filter((item) => item.id !== preferred.replacedDraftId),
            completed: [preferred.report, ...result.completed],
          };
        }
        setInventory(next);
        const currentReports = [...next.drafts, ...next.completed];
        for (const [id, session] of sessionsRef.current) {
          const current = currentReports.find((item) => item.id === id);
          if (!current || current.modified_at !== session.modifiedAt) sessionsRef.current.delete(id);
        }
        const nextBucket = preferred ? "completed" : bucketRef.current;
        const nextReports = nextBucket === "draft" ? next.drafts : next.completed;
        const preferredId = preferred?.report.id;
        const nextSelected =
          (preferredId && nextReports.some((item) => item.id === preferredId)
            ? preferredId
            : nextReports.some((item) => item.id === selectedIdRef.current)
              ? selectedIdRef.current
              : nextReports[0]?.id) ?? null;
        bucketRef.current = nextBucket;
        setBucket(nextBucket);
        selectedIdRef.current = nextSelected;
        setSelectedId(nextSelected);
        const selectedSession = nextSelected ? sessionsRef.current.get(nextSelected) : undefined;
        setQuality(selectedSession?.quality ?? { state: "idle" });
        setFollowup(preferred?.followup ?? selectedSession?.followup ?? null);
        if (preferred && nextSelected) {
          sessionsRef.current.set(nextSelected, {
            modifiedAt: preferred.report.modified_at,
            quality: { state: "idle" },
            followup: preferred.followup,
          });
          focusCompletedRef.current = true;
        }
        setInventoryVersion((value) => value + 1);
      } catch (error) {
        if (sequence !== inventorySequence.current) return;
        const code = apiErrorCode(error);
        setInventoryError(errorMessage(code));
        if (preferred) {
          const current = inventory ?? { drafts: [], completed: [], read_at: "" };
          setInventory({
            ...current,
            drafts: current.drafts.filter((item) => item.id !== preferred.replacedDraftId),
            completed: [
              preferred.report,
              ...current.completed.filter((item) => item.id !== preferred.report.id),
            ],
          });
          bucketRef.current = "completed";
          setBucket("completed");
          selectedIdRef.current = preferred.report.id;
          setSelectedId(preferred.report.id);
          setFollowup(preferred.followup);
          sessionsRef.current.set(preferred.report.id, {
            modifiedAt: preferred.report.modified_at,
            quality: { state: "idle" },
            followup: preferred.followup,
          });
          focusCompletedRef.current = true;
        }
      } finally {
        if (sequence === inventorySequence.current) setInventoryBusy(false);
      }
    },
    [api, inventory],
  );

  useEffect(() => {
    void refreshInventory();
    // The report center loads once on entry; later refreshes are explicit.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  useEffect(() => {
    selectedIdRef.current = selectedId;
    const currentQuality =
      quality.state !== "idle" && quality.reportId === selectedId;
    if (
      bucket === "draft" &&
      selectedId &&
      !currentQuality &&
      !inventoryBusy &&
      !inventoryError
    ) {
      void loadQuality(selectedId);
    }
  }, [bucket, inventoryBusy, inventoryError, inventoryVersion, loadQuality, quality, selectedId]);

  useEffect(() => {
    if (confirmOpen) {
      cancelButtonRef.current?.focus();
      return;
    }
    if (
      restoreFocus.current &&
      busyAction === null &&
      quality.state !== "loading"
    ) {
      if (completeButtonRef.current && !completeButtonRef.current.disabled) {
        completeButtonRef.current.focus();
      } else {
        recheckButtonRef.current?.focus();
      }
      restoreFocus.current = false;
    }
    if (focusCompletedRef.current && selectedReport?.bucket === "completed") {
      completedHeadingRef.current?.focus();
      focusCompletedRef.current = false;
    }
  }, [busyAction, confirmOpen, quality, selectedReport]);

  useEffect(() => {
    if (!confirmOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && busyAction !== "complete") setConfirmOpen(false);
      if (event.key !== "Tab") return;
      const modal = modalRef.current;
      if (!modal) return;
      const focusable = Array.from(
        modal.querySelectorAll<HTMLElement>("button:not(:disabled), [href], [tabindex]:not([tabindex='-1'])"),
      );
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!modal.contains(document.activeElement)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [busyAction, confirmOpen]);

  function changeBucket(nextBucket: ReportBucket): void {
    if (nextBucket === bucketRef.current) return;
    requestSequence.current += 1;
    bucketRef.current = nextBucket;
    setBucket(nextBucket);
    const nextReports = nextBucket === "draft" ? inventory?.drafts ?? [] : inventory?.completed ?? [];
    setSelection(nextReports[0]?.id ?? null);
  }

  function handleTabKey(event: React.KeyboardEvent<HTMLButtonElement>): void {
    const order: ReportBucket[] = ["draft", "completed"];
    const current = order.indexOf(bucketRef.current);
    let next = current;
    if (event.key === "ArrowRight") next = (current + 1) % order.length;
    else if (event.key === "ArrowLeft") next = (current + order.length - 1) % order.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = order.length - 1;
    else return;
    event.preventDefault();
    changeBucket(order[next]);
    document.getElementById(`report-tab-${order[next]}`)?.focus();
  }

  async function openSelected(): Promise<void> {
    if (!selectedReport) return;
    const reportId = selectedReport.id;
    const sequence = ++requestSequence.current;
    setBusyAction("open");
    setActionError(null);
    setNotice(null);
    try {
      await api.openReport(reportId);
      if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
      setNotice("已在 Obsidian 中打开");
    } catch (error) {
      if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
      setActionError(errorMessage(apiErrorCode(error)));
    } finally {
      if (sequence === requestSequence.current) {
        setBusyAction((current) => (current === "open" ? null : current));
      }
    }
  }

  async function auditSelected(): Promise<void> {
    if (!selectedReport || selectedReport.bucket !== "completed") return;
    const reportId = selectedReport.id;
    const sequence = ++requestSequence.current;
    setBusyAction("audit");
    setActionError(null);
    try {
      const result = await api.auditReport(reportId);
      if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
      sessionsRef.current.set(reportId, {
        modifiedAt: selectedReport.modified_at,
        quality: sessionsRef.current.get(reportId)?.quality ?? { state: "idle" },
        followup: result,
      });
      setFollowup(result);
    } catch (error) {
      if (sequence !== requestSequence.current || reportId !== selectedIdRef.current) return;
      const unavailable: ReportFollowupResult = {
        status: "unavailable",
        error_code: "report_followup_unavailable",
      };
      sessionsRef.current.set(reportId, {
        modifiedAt: selectedReport.modified_at,
        quality: sessionsRef.current.get(reportId)?.quality ?? { state: "idle" },
        followup: unavailable,
      });
      setFollowup(unavailable);
      setActionError(errorMessage(apiErrorCode(error)));
    } finally {
      if (sequence === requestSequence.current) {
        setBusyAction((current) => (current === "audit" ? null : current));
      }
    }
  }

  function openConfirmation(): void {
    restoreFocus.current = true;
    setConfirmOpen(true);
  }

  async function confirmCompletion(): Promise<void> {
    if (
      !selectedReport ||
      quality.state !== "ready" ||
      quality.reportId !== selectedReport.id ||
      !quality.result.passed ||
      !quality.result.revision
    ) {
      setConfirmOpen(false);
      return;
    }
    const reportId = selectedReport.id;
    const revision = quality.result.revision;
    setBusyAction("complete");
    setActionError(null);
    try {
      const result = await api.completeReport(reportId, revision);
      setConfirmOpen(false);
      restoreFocus.current = false;
      focusCompletedRef.current = true;
      setNotice("报告已完成");
      await refreshInventory({
        report: result.report,
        followup: result.followup,
        replacedDraftId: reportId,
      });
      setNotice("报告已完成");
    } catch (error) {
      const code = apiErrorCode(error);
      setConfirmOpen(false);
      if (code === "report_completion_busy" || code === "report_destination_conflict") {
        setActionError(errorMessage(code));
      } else {
        setNotice(
          code === "report_changed"
            ? "报告状态已变化，已重新质检"
            : "完成状态未确认，已重新质检",
        );
        setQuality({ state: "idle" });
        await loadQuality(reportId);
      }
    } finally {
      setBusyAction(null);
    }
  }

  const completionReady =
    selectedReport?.bucket === "draft" &&
    quality.state === "ready" &&
    quality.reportId === selectedReport.id &&
    quality.result.passed &&
    quality.result.revision !== null;

  function sessionStatus(report: ReportSummary): { key: string; label: string } {
    const session = sessionsRef.current.get(report.id);
    if (report.bucket === "completed") {
      if (selectedId === report.id && busyAction === "audit") {
        return { key: "checking", label: "审计检查中" };
      }
      if (!session?.followup) return { key: "audit-pending", label: "审计待运行" };
      if (session.followup.status === "unavailable") {
        return { key: "audit-unavailable", label: "审计不可用" };
      }
      return session.followup.passed
        ? { key: "audit-ready", label: "审计已闭合" }
        : { key: "audit-pending", label: "审计待处理" };
    }
    const state = session?.quality ?? (selectedId === report.id ? quality : { state: "idle" });
    if (state.state === "loading") return { key: "checking", label: "检查中" };
    if (state.state === "ready") {
      return state.result.passed
        ? { key: "passed", label: "已通过" }
        : { key: "failed", label: "未通过" };
    }
    if (state.state === "error") {
      if (state.code === "report_evidence_unavailable") {
        return { key: "evidence-unavailable", label: "证据不可用" };
      }
      if (state.code === "report_changed") return { key: "changed", label: "状态已变化" };
      return { key: "operation-failed", label: "操作失败" };
    }
    return { key: "untested", label: "尚未检查" };
  }

  return (
    <section className="report-center" aria-labelledby="report-center-title">
      <header className="report-center-head">
        <div className="report-center-title-row">
          <button
            className="report-back"
            disabled={busyAction === "complete"}
            onClick={onBack}
            type="button"
          >
            返回问答
          </button>
          <div>
            <span className="eyebrow">AI 研究</span>
            <h1 id="report-center-title">报告中心</h1>
          </div>
        </div>
        <button
          aria-label="刷新报告清单"
          className="icon-button"
          disabled={inventoryBusy || busyAction === "complete"}
          onClick={() => void refreshInventory()}
          title="刷新报告清单"
          type="button"
        >
          ↻
        </button>
      </header>

      <div className="report-tabs" role="tablist" aria-label="报告状态">
        <button
          aria-controls="report-panel"
          aria-selected={bucket === "draft"}
          disabled={busyAction === "complete"}
          id="report-tab-draft"
          onClick={() => changeBucket("draft")}
          onKeyDown={handleTabKey}
          role="tab"
          tabIndex={bucket === "draft" ? 0 : -1}
          type="button"
        >
          草稿 {inventory?.drafts.length ?? 0}
        </button>
        <button
          aria-controls="report-panel"
          aria-selected={bucket === "completed"}
          disabled={busyAction === "complete"}
          id="report-tab-completed"
          onClick={() => changeBucket("completed")}
          onKeyDown={handleTabKey}
          role="tab"
          tabIndex={bucket === "completed" ? 0 : -1}
          type="button"
        >
          已完成 {inventory?.completed.length ?? 0}
        </button>
      </div>

      <div
        aria-labelledby={`report-tab-${bucket}`}
        className="report-workspace"
        id="report-panel"
        role="tabpanel"
        tabIndex={0}
      >
        <div className="report-list" aria-label="报告列表">
          {inventoryBusy && !inventory ? (
            <p className="report-empty" role="status">正在加载报告清单</p>
          ) : null}
          {inventoryError ? (
            <div className="report-inline-error" role="alert">
              <p>{inventoryError}</p>
              <button onClick={() => void refreshInventory()} type="button">重试</button>
            </div>
          ) : null}
          {inventory && reports.length === 0 ? (
            <p className="report-empty">{bucket === "draft" ? "暂无草稿报告" : "暂无已完成报告"}</p>
          ) : null}
          {reports.map((report) => (
            <button
              aria-pressed={selectedId === report.id}
              className={`report-row ${selectedId === report.id ? "selected" : ""}`}
              disabled={busyAction === "complete"}
              key={report.id}
              onClick={() => setSelection(report.id)}
              type="button"
            >
              <span className="report-row-name">{report.display_name}</span>
              <span className="report-row-file">{report.filename}</span>
              <span className="report-row-meta">
                {report.bucket === "draft" ? "草稿" : "已完成"} · {formatModified(report.modified_at)}
              </span>
              {(() => {
                const status = sessionStatus(report);
                return (
                  <span className={`report-row-status ${status.key}`}>
                    {status.label}
                  </span>
                );
              })()}
            </button>
          ))}
        </div>

        <div className="report-detail" aria-live="polite">
          {!selectedReport ? (
            <div className="report-detail-empty">
              <h2>{bucket === "draft" ? "选择一份草稿" : "选择一份已完成报告"}</h2>
            </div>
          ) : (
            <>
              <div className="report-detail-head">
                <div>
                  <span className="report-bucket-label">
                    {selectedReport.bucket === "draft" ? "草稿" : "已完成"}
                  </span>
                  <h2 ref={completedHeadingRef} tabIndex={-1}>{selectedReport.display_name}</h2>
                  <p>{selectedReport.filename}</p>
                </div>
                <button
                  className="report-action secondary"
                  disabled={inventoryBusy || busyAction !== null}
                  onClick={() => void openSelected()}
                  type="button"
                >
                  {busyAction === "open" ? "正在打开" : "在 Obsidian 中打开"}
                </button>
              </div>

              {notice ? <p className="report-notice" role="status">{notice}</p> : null}
              {actionError ? <p className="report-action-error" role="alert">{actionError}</p> : null}

              {selectedReport.bucket === "draft" ? (
                <DraftQuality
                  busyAction={busyAction}
                  completeButtonRef={completeButtonRef}
                  completionReady={completionReady}
                  inventoryBusy={inventoryBusy}
                  onComplete={openConfirmation}
                  onRecheck={() => void loadQuality(selectedReport.id)}
                  quality={quality}
                  recheckButtonRef={recheckButtonRef}
                  reportId={selectedReport.id}
                />
              ) : (
                <FollowupPanel
                  busy={inventoryBusy || busyAction !== null}
                  followup={followup}
                  onAudit={() => void auditSelected()}
                />
              )}
            </>
          )}
        </div>
      </div>

      {confirmOpen && selectedReport && quality.state === "ready" ? (
        <div
          className="report-modal-backdrop"
          onMouseDown={() => {
            if (busyAction !== "complete") setConfirmOpen(false);
          }}
        >
          <div
            aria-labelledby="report-confirm-title"
            aria-modal="true"
            className="report-modal"
            onMouseDown={(event) => event.stopPropagation()}
            ref={modalRef}
            role="dialog"
          >
            <span className="eyebrow">完成后将移入已完成目录</span>
            <h2 id="report-confirm-title">确认完成报告</h2>
            <p className="report-confirm-name">{selectedReport.display_name}</p>
            <dl className="report-confirm-facts">
              <div><dt>质量状态</dt><dd>质量检查已通过</dd></div>
              <div><dt>证据数据集</dt><dd>{quality.result.dataset_version}</dd></div>
              <div><dt>索引 generation</dt><dd>{quality.result.index_generation.slice(-12)}</dd></div>
            </dl>
            <div className="report-modal-actions">
              <button
                disabled={busyAction === "complete"}
                ref={cancelButtonRef}
                onClick={() => setConfirmOpen(false)}
                type="button"
              >
                取消
              </button>
              <button
                className="primary"
                disabled={busyAction === "complete"}
                onClick={() => void confirmCompletion()}
                type="button"
              >
                {busyAction === "complete" ? "正在完成" : "确认完成"}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}

function DraftQuality({
  busyAction,
  completeButtonRef,
  completionReady,
  inventoryBusy,
  onComplete,
  onRecheck,
  quality,
  recheckButtonRef,
  reportId,
}: {
  busyAction: BusyAction;
  completeButtonRef: React.RefObject<HTMLButtonElement>;
  completionReady: boolean;
  inventoryBusy: boolean;
  onComplete: () => void;
  onRecheck: () => void;
  quality: QualityState;
  recheckButtonRef: React.RefObject<HTMLButtonElement>;
  reportId: string;
}) {
  const current = quality.state === "ready" && quality.reportId === reportId ? quality.result : null;
  return (
    <section className="report-section" aria-labelledby="quality-heading">
      <div className="report-section-head">
        <div>
          <span className="eyebrow">自动使用当前可信 Both evidence</span>
          <h3 id="quality-heading">质量检查</h3>
        </div>
        <button
          className="report-action secondary"
          disabled={inventoryBusy || busyAction !== null}
          onClick={onRecheck}
          ref={recheckButtonRef}
          type="button"
        >
          {busyAction === "quality" ? "检查中" : "重新质检"}
        </button>
      </div>

      <div aria-label="质量状态" className="report-status" role="status">
        {quality.state === "loading" && quality.reportId === reportId ? "正在检查报告质量" : null}
        {quality.state === "idle" ? "尚未检查" : null}
        {quality.state === "error" && quality.reportId === reportId
          ? errorMessage(quality.code)
          : null}
        {current ? (current.passed ? "质量检查已通过" : "质量检查未通过") : null}
      </div>

      {current ? (
        <>
          <dl className="report-metrics">
            <div><dt>来源</dt><dd>{current.counts.source_links}</dd></div>
            <div><dt>知识卡</dt><dd>{current.counts.knowledge_links}</dd></div>
            <div><dt>主题</dt><dd>{current.counts.topic_links}</dd></div>
            <div><dt>正文引用</dt><dd>{current.counts.body_citations}</dd></div>
            <div><dt>参考资料</dt><dd>{current.counts.references}</dd></div>
            <div><dt>总链接</dt><dd>{current.counts.total_links}</dd></div>
          </dl>
          <p className="report-dataset">证据数据集：{current.dataset_version}</p>
          {current.failures.length > 0 ? (
            <ul className="report-findings">
              {current.failures.map((failure) => <li key={failure}>{QUALITY_MESSAGES[failure]}</li>)}
            </ul>
          ) : null}
        </>
      ) : null}

      <div className="report-primary-action">
        <button
          className="report-action primary"
          disabled={!completionReady || inventoryBusy || busyAction !== null}
          onClick={onComplete}
          ref={completeButtonRef}
          type="button"
        >
          完成报告
        </button>
      </div>
    </section>
  );
}

function FollowupPanel({
  busy,
  followup,
  onAudit,
}: {
  busy: boolean;
  followup: ReportFollowupResult | null;
  onAudit: () => void;
}) {
  return (
    <section className="report-section" aria-labelledby="followup-heading">
      <div className="report-section-head">
        <div>
          <span className="eyebrow">只读检查</span>
          <h3 id="followup-heading">完成后审计</h3>
        </div>
        <button className="report-action secondary" disabled={busy} onClick={onAudit} type="button">
          {busy ? "审计中" : "重新审计"}
        </button>
      </div>
      {!followup ? <p className="report-muted">尚未运行本次审计</p> : null}
      {followup?.status === "unavailable" ? (
        <p className="report-action-error" role="status">后续审计暂不可用，可重试</p>
      ) : null}
      {followup?.status === "ready" ? (
        <>
          <p className="report-status" role="status">
            {followup.passed ? "后续状态已闭合" : "后续仍有待办"}
          </p>
          {followup.failures.length > 0 ? (
            <ul className="report-findings">
              {followup.failures.map((failure) => (
                <li key={failure}>{FOLLOWUP_MESSAGES[failure]}</li>
              ))}
            </ul>
          ) : null}
          {followup.affected_locators.length > 0 ? (
            <div className="report-locators">
              <h4>受影响位置</h4>
              {followup.affected_locators.map((locator) => <code key={locator}>{locator}</code>)}
            </div>
          ) : null}
        </>
      ) : null}
    </section>
  );
}
