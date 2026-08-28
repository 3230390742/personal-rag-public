import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { ApiError, type ReportApi } from "./api";
import { ReportCenter } from "./ReportCenter";
import type {
  ReportCompletionResult,
  ReportFollowupReady,
  ReportInventory,
  ReportQualityResult,
  ReportRevision,
  ReportSummary,
} from "./report-types";

const DRAFT_ID = "a".repeat(64);
const SECOND_DRAFT_ID = "e".repeat(64);
const COMPLETED_ID = "d".repeat(64);
const REVISION: ReportRevision = {
  report_id: DRAFT_ID,
  report_sha256: "b".repeat(64),
  rag_evidence_sha256: "c".repeat(64),
  index_generation: "20260727T141523Z-06590acc38bd",
};

const DRAFT: ReportSummary = {
  id: DRAFT_ID,
  bucket: "draft",
  display_name: "智能体评估方法",
  filename: "智能体评估方法-草稿.md",
  modified_at: "2026-07-28T02:00:00Z",
};

const COMPLETED: ReportSummary = {
  id: COMPLETED_ID,
  bucket: "completed",
  display_name: "智能体评估方法",
  filename: "智能体评估方法.md",
  modified_at: "2026-07-28T02:05:00Z",
};

function inventoryWithOneDraft(): ReportInventory {
  return {
    drafts: [DRAFT],
    completed: [],
    read_at: "2026-07-28T02:01:00Z",
  };
}

function completedInventory(): ReportInventory {
  return {
    drafts: [],
    completed: [COMPLETED],
    read_at: "2026-07-28T02:06:00Z",
  };
}

function passedQuality(reportId = DRAFT_ID): ReportQualityResult {
  return {
    passed: true,
    counts: {
      source_links: 2,
      knowledge_links: 1,
      topic_links: 0,
      body_citations: 2,
      references: 2,
      total_links: 3,
    },
    failures: [],
    dataset_version: "ai_research-v2",
    index_generation: REVISION.index_generation,
    revision: { ...REVISION, report_id: reportId },
  };
}

function failedQuality(): ReportQualityResult {
  return {
    ...passedQuality(),
    passed: false,
    failures: ["missing_references", "missing_limitations"],
    revision: null,
  };
}

function pendingFollowup(): ReportFollowupReady {
  return {
    status: "ready",
    passed: false,
    counts: {
      stale_backlinks: 1,
      index_completed_matches: 0,
      index_draft_matches: 1,
      matching_trusted_datasets: 0,
      current_evidence: 0,
    },
    failures: ["stale_backlinks"],
    affected_locators: ["03_Topics/AI/评估.md"],
    trusted_dataset_versions: [],
  };
}

function completion(): ReportCompletionResult {
  return {
    outcome: "completed",
    report: COMPLETED,
    followup: pendingFollowup(),
  };
}

function fakeReportApi(options?: {
  inventory?: ReportInventory;
  quality?: ReportQualityResult;
  completion?: ReportCompletionResult;
}): ReportApi {
  const result = options?.completion ?? completion();
  return {
    getReports: vi.fn().mockResolvedValue(options?.inventory ?? inventoryWithOneDraft()),
    checkReport: vi.fn().mockResolvedValue(options?.quality ?? passedQuality()),
    completeReport: vi.fn().mockResolvedValue(result),
    auditReport: vi.fn().mockResolvedValue(
      result.followup.status === "ready" ? result.followup : pendingFollowup(),
    ),
    openReport: vi.fn().mockResolvedValue({ opened: true }),
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

describe("ReportCenter", () => {
  it("checks the selected draft, confirms completion, then shows follow-up work", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.getReports)
      .mockResolvedValueOnce(inventoryWithOneDraft())
      .mockResolvedValueOnce(completedInventory());
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    expect(
      await screen.findByRole("button", { name: /智能体评估方法-草稿\.md/ }),
    ).toBeInTheDocument();
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(DRAFT_ID));
    expect(await screen.findByText("质量检查已通过")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "完成报告" }));
    expect(screen.getByRole("dialog", { name: "确认完成报告" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "确认完成" }));

    await waitFor(() => expect(api.completeReport).toHaveBeenCalledWith(DRAFT_ID, REVISION));
    expect(await screen.findByText("报告已完成")).toBeInTheDocument();
    expect(screen.getByText("仍有旧草稿反向链接")).toBeInTheDocument();
  });

  it("shows an empty draft state without switching tabs", async () => {
    const api = fakeReportApi({ inventory: completedInventory() });
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    expect(await screen.findByText("暂无草稿报告")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "草稿 0" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(api.checkReport).not.toHaveBeenCalled();
  });

  it("opens the completed tab and selects its first report", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi({ inventory: completedInventory() });
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    await screen.findByText("暂无草稿报告");
    await user.click(screen.getByRole("tab", { name: "已完成 1" }));

    expect(screen.getByRole("button", { name: /智能体评估方法\.md/ })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByRole("button", { name: "重新审计" })).toBeInTheDocument();
  });

  it("automatically selects and checks the first draft", async () => {
    const second = { ...DRAFT, id: SECOND_DRAFT_ID, display_name: "第二份报告" };
    const api = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [DRAFT, second] },
    });
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    await waitFor(() => expect(api.checkReport).toHaveBeenCalledTimes(1));
    expect(api.checkReport).toHaveBeenCalledWith(DRAFT_ID);
  });

  it("runs a manual quality recheck", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");

    await user.click(screen.getByRole("button", { name: "重新质检" }));

    await waitFor(() => expect(api.checkReport).toHaveBeenCalledTimes(2));
  });

  it("blocks completion when current evidence is unavailable", async () => {
    const api = fakeReportApi();
    vi.mocked(api.checkReport).mockRejectedValue(
      new ApiError(503, "report_evidence_unavailable"),
    );
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    expect(await screen.findByText("当前检索证据不可用")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "完成报告" })).toBeDisabled();
  });

  it("shows actionable labels for failed quality checks", async () => {
    const api = fakeReportApi({ quality: failedQuality() });
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    expect(await screen.findByText("质量检查未通过")).toBeInTheDocument();
    expect(screen.getByText("缺少参考资料")).toBeInTheDocument();
    expect(screen.getByText("缺少局限性说明")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "完成报告" })).toBeDisabled();
  });

  it("suppresses a late quality response after selecting another draft", async () => {
    const user = userEvent.setup();
    const first = deferred<ReportQualityResult>();
    const second = deferred<ReportQualityResult>();
    const other = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      display_name: "第二份报告",
      filename: "第二份报告-草稿.md",
    };
    const api = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [DRAFT, other] },
    });
    vi.mocked(api.checkReport).mockImplementation((id) =>
      id === DRAFT_ID ? first.promise : second.promise,
    );
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(DRAFT_ID));

    await user.click(screen.getByRole("button", { name: /第二份报告-草稿\.md/ }));
    second.resolve({ ...failedQuality(), revision: null });
    expect(await screen.findByText("质量检查未通过")).toBeInTheDocument();
    first.resolve(passedQuality());

    await waitFor(() => expect(screen.queryByText("质量检查已通过")).not.toBeInTheDocument());
  });

  it("rechecks a draft when returning before its invalidated request resolves", async () => {
    const user = userEvent.setup();
    const first = deferred<ReportQualityResult>();
    const second = deferred<ReportQualityResult>();
    const other = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      display_name: "Second report",
      filename: "second-report-draft.md",
    };
    const api = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [DRAFT, other] },
    });
    vi.mocked(api.checkReport)
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise)
      .mockResolvedValueOnce(passedQuality());
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(DRAFT_ID));

    await user.click(screen.getByRole("button", { name: new RegExp(other.filename) }));
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(SECOND_DRAFT_ID));
    await user.click(screen.getByRole("button", { name: new RegExp(DRAFT.filename) }));

    await waitFor(() => expect(api.checkReport).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(document.querySelector(".report-row-status.passed")).toBeVisible());
    first.resolve(passedQuality());
    second.resolve(failedQuality());
  });

  it("automatically rechecks after a stale completion revision", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.completeReport).mockRejectedValue(new ApiError(409, "report_changed"));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");

    await user.click(screen.getByRole("button", { name: "完成报告" }));
    await user.click(screen.getByRole("button", { name: "确认完成" }));

    expect(await screen.findByText("报告状态已变化，已重新质检")).toBeInTheDocument();
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledTimes(2));
  });

  it.each(["report_quality_failed", "report_invalid", "report_not_found"])(
    "invalidates the confirmed revision after %s",
    async (code) => {
      const user = userEvent.setup();
      const recheck = deferred<ReportQualityResult>();
      const api = fakeReportApi();
      vi.mocked(api.checkReport)
        .mockResolvedValueOnce(passedQuality())
        .mockReturnValueOnce(recheck.promise);
      vi.mocked(api.completeReport).mockRejectedValue(new ApiError(422, code));
      render(<ReportCenter api={api} onBack={vi.fn()} />);
      await screen.findByText("质量检查已通过");

      await user.click(screen.getByRole("button", { name: "完成报告" }));
      await user.click(screen.getByRole("button", { name: "确认完成" }));

      await waitFor(() => expect(api.checkReport).toHaveBeenCalledTimes(2));
      expect(screen.getByRole("button", { name: "完成报告" })).toBeDisabled();
      recheck.resolve(failedQuality());
      expect(await screen.findByText("质量检查未通过")).toBeInTheDocument();
    },
  );

  it.each(["failed", "error"])(
    "restores focus to recheck after a stale completion recheck ends in %s",
    async (outcome) => {
      const user = userEvent.setup();
      const api = fakeReportApi();
      vi.mocked(api.checkReport)
        .mockResolvedValueOnce(passedQuality())
        .mockImplementationOnce(() =>
          outcome === "failed"
            ? Promise.resolve(failedQuality())
            : Promise.reject(new ApiError(503, "report_evidence_unavailable")),
        );
      vi.mocked(api.completeReport).mockRejectedValue(new ApiError(409, "report_changed"));
      render(<ReportCenter api={api} onBack={vi.fn()} />);
      await waitFor(() => expect(document.querySelector(".report-row-status.passed")).toBeVisible());

      await user.click(document.querySelector<HTMLButtonElement>(".report-action.primary")!);
      await user.click(document.querySelector<HTMLButtonElement>(".report-modal .primary")!);

      const terminalClass = outcome === "failed" ? "failed" : "evidence-unavailable";
      await waitFor(() =>
        expect(document.querySelector(`.report-row-status.${terminalClass}`)).toBeVisible(),
      );
      await waitFor(() =>
        expect(
          document.querySelector<HTMLButtonElement>(".report-section-head .report-action"),
        ).toHaveFocus(),
      );
    },
  );

  it("invalidates the confirmed revision when inventory refresh fails", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.getReports)
      .mockResolvedValueOnce(inventoryWithOneDraft())
      .mockRejectedValueOnce(new ApiError(503, "report_inventory_unavailable"));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");

    await user.click(screen.getByRole("button", { name: "刷新报告清单" }));

    expect(await screen.findByText("报告清单暂不可用")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "完成报告" })).toBeDisabled();
  });

  it("clears cached row status when inventory refresh fails", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.getReports)
      .mockResolvedValueOnce(inventoryWithOneDraft())
      .mockRejectedValueOnce(new ApiError(503, "report_inventory_unavailable"));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await waitFor(() => expect(document.querySelector(".report-row-status.passed")).toBeVisible());

    await user.click(
      document.querySelector<HTMLButtonElement>(".report-center-head .icon-button")!,
    );

    await waitFor(() => expect(document.querySelector(".report-row-status.untested")).toBeVisible());
    expect(document.querySelector(".report-row-status.passed")).not.toBeInTheDocument();
  });

  it("clears inventory busy state after selecting another row during refresh", async () => {
    const user = userEvent.setup();
    const refresh = deferred<ReportInventory>();
    const other = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      display_name: "第二份报告",
      filename: "第二份报告-草稿.md",
    };
    const withTwoDrafts = { ...inventoryWithOneDraft(), drafts: [DRAFT, other] };
    const api = fakeReportApi({ inventory: withTwoDrafts });
    vi.mocked(api.getReports)
      .mockResolvedValueOnce(withTwoDrafts)
      .mockReturnValueOnce(refresh.promise);
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");

    await user.click(screen.getByRole("button", { name: "刷新报告清单" }));
    await user.click(screen.getByRole("button", { name: /第二份报告-草稿\.md/ }));
    refresh.resolve(withTwoDrafts);

    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(SECOND_DRAFT_ID));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "刷新报告清单" })).toBeEnabled();
    });
  });

  it("releases an invalidated quality action when navigation leaves the draft tab", async () => {
    const user = userEvent.setup();
    const pendingQuality = deferred<ReportQualityResult>();
    const api = fakeReportApi({
      inventory: { drafts: [DRAFT], completed: [COMPLETED], read_at: "2026-07-28T02:06:00Z" },
    });
    vi.mocked(api.checkReport).mockReturnValue(pendingQuality.promise);
    const { container } = render(<ReportCenter api={api} onBack={vi.fn()} />);
    await waitFor(() => expect(api.checkReport).toHaveBeenCalledWith(DRAFT_ID));

    await user.click(screen.getAllByRole("tab")[1]);

    expect(screen.getAllByRole("tab")[1]).toHaveAttribute("aria-selected", "true");
    expect(container.querySelector<HTMLButtonElement>(".report-detail-head .report-action")).toBeEnabled();
    pendingQuality.resolve(passedQuality());
  });

  it("applies a pending inventory refresh to the bucket selected when it resolves", async () => {
    const user = userEvent.setup();
    const refresh = deferred<ReportInventory>();
    const inventory = { drafts: [DRAFT], completed: [COMPLETED], read_at: "2026-07-28T02:06:00Z" };
    const api = fakeReportApi({ inventory });
    vi.mocked(api.getReports).mockResolvedValueOnce(inventory).mockReturnValueOnce(refresh.promise);
    const { container } = render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByRole("button", { name: new RegExp(DRAFT.filename) });

    await user.click(container.querySelector<HTMLButtonElement>(".icon-button")!);
    await user.click(screen.getAllByRole("tab")[1]);
    await act(async () => {
      refresh.resolve(inventory);
      await refresh.promise;
    });

    await waitFor(() => {
      expect(screen.getAllByRole("tab")[1]).toHaveAttribute("aria-selected", "true");
      expect(container.querySelector(".report-row.selected")).toHaveTextContent(COMPLETED.filename);
    });
  });

  it("releases an invalidated open action without letting its finalizer clear a newer one", async () => {
    const user = userEvent.setup();
    const refresh = deferred<ReportInventory>();
    const firstOpen = deferred<{ opened: boolean }>();
    const secondOpen = deferred<{ opened: boolean }>();
    const inventory = { drafts: [DRAFT], completed: [COMPLETED], read_at: "2026-07-28T02:06:00Z" };
    const api = fakeReportApi({ inventory });
    vi.mocked(api.getReports).mockResolvedValueOnce(inventory).mockReturnValueOnce(refresh.promise);
    vi.mocked(api.openReport)
      .mockReturnValueOnce(firstOpen.promise)
      .mockReturnValueOnce(secondOpen.promise);
    const { container } = render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByRole("button", { name: new RegExp(DRAFT.filename) });

    await user.click(container.querySelector<HTMLButtonElement>(".report-detail-head .report-action")!);
    await user.click(container.querySelector<HTMLButtonElement>(".icon-button")!);
    await user.click(screen.getAllByRole("tab")[1]);

    expect(screen.getAllByRole("tab")[1]).toHaveAttribute("aria-selected", "true");
    await act(async () => {
      refresh.resolve(inventory);
      await refresh.promise;
    });
    const open = container.querySelector<HTMLButtonElement>(".report-detail-head .report-action")!;
    expect(open).toBeEnabled();

    await user.click(open);
    expect(open).toBeDisabled();
    await act(async () => {
      firstOpen.resolve({ opened: true });
      await firstOpen.promise;
    });
    expect(open).toBeDisabled();
    await act(async () => {
      secondOpen.resolve({ opened: true });
      await secondOpen.promise;
    });
    expect(open).toBeEnabled();
  });

  it("ignores an older inventory response after the API changes", async () => {
    const older = deferred<ReportInventory>();
    const olderApi = fakeReportApi();
    vi.mocked(olderApi.getReports).mockReturnValue(older.promise);
    const newer = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      display_name: "第二份报告",
      filename: "第二份报告-草稿.md",
    };
    const newerApi = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [newer] },
      quality: passedQuality(SECOND_DRAFT_ID),
    });
    const { rerender } = render(<ReportCenter api={olderApi} onBack={vi.fn()} />);

    rerender(<ReportCenter api={newerApi} onBack={vi.fn()} />);
    expect(await screen.findByRole("button", { name: /第二份报告-草稿\.md/ })).toBeVisible();
    await act(async () => {
      older.resolve(inventoryWithOneDraft());
      await older.promise;
    });

    await waitFor(() => {
      expect(screen.queryByRole("button", { name: /智能体评估方法-草稿\.md/ })).not.toBeInTheDocument();
    });
  });

  it("removes only the completed draft when fallback inventory is needed", async () => {
    const user = userEvent.setup();
    const sameDisplayName = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      filename: "另一份草稿.md",
    };
    const api = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [DRAFT, sameDisplayName] },
    });
    vi.mocked(api.getReports)
      .mockResolvedValueOnce({ ...inventoryWithOneDraft(), drafts: [DRAFT, sameDisplayName] })
      .mockRejectedValueOnce(new ApiError(503, "report_inventory_unavailable"));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");

    await user.click(screen.getByRole("button", { name: "完成报告" }));
    await user.click(screen.getByRole("button", { name: "确认完成" }));

    expect(await screen.findByRole("tab", { name: "草稿 1" })).toBeInTheDocument();
  });

  it("reports Obsidian open success and a recoverable failure", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.openReport)
      .mockResolvedValueOnce({ opened: true })
      .mockRejectedValueOnce(new ApiError(503, "report_open_unavailable"));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    const open = screen.getByRole("button", { name: "在 Obsidian 中打开" });

    await user.click(open);
    expect(await screen.findByText("已在 Obsidian 中打开")).toBeInTheDocument();
    await user.click(open);
    expect(await screen.findByText("打开功能暂不可用")).toBeInTheDocument();
    expect(open).toBeEnabled();
  });

  it("retries a completed report audit", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi({ inventory: completedInventory() });
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("暂无草稿报告");
    await user.click(screen.getByRole("tab", { name: "已完成 1" }));

    await user.click(screen.getByRole("button", { name: "重新审计" }));

    await waitFor(() => expect(api.auditReport).toHaveBeenCalledWith(COMPLETED_ID));
    expect(await screen.findByText("仍有旧草稿反向链接")).toBeInTheDocument();
  });

  it("releases an invalidated audit action without letting its finalizer clear a newer one", async () => {
    const user = userEvent.setup();
    const firstAudit = deferred<ReportFollowupReady>();
    const secondAudit = deferred<ReportFollowupReady>();
    const other = {
      ...COMPLETED,
      id: "f".repeat(64),
      display_name: "第二份完成报告",
      filename: "第二份完成报告.md",
    };
    const api = fakeReportApi({
      inventory: { ...completedInventory(), completed: [COMPLETED, other] },
    });
    vi.mocked(api.auditReport)
      .mockReturnValueOnce(firstAudit.promise)
      .mockReturnValueOnce(secondAudit.promise);
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("暂无草稿报告");
    await user.click(screen.getByRole("tab", { name: "已完成 2" }));
    await user.click(screen.getByRole("button", { name: "重新审计" }));

    await user.click(screen.getByRole("button", { name: /第二份完成报告\.md/ }));
    const audit = screen.getByRole("button", { name: "重新审计" });
    expect(audit).toBeEnabled();

    await user.click(audit);
    expect(audit).toBeDisabled();
    await act(async () => {
      firstAudit.resolve(pendingFollowup());
      await firstAudit.promise;
    });
    expect(audit).toBeDisabled();
    await act(async () => {
      secondAudit.resolve(pendingFollowup());
      await secondAudit.promise;
    });
    expect(audit).toBeEnabled();
  });

  it("suppresses a late audit response after selecting another completed report", async () => {
    const user = userEvent.setup();
    const lateAudit = deferred<ReportFollowupReady>();
    const other = {
      ...COMPLETED,
      id: "f".repeat(64),
      display_name: "第二份完成报告",
      filename: "第二份完成报告.md",
    };
    const api = fakeReportApi({
      inventory: { ...completedInventory(), completed: [COMPLETED, other] },
    });
    vi.mocked(api.auditReport).mockReturnValue(lateAudit.promise);
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("暂无草稿报告");
    await user.click(screen.getByRole("tab", { name: "已完成 2" }));
    await user.click(screen.getByRole("button", { name: "重新审计" }));

    await user.click(screen.getByRole("button", { name: /第二份完成报告\.md/ }));
    lateAudit.resolve(pendingFollowup());

    await waitFor(() => expect(screen.getByText("尚未运行本次审计")).toBeInTheDocument());
    expect(screen.queryByText("仍有旧草稿反向链接")).not.toBeInTheDocument();
  });

  it("closes confirmation when a refresh removes the selected draft", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    vi.mocked(api.getReports)
      .mockResolvedValueOnce(inventoryWithOneDraft())
      .mockResolvedValueOnce({ ...inventoryWithOneDraft(), drafts: [] });
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    await user.click(screen.getByRole("button", { name: "完成报告" }));

    await user.click(screen.getByRole("button", { name: "刷新报告清单" }));

    expect(await screen.findByText("暂无草稿报告")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(api.completeReport).not.toHaveBeenCalled();
  });

  it("restores focus after closing the completion dialog", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    const complete = screen.getByRole("button", { name: "完成报告" });
    await user.click(complete);
    expect(screen.getByRole("button", { name: "取消" })).toHaveFocus();

    await user.keyboard("{Escape}");

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(complete).toHaveFocus();
  });

  it("traps keyboard focus inside the completion dialog", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    await user.click(screen.getByRole("button", { name: "完成报告" }));
    const cancel = screen.getByRole("button", { name: "取消" });
    const confirm = screen.getByRole("button", { name: "确认完成" });
    expect(cancel).toHaveFocus();

    await user.tab({ shift: true });
    expect(confirm).toHaveFocus();
    await user.tab();
    expect(cancel).toHaveFocus();
  });

  it("keeps the confirmation dialog locked while completion is in flight", async () => {
    const user = userEvent.setup();
    const pending = deferred<ReportCompletionResult>();
    const api = fakeReportApi();
    vi.mocked(api.completeReport).mockReturnValue(pending.promise);
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    await user.click(screen.getByRole("button", { name: "完成报告" }));
    await user.click(screen.getByRole("button", { name: "确认完成" }));

    await user.keyboard("{Escape}");

    expect(screen.getByRole("dialog", { name: "确认完成报告" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "取消" })).toBeDisabled();
    pending.resolve(completion());
  });

  it("uses explicit text labels instead of color alone", async () => {
    const api = fakeReportApi({ quality: failedQuality() });
    render(<ReportCenter api={api} onBack={vi.fn()} />);

    expect(await screen.findByRole("status", { name: "质量状态" })).toHaveTextContent(
      "质量检查未通过",
    );
    expect(screen.getByText("缺少参考资料")).toBeVisible();
  });

  it("keeps the selected report session when its row is clicked again", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi();
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    await user.click(screen.getByRole("button", { name: new RegExp(DRAFT.filename) }));
    expect(api.checkReport).toHaveBeenCalledTimes(1);
    expect(screen.getByText("已通过")).toBeVisible();
  });

  it("restores cached report status after switching away and back", async () => {
    const user = userEvent.setup();
    const other = {
      ...DRAFT,
      id: SECOND_DRAFT_ID,
      display_name: "第二份报告",
      filename: "第二份报告-草稿.md",
    };
    const api = fakeReportApi({
      inventory: { ...inventoryWithOneDraft(), drafts: [DRAFT, other] },
    });
    vi.mocked(api.checkReport).mockImplementation(async (id) =>
      id === DRAFT_ID ? passedQuality() : failedQuality(),
    );
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    await screen.findByText("质量检查已通过");
    await user.click(screen.getByRole("button", { name: new RegExp(other.filename) }));
    await screen.findByText("质量检查未通过");
    await user.click(screen.getByRole("button", { name: new RegExp(DRAFT.filename) }));
    expect(screen.getByText("质量检查已通过")).toBeVisible();
    expect(api.checkReport).toHaveBeenCalledTimes(2);
  });

  it("implements roving keyboard tabs with matching tabpanel semantics", async () => {
    const user = userEvent.setup();
    const api = fakeReportApi({
      inventory: { drafts: [DRAFT], completed: [COMPLETED], read_at: "2026-07-28T02:06:00Z" },
    });
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    const draftTab = await screen.findByRole("tab", { name: "草稿 1" });
    const completedTab = screen.getByRole("tab", { name: "已完成 1" });
    expect(draftTab).toHaveAttribute("tabindex", "0");
    expect(completedTab).toHaveAttribute("tabindex", "-1");
    expect(draftTab).toHaveAttribute("aria-controls", "report-panel");
    expect(completedTab).toHaveAttribute("aria-controls", "report-panel");
    draftTab.focus();
    await user.keyboard("{ArrowRight}");
    expect(completedTab).toHaveFocus();
    expect(completedTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveAttribute("id", "report-panel");
    expect(screen.getByRole("tabpanel")).toHaveAttribute(
      "aria-labelledby",
      "report-tab-completed",
    );
  });

  it.each([
    ["report_evidence_unavailable", "证据不可用"],
    ["report_changed", "状态已变化"],
    ["report_center_failed", "操作失败"],
  ])("shows the %s row status", async (code, label) => {
    const api = fakeReportApi();
    vi.mocked(api.checkReport).mockRejectedValue(new ApiError(503, code));
    render(<ReportCenter api={api} onBack={vi.fn()} />);
    expect(await screen.findByText(label)).toBeVisible();
  });
});
