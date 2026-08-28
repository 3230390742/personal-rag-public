import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import RetrievalSourcesPanel from "./RetrievalSourcesPanel";
import type { ChatMessage, SourcePreview } from "./types";

const preview: SourcePreview = {
  response_id: "r1",
  ordinal: 0,
  profile: "ai_research",
  chunk_id: "chunk-1",
  document_id_hash: "d".repeat(64),
  locator: "## 证据",
  vector_score: 0.7,
  rerank_score: 0.88,
  relevance_score: 0.88,
  excerpt: "evidence",
};

function sourceMessage(overrides: Partial<ChatMessage> = {}): ChatMessage {
  return {
    role: "assistant",
    profile: "ai_research",
    content: "answer",
    responseId: "r1",
    sources: [
      {
        chunk_id: preview.chunk_id,
        document_id_hash: preview.document_id_hash,
        locator: preview.locator,
        score: preview.relevance_score,
        vector_score: preview.vector_score,
        rerank_score: preview.rerank_score,
        relevance_score: preview.relevance_score,
      },
    ],
    ...overrides,
  };
}

describe("RetrievalSourcesPanel", () => {
  it("renders safe source metadata and loads previews only on expansion", async () => {
    const user = userEvent.setup();
    const load = vi.fn();
    const view = render(
      <RetrievalSourcesPanel
        message={sourceMessage()}
        onLoadPreviews={load}
        onClose={vi.fn()}
      />,
    );

    expect(screen.getByRole("complementary", { name: "检索资料" })).toBeInTheDocument();
    expect(screen.getByText("检索资料 · 1")).toBeInTheDocument();
    expect(screen.getByText("来源 1")).toBeInTheDocument();
    expect(screen.getByText("## 证据")).toBeInTheDocument();
    expect(screen.getByText("相关度 0.88")).toBeInTheDocument();
    expect(screen.getByText(/chunk-1/)).toBeInTheDocument();
    expect(screen.getByText(/dddddddddddd/)).toBeInTheDocument();
    expect(load).not.toHaveBeenCalled();

    await user.click(screen.getByText("来源 1"));
    expect(load).toHaveBeenCalledWith("r1");

    view.rerender(
      <RetrievalSourcesPanel
        message={sourceMessage({
          sourcePreviews: [{ ...preview, excerpt: "**not bold** <script>x</script>" }],
        })}
        onLoadPreviews={load}
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByText("**not bold** <script>x</script>")).toBeInTheDocument();
    expect(document.querySelector("script")).toBeNull();
    expect(screen.queryByText("not bold", { selector: "strong" })).toBeNull();
  });

  it("closes the visible panel and renders an empty state without sources", async () => {
    const user = userEvent.setup();
    const close = vi.fn();
    const view = render(
      <RetrievalSourcesPanel
        message={sourceMessage()}
        onClose={close}
      />,
    );

    expect(screen.getByRole("complementary", { name: "检索资料" })).toHaveAttribute(
      "id",
      "retrieval-sidebar",
    );
    await user.click(screen.getByRole("button", { name: "隐藏检索资料侧边栏" }));
    expect(close).toHaveBeenCalledTimes(1);

    view.rerender(<RetrievalSourcesPanel message={undefined} onClose={close} />);
    expect(screen.getByText("当前对话暂无检索资料")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "隐藏检索资料侧边栏" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /展开检索资料/ })).not.toBeInTheDocument();
  });
});
