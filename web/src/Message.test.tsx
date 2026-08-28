import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import Message from "./Message";
import type { ChatMessage, SourcePreview } from "./types";

const preview: SourcePreview = {
  response_id: "r1",
  ordinal: 0,
  profile: "ai_research",
  chunk_id: "c1",
  document_id_hash: "d".repeat(64),
  locator: "section-1",
  vector_score: 0.7,
  rerank_score: 0.88,
  relevance_score: 0.88,
  excerpt: "evidence",
};

function completeMessage(overrides: Partial<ChatMessage> = {}): ChatMessage {
  return {
    role: "assistant",
    profile: "ai_research",
    content: "answer",
    streaming: false,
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
    timing: {
      response_id: "r1",
      runtime_wait_ms: 0,
      query_expansion_ms: 0,
      vector_search_ms: 10,
      rerank_ms: 0,
      retrieval_ms: 10,
      provider_setup_ms: 0,
      first_token_ms: 20,
      total_ms: 30,
      cache_hit: false,
      rerank_applied: false,
      observation_saved: true,
      observation_error_code: null,
      generated: true,
    },
    feedback: { helpful: null, citation_inaccurate: null },
    ...overrides,
  };
}

describe("Message", () => {
  it("shows progress before answer text and timing after completion", () => {
    const { rerender } = render(
      <Message
        message={{
          role: "assistant",
          content: "",
          streaming: true,
          progress: {
            stage: "runtime",
            label: "正在加载检索运行时",
            response_id: "r1",
          },
        }}
      />,
    );

    expect(screen.getByText("正在加载检索运行时")).toBeInTheDocument();

    rerender(
      <Message
        message={{
          role: "assistant",
          content: "回",
          streaming: true,
          progress: {
            stage: "generation",
            label: "正在生成回答",
            response_id: "r1",
          },
        }}
      />,
    );
    expect(screen.queryByText("正在生成回答")).not.toBeInTheDocument();

    rerender(
      <Message
        message={{
          role: "assistant",
          content: "回答",
          streaming: false,
          timing: {
            response_id: "r1",
            runtime_wait_ms: 10,
            query_expansion_ms: 0,
            vector_search_ms: 80,
            rerank_ms: 0,
            retrieval_ms: 80,
            provider_setup_ms: 0,
            first_token_ms: 4200,
            total_ms: 4900,
            cache_hit: false,
            rerank_applied: false,
            observation_saved: false,
            observation_error_code: null,
            generated: true,
          },
        }}
      />,
    );

    expect(screen.queryByText("正在加载检索运行时")).not.toBeInTheDocument();
    expect(screen.getByText("检索 0.08s · 首字 4.20s · 总计 4.90s")).toBeInTheDocument();
  });

  it("renders a hybrid answer badge", () => {
    const message: ChatMessage = {
      role: "assistant",
      content: "回答",
      answerMode: "hybrid",
    };

    render(<Message message={message} />);

    expect(screen.getByText("混合回答")).toBeInTheDocument();
  });

  it("does not render retrieval sources inside the answer message", () => {
    const message: ChatMessage = {
      role: "assistant",
      content: "可用这个资料写报告。",
      sources: [
        {
          chunk_id: "chunk-1",
          document_id_hash: "d".repeat(64),
          locator: "## 证据",
          score: 0.91,
          vector_score: 0.7,
          rerank_score: 0.91,
          relevance_score: 0.91,
        },
      ],
    };

    render(<Message message={message} />);

    expect(screen.queryByText("来源 1")).not.toBeInTheDocument();
    expect(screen.queryByText("## 证据")).not.toBeInTheDocument();
    expect(screen.queryByText(/chunk-1/)).not.toBeInTheDocument();
  });

  it("selects and cancels both feedback flags", async () => {
    const user = userEvent.setup();
    const update = vi.fn();
    const view = render(
      <Message message={completeMessage()} onFeedback={update} />,
    );

    await user.click(screen.getByRole("button", { name: "有帮助" }));
    expect(update).toHaveBeenLastCalledWith("r1", {
      helpful: true,
      citation_inaccurate: null,
    });

    view.rerender(
      <Message
        message={completeMessage({
          feedback: { helpful: true, citation_inaccurate: null },
        })}
        onFeedback={update}
      />,
    );
    await user.click(screen.getByRole("button", { name: "有帮助" }));
    expect(update).toHaveBeenLastCalledWith("r1", {
      helpful: null,
      citation_inaccurate: null,
    });

    view.rerender(
      <Message message={completeMessage()} onFeedback={update} />,
    );
    await user.click(screen.getByRole("button", { name: "引用不准确" }));
    expect(update).toHaveBeenLastCalledWith("r1", {
      helpful: null,
      citation_inaccurate: true,
    });
  });

  it("whitelists feedback callback payload fields", async () => {
    const user = userEvent.setup();
    const update = vi.fn();
    const runtimeFeedback = {
      helpful: null,
      citation_inaccurate: null,
      raw_error_detail: "must not leave the component",
    } as ChatMessage["feedback"];

    render(
      <Message
        message={completeMessage({ feedback: runtimeFeedback })}
        onFeedback={update}
      />,
    );

    await user.click(screen.getByRole("button", { name: "有帮助" }));

    expect(update).toHaveBeenCalledWith("r1", {
      helpful: true,
      citation_inaccurate: null,
    });
  });

  it("disables feedback while saving and preserves selected error state", () => {
    const rawError = "SQLITE_BUSY: C:\\private\\chat.sqlite";
    render(
      <Message
        message={completeMessage({
          feedback: { helpful: true, citation_inaccurate: null },
          feedbackSaving: true,
          feedbackError: rawError,
        })}
        onFeedback={vi.fn()}
      />,
    );

    expect(screen.getByRole("button", { name: "有帮助" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "有帮助" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByRole("button", { name: "引用不准确" })).toBeDisabled();
    expect(screen.getByText("反馈保存失败，请重试。")).toBeInTheDocument();
    expect(screen.queryByText(rawError)).not.toBeInTheDocument();
  });

  it("hides feedback when the local observation was not saved", () => {
    render(
      <Message
        message={completeMessage({
          timing: { ...completeMessage().timing!, observation_saved: false },
        })}
        onFeedback={vi.fn()}
      />,
    );

    expect(screen.queryByRole("button", { name: "有帮助" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "引用不准确" })).not.toBeInTheDocument();
  });

  it("renders effective response mode and buffered capability badges", () => {
    const message: ChatMessage = {
      role: "assistant",
      content: "回答",
      responseMode: "deep",
      streamingCapability: "buffered",
    };

    render(<Message message={message} />);

    expect(screen.getByText("深度回答")).toBeInTheDocument();
    expect(screen.getByText("整段返回")).toBeInTheDocument();
    expect(screen.queryByText("流式返回")).toBeNull();
  });

  it("shows deposit button for completed ai research assistant answers", async () => {
    const user = userEvent.setup();
    const onDeposit = vi.fn();
    const message: ChatMessage = {
      role: "assistant",
      profile: "ai_research",
      question: "怎么写 AI 报告？",
      sessionId: "s1",
      content: "回答",
      answerMode: "hybrid",
    };

    render(<Message message={message} onDeposit={onDeposit} />);

    await user.click(screen.getByRole("button", { name: "沉淀到 Obsidian" }));
    expect(onDeposit).toHaveBeenCalledTimes(1);
  });

  it("hides deposit button for users streaming errors and personal memory answers", () => {
    const base: ChatMessage = {
      role: "assistant",
      profile: "ai_research",
      question: "问题",
      content: "回答",
      answerMode: "hybrid",
    };

    const { rerender } = render(<Message message={{ ...base, role: "user" }} />);
    expect(screen.queryByRole("button", { name: "沉淀到 Obsidian" })).not.toBeInTheDocument();

    rerender(<Message message={{ ...base, streaming: true }} />);
    expect(screen.queryByRole("button", { name: "沉淀到 Obsidian" })).not.toBeInTheDocument();

    rerender(<Message message={{ ...base, error: "失败" }} />);
    expect(screen.queryByRole("button", { name: "沉淀到 Obsidian" })).not.toBeInTheDocument();

    rerender(<Message message={{ ...base, profile: "personal_memory" }} />);
    expect(screen.queryByRole("button", { name: "沉淀到 Obsidian" })).not.toBeInTheDocument();
  });

  it("shows deposit progress success and error states", () => {
    const base: ChatMessage = {
      role: "assistant",
      profile: "ai_research",
      question: "问题",
      content: "回答",
      answerMode: "hybrid",
    };

    const { rerender } = render(<Message message={{ ...base, depositing: true }} />);
    expect(screen.getByRole("button", { name: "沉淀中..." })).toBeDisabled();

    rerender(<Message message={{ ...base, depositedPath: "00_Inbox/AI沉淀/a.md" }} />);
    expect(screen.getByText("已沉淀到 Obsidian：00_Inbox/AI沉淀/a.md")).toBeInTheDocument();

    rerender(<Message message={{ ...base, depositError: "写入失败" }} />);
    expect(screen.getByText("写入失败")).toBeInTheDocument();
  });
});
