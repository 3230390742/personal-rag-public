import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import type { ChatMessage, ChatTiming, ResponseFeedback } from "./types";

function seconds(ms: number): string {
  return (ms / 1000).toFixed(2);
}

function timingLabel(timing: ChatTiming): string {
  const first =
    timing.first_token_ms == null ? "" : ` · 首字 ${seconds(timing.first_token_ms)}s`;
  return `检索 ${seconds(timing.retrieval_ms)}s${first} · 总计 ${seconds(timing.total_ms)}s`;
}

export default function Message({
  message,
  onDeposit,
  onFeedback,
}: {
  message: ChatMessage;
  onDeposit?: () => void;
  onFeedback?: (responseId: string, feedback: ResponseFeedback) => void;
}) {
  const isUser = message.role === "user";
  const feedback = message.feedback ?? {
    helpful: null,
    citation_inaccurate: null,
  };
  const canDeposit =
    !isUser &&
    message.profile === "ai_research" &&
    !!message.content.trim() &&
    !message.streaming &&
    !message.error &&
    !message.depositedPath;
  const canGiveFeedback =
    !isUser &&
    !message.streaming &&
    !message.error &&
    !!message.responseId &&
    message.timing?.observation_saved === true;

  return (
    <div className={`msg ${message.role}`}>
      <div className="who">
        {isUser ? "你" : "知识库"}
        {!isUser && message.answerMode === "hybrid" && <span className="badge">混合回答</span>}
        {!isUser && message.responseMode && (
          <span className="badge">
            {message.responseMode === "deep" ? "深度回答" : "快速回答"}
          </span>
        )}
        {!isUser && message.streamingCapability && (
          <span className="badge">
            {message.streamingCapability === "buffered" ? "整段返回" : "流式返回"}
          </span>
        )}
      </div>

      {!isUser && message.reasoning && (
        <details className="think" open={!!message.streaming && !message.content}>
          <summary>推理过程</summary>
          <div className="think-body">{message.reasoning}</div>
        </details>
      )}

      {!isUser && message.streaming && !message.content && message.progress && (
        <div className="progress-row" role="status">
          {message.progress.label}
        </div>
      )}

      {message.error ? (
        <div className="err">{message.error}</div>
      ) : (
        <div className="bubble">
          {isUser ? (
            message.content
          ) : (
            <>
              <ReactMarkdown remarkPlugins={[remarkGfm]}>{message.content}</ReactMarkdown>
              {message.streaming && <span className="cursor" />}
            </>
          )}
        </div>
      )}

      {!isUser && !message.streaming && message.timing && (
        <div className="timing-row">{timingLabel(message.timing)}</div>
      )}

      {canGiveFeedback && message.responseId && (
        <div className="feedback-wrap">
          <div className="feedback-row" aria-label="回答反馈">
            <button
              aria-pressed={feedback.helpful === true}
              className={feedback.helpful === true ? "feedback selected" : "feedback"}
              disabled={message.feedbackSaving || !onFeedback}
              onClick={() =>
                onFeedback?.(message.responseId!, {
                  helpful: feedback.helpful === true ? null : true,
                  citation_inaccurate: feedback.citation_inaccurate,
                })
              }
              type="button"
            >
              有帮助
            </button>
            <button
              aria-pressed={feedback.citation_inaccurate === true}
              className={
                feedback.citation_inaccurate === true ? "feedback selected" : "feedback"
              }
              disabled={message.feedbackSaving || !onFeedback}
              onClick={() =>
                onFeedback?.(message.responseId!, {
                  helpful: feedback.helpful,
                  citation_inaccurate:
                    feedback.citation_inaccurate === true ? null : true,
                })
              }
              type="button"
            >
              引用不准确
            </button>
          </div>
          {message.feedbackError && (
            <div className="feedback-error">反馈保存失败，请重试。</div>
          )}
        </div>
      )}

      {!isUser && (
        <div className="deposit-row">
          {canDeposit && (
            <button
              className="deposit"
              disabled={message.depositing}
              onClick={onDeposit}
              type="button"
            >
              {message.depositing ? "沉淀中..." : "沉淀到 Obsidian"}
            </button>
          )}
          {message.depositedPath && (
            <span className="deposit-ok">已沉淀到 Obsidian：{message.depositedPath}</span>
          )}
          {message.depositError && <span className="deposit-error">{message.depositError}</span>}
        </div>
      )}

    </div>
  );
}
