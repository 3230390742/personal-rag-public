import type { ChatMessage } from "./types";

export interface RetrievalSourcesPanelProps {
  message?: ChatMessage;
  onClose: () => void;
  onLoadPreviews?: (responseId: string) => void;
}

export default function RetrievalSourcesPanel({
  message,
  onClose,
  onLoadPreviews,
}: RetrievalSourcesPanelProps) {
  const sources = message?.sources ?? [];
  const responseId = message?.responseId;
  const sourcePreviews = message?.sourcePreviews;
  const previewLoading = message?.previewLoading;
  const previewError = message?.previewError;

  return (
    <aside aria-label="检索资料" className="retrieval-panel" id="retrieval-sidebar">
      <div className="retrieval-panel-head">
        <strong>检索资料 · {sources.length}</strong>
        <button aria-label="隐藏检索资料侧边栏" onClick={onClose} type="button">
          ›
        </button>
      </div>
      <div className="retrieval-sources-list">
        {sources.length === 0 ? (
          <p className="retrieval-empty">当前对话暂无检索资料</p>
        ) : sources.map((source, index) => (
          <details
            className="cite"
            key={source.chunk_id}
            onToggle={(event) => {
              if (
                event.currentTarget.open &&
                responseId &&
                !sourcePreviews &&
                !previewLoading &&
                !previewError
              ) {
                onLoadPreviews?.(responseId);
              }
            }}
          >
            <summary>
              <span className="num">{index + 1}</span>
              <span>来源 {index + 1}</span>
              {source.locator && <span>{source.locator}</span>}
              <span className="score">
                相关度 {(source.relevance_score ?? source.score).toFixed(2)}
              </span>
            </summary>
            <div className="snippet">
              chunk {source.chunk_id} / doc {source.document_id_hash.slice(0, 12)}
              {previewLoading && <div>正在加载来源预览…</div>}
              {previewError && <div className="preview-error">{previewError}</div>}
              {sourcePreviews
                ?.filter((item) => item.ordinal === index)
                .map((item) => (
                  <div className="source-preview-text" key={item.ordinal}>
                    {item.excerpt}
                  </div>
                ))}
            </div>
          </details>
        ))}
      </div>
    </aside>
  );
}
