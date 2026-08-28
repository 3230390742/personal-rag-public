export class PluginError extends Error {
  constructor(message) {
    super(message);
    this.name = "PluginError";
  }
}

export const MESSAGES = {
  notRunning:
    "知识库未启动。请先运行「启动知识库.cmd」或桌面应用，确认 http://127.0.0.1:8010 可访问后再重试。",
  retrievalUnavailable: "知识库已开，但检索还没就绪，稍后再试。",
  searchHttp: (status) => `知识库检索失败（HTTP ${status}）。`,
  readDenied: "只能读取知识库中的研究笔记（来源、知识、选题、报告、复盘）。",
  notFound: "找不到该笔记，请用 search_ai_knowledge 返回的 source_path。",
  loopbackOnly: "知识库地址只允许本机回环（127.0.0.1 / localhost）。",
  emptyQuery: "query 不能为空。",
  emptyPath: "relative_path 不能为空。",
};
