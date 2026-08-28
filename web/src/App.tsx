import { useEffect, useMemo, useRef, useState } from "react";
import * as defaultApi from "./api";
import type { Memory, ReportApi } from "./api";
import Background from "./Background";
import Message from "./Message";
import { ReportCenter } from "./ReportCenter";
import RetrievalSourcesPanel from "./RetrievalSourcesPanel";
import type {
  AnswerMode,
  ChatEvent,
  ChatMessage,
  ChatSessionDetail,
  ChatSessionSummary,
  DepositBody,
  DepositResult,
  ModelProviderConfig,
  ModelProviderPreset,
  ModelProviderPublic,
  ModelProviderRegistry,
  ProfileName,
  ProviderKind,
  ProviderModelsResult,
  ProviderTestResult,
  ReasoningEffort,
  ResponseFeedback,
  ResponseMode,
  RuntimeReloadResult,
  Status,
} from "./types";

interface Api extends ReportApi {
  getStatus: () => Promise<Status>;
  getSessions: () => Promise<{ sessions: ChatSessionSummary[] }>;
  createSession: (body: { profile: ProfileName; title?: string }) => Promise<ChatSessionSummary>;
  getSession: (id: string) => Promise<ChatSessionDetail>;
  deleteSession: (id: string) => Promise<{ deleted: boolean }>;
  deposit: (body: DepositBody) => Promise<DepositResult>;
  streamChat: (body: defaultApi.ChatBody, signal?: AbortSignal) => AsyncGenerator<ChatEvent>;
  getTriagePreview: () => Promise<{
    items: Array<{
      path: string;
      grade: string;
      score: number;
      reason: string;
      target_dir: string;
      error: string;
    }>;
  }>;
  applyTriage: () => Promise<{ moved: number; skipped: number }>;
  generateDraft: (days?: number) => Promise<{ path: string; week_label: string }>;
  getMemories: () => Promise<{ memories: Memory[] }>;
  upsertMemory: (key: string, value: string) => Promise<{ ok: boolean }>;
  deleteMemory: (key: string) => Promise<{ deleted: boolean }>;
  getModelProviders: () => Promise<ModelProviderRegistry>;
  setActiveProvider: (providerId: string) => Promise<ModelProviderRegistry>;
  saveModelProviders: (body: {
    active_provider: string;
    providers: ModelProviderConfig[];
  }) => Promise<ModelProviderRegistry>;
  saveProviderKey: (providerId: string, apiKey: string) => Promise<ModelProviderRegistry>;
  fetchProviderModels: (providerId: string) => Promise<ProviderModelsResult>;
  testModelProvider: (providerId: string) => Promise<ProviderTestResult>;
  reloadRuntimeConfig: () => Promise<RuntimeReloadResult>;
  getSourcePreviews?: typeof defaultApi.getSourcePreviews;
  setResponseFeedback?: typeof defaultApi.setResponseFeedback;
}

type AppSurface = "chat" | "reports";

const PROFILES: { name: ProfileName; label: string }[] = [
  { name: "ai_research", label: "AI 研究" },
  { name: "personal_memory", label: "个人记忆" },
  { name: "ai_activity", label: "AI 任务" },
];

const PROVIDER_KIND_OPTIONS: { value: ProviderKind; label: string }[] = [
  { value: "openai_responses", label: "OpenAI Responses" },
  { value: "openai_chat_compatible", label: "OpenAI Chat 兼容" },
  { value: "anthropic_messages", label: "Anthropic Messages" },
  { value: "local_openai_compatible", label: "本地 OpenAI 兼容" },
];

const REASONING_EFFORT_OPTIONS: { value: "" | ReasoningEffort; label: string }[] = [
  { value: "", label: "默认" },
  { value: "low", label: "low" },
  { value: "medium", label: "medium" },
  { value: "high", label: "high" },
];

const DEEPSEEK_MAX_REASONING_EFFORT_OPTION: {
  value: ReasoningEffort;
  label: string;
} = { value: "max", label: "max" };

const PROTECTED_PROVIDER_IDS = new Set(["deepseek"]);
const THREAD_BOTTOM_TOLERANCE = 48;

type ProviderDraft = ModelProviderConfig & Pick<ModelProviderPublic, "api_key_configured">;

function toChatMessages(session: ChatSessionDetail): ChatMessage[] {
  return session.messages.map((message, index) => {
    const previousUser = [...session.messages.slice(0, index)]
      .reverse()
      .find((item) => item.role === "user");
    return {
      role: message.role,
      profile: message.profile,
      content: message.content,
      sources: message.sources.length > 0 ? message.sources : undefined,
      reasoning: message.reasoning || undefined,
      error: message.error || undefined,
      sessionId: message.session_id,
      question: message.role === "assistant" ? previousUser?.content : undefined,
      responseId: message.response_id ?? undefined,
      timing: message.timing ?? undefined,
      feedback: message.feedback,
    };
  });
}

function uniqueSessions(items: ChatSessionSummary[]): ChatSessionSummary[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });
}

const FALLBACK_PROVIDER_REGISTRY: ModelProviderRegistry = {
  active_provider: "deepseek",
  providers: [
    {
      id: "deepseek",
      name: "DeepSeek",
      kind: "openai_responses",
      base_url: "https://api.deepseek.com",
      api_key_env: "DEEPSEEK_API_KEY",
      default_model: "deepseek-chat",
      supports_reasoning_effort: true,
      supports_model_discovery: true,
      api_key_configured: false,
    },
  ],
  presets: [
    {
      id: "openai",
      name: "OpenAI",
      kind: "openai_responses",
      base_url: "https://api.openai.com/v1",
      api_key_env: "OPENAI_API_KEY",
      default_model: "gpt-4o",
      supports_reasoning_effort: true,
      supports_model_discovery: true,
    },
  ],
};

function normalizeProviderRegistry(registry: ModelProviderRegistry): ModelProviderRegistry {
  return {
    active_provider: registry.active_provider,
    providers: registry.providers,
    presets: registry.presets ?? [],
  };
}

function providerDraftToConfig(provider: ProviderDraft): ModelProviderConfig {
  return {
    id: provider.id.trim(),
    name: provider.name.trim(),
    kind: provider.kind,
    base_url: provider.base_url.trim(),
    api_key_env: provider.api_key_env.trim(),
    default_model: provider.default_model.trim(),
    reasoning_model: provider.reasoning_model?.trim() || undefined,
    reasoning_effort: provider.supports_reasoning_effort
      ? provider.reasoning_effort || undefined
      : undefined,
    supports_reasoning_effort: provider.supports_reasoning_effort,
    supports_model_discovery: provider.supports_model_discovery,
  };
}

function providerConfigToDraft(provider: ModelProviderConfig): ProviderDraft {
  return {
    ...provider,
    api_key_configured: false,
  };
}

function uniqueProviderId(baseId: string, providers: ProviderDraft[]): string {
  const cleaned = (baseId || "custom").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
  const seed = cleaned || "custom";
  const taken = new Set(providers.map((provider) => provider.id));
  if (!taken.has(seed)) return seed;
  let index = 2;
  while (taken.has(`${seed}-${index}`)) index += 1;
  return `${seed}-${index}`;
}

function providerIsValid(provider: ProviderDraft): boolean {
  return Boolean(
    provider.id.trim() &&
      provider.name.trim() &&
      provider.base_url.trim() &&
      provider.api_key_env.trim() &&
      provider.default_model.trim(),
  );
}

function ObsidianLogoIcon({ className = "brand-icon" }: { className?: string }) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      height="30"
      viewBox="0 0 30 30"
      width="30"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <defs>
        {/* 高对比度极光紫到日落暖金流光大跨度渐变 */}
        <linearGradient id="obs-vivid-bg" x1="0" y1="0" x2="30" y2="30" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#7c3aed" />
          <stop offset="35%" stopColor="#c026d3" />
          <stop offset="68%" stopColor="#f43f5e" />
          <stop offset="100%" stopColor="#f97316" />
        </linearGradient>

        {/* 顶部柔和暖金高光 */}
        <linearGradient id="obs-vivid-sheen" x1="0" y1="0" x2="30" y2="16" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.45" />
          <stop offset="50%" stopColor="#ffffff" stopOpacity="0.1" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>

        {/* 晶体各切面强对比渐变 */}
        <linearGradient id="obs-top-facet" x1="15" y1="5" x2="15" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#fed7aa" stopOpacity="0.8" />
        </linearGradient>

        <linearGradient id="obs-left-facet" x1="8" y1="10" x2="15" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ddd6fe" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#8b5cf6" stopOpacity="0.4" />
        </linearGradient>

        <linearGradient id="obs-right-facet" x1="22" y1="10" x2="15" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fecdd3" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.4" />
        </linearGradient>

        <linearGradient id="obs-bottom-facet" x1="15" y1="14" x2="15" y2="25" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.4" />
          <stop offset="100%" stopColor="#fb923c" stopOpacity="0.15" />
        </linearGradient>

        <filter id="obs-vivid-shadow" x="-20%" y="-15%" width="140%" height="140%">
          <feDropShadow dx="0" dy="2.5" stdDeviation="3" floodColor="#7c3aed" floodOpacity="0.45" />
        </filter>
      </defs>

      {/* 高饱和渐变微圆角基底 */}
      <rect width="30" height="30" rx="8.5" fill="url(#obs-vivid-bg)" filter="url(#obs-vivid-shadow)" />

      {/* 顶部弧形晶透玻璃高光 */}
      <path d="M2 9C2 5.13401 5.13401 2 9 2H21C24.866 2 28 5.13401 28 9V13C28 13 19 16 15 16C11 16 2 13 2 13V9Z" fill="url(#obs-vivid-sheen)" />

      {/* 内边框反光 */}
      <rect x="0.5" y="0.5" width="29" height="29" rx="8" stroke="rgba(255,255,255,0.4)" strokeWidth="1" />

      {/* 黑曜石立体多面晶体 */}
      {/* 顶部主切面 */}
      <polygon points="15,5.5 22,10.5 15,14.5 8,10.5" fill="url(#obs-top-facet)" />
      {/* 左侧切面 */}
      <polygon points="8,10.5 15,14.5 15,5.5" fill="url(#obs-left-facet)" />
      {/* 右侧切面 */}
      <polygon points="22,10.5 15,14.5 15,5.5" fill="url(#obs-right-facet)" />
      {/* 底部左侧大切面 */}
      <polygon points="8,10.5 15,14.5 15,24.5" fill="url(#obs-bottom-facet)" />
      {/* 底部右侧大切面 */}
      <polygon points="22,10.5 15,14.5 15,24.5" fill="rgba(255,255,255,0.2)" />

      {/* 精密高光立体棱线 */}
      <path
        d="M15 5.5L22 10.5L15 24.5L8 10.5L15 5.5Z"
        stroke="#ffffff"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <path d="M8 10.5L15 14.5L22 10.5" stroke="#ffffff" strokeWidth="1.4" strokeLinejoin="round" />
      <path d="M15 14.5V24.5" stroke="#ffffff" strokeWidth="1.4" strokeLinecap="round" />

      {/* 核心微光四芒星 */}
      <path
        d="M15 12.5L15.8 14.2L17.5 14.8L15.8 15.4L15 17.1L14.2 15.4L12.5 14.8L14.2 14.2L15 12.5Z"
        fill="#ffffff"
      />
      <circle cx="15" cy="14.8" r="1.3" fill="#ffffff" />
      <circle cx="15" cy="14.8" r="3.5" stroke="rgba(255,255,255,0.6)" strokeWidth="0.8" />
    </svg>
  );
}

function RetrievalSidebarIcon() {
  return (
    <svg
      aria-hidden="true"
      className="retrieval-sidebar-icon"
      fill="none"
      viewBox="0 0 20 20"
    >
      <rect height="14" rx="3" stroke="currentColor" width="16" x="2" y="3" />
      <path d="M13 3v14" stroke="currentColor" />
    </svg>
  );
}

export default function App({ api = defaultApi }: { api?: Api }) {
  const [surface, setSurface] = useState<AppSurface>("chat");
  const [profile, setProfile] = useState<ProfileName>("ai_research");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [sessions, setSessions] = useState<ChatSessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [asMe, setAsMe] = useState(false);
  const [responseMode, setResponseMode] = useState<ResponseMode>("fast");
  const [useLocal, setUseLocal] = useState(false);
  const [hybrid, setHybrid] = useState(true);
  const [busy, setBusy] = useState(false);
  const [triageItems, setTriageItems] = useState<
    Array<{
      path: string;
      grade: string;
      score: number;
      reason: string;
      target_dir: string;
      error: string;
    }> | null
  >(null);
  const [triageBusy, setTriageBusy] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [draftBusy, setDraftBusy] = useState(false);
  const [draftPath, setDraftPath] = useState<string | null>(null);
  const [memories, setMemories] = useState<Memory[]>([]);
  const [memoriesOpen, setMemoriesOpen] = useState(false);
  const [memoryKey, setMemoryKey] = useState("");
  const [memoryValue, setMemoryValue] = useState("");
  const [memoryBusy, setMemoryBusy] = useState(false);
  const [status, setStatus] = useState<Status | null>(null);
  const [modelSettingsOpen, setModelSettingsOpen] = useState(false);
  const [providerRegistry, setProviderRegistry] = useState<ModelProviderRegistry | null>(
    FALLBACK_PROVIDER_REGISTRY,
  );
  const [providerError, setProviderError] = useState<string | null>(null);
  const [providerDrafts, setProviderDrafts] = useState<ProviderDraft[]>(
    FALLBACK_PROVIDER_REGISTRY.providers,
  );
  const [providerSearch, setProviderSearch] = useState("");
  const [expandedProviders, setExpandedProviders] = useState<Record<string, boolean>>({});
  const [providerKeyDrafts, setProviderKeyDrafts] = useState<Record<string, string>>({});
  const [providerAction, setProviderAction] = useState<string | null>(null);
  const [providerModelOptions, setProviderModelOptions] = useState<Record<string, string[]>>({});
  const [providerMessages, setProviderMessages] = useState<Record<string, string>>({});
  const [runtimeReloadMessage, setRuntimeReloadMessage] = useState<string | null>(null);
  const [sourcesSidebarVisible, setSourcesSidebarVisible] = useState(false);
  const threadRef = useRef<HTMLDivElement>(null);
  const followThreadRef = useRef(true);
  const [showScrollToBottom, setShowScrollToBottom] = useState(false);
  const taRef = useRef<HTMLTextAreaElement>(null);
  const previewRequestsRef = useRef(new Set<string>());
  const pendingResponseSequenceRef = useRef(0);
  const reportApi = useMemo<ReportApi>(
    () => ({
      getReports: api.getReports,
      checkReport: api.checkReport,
      completeReport: api.completeReport,
      auditReport: api.auditReport,
      openReport: api.openReport,
    }),
    [api],
  );

  const currentStatus = status?.profiles?.[profile];
  const isLocalOnly = profile === "personal_memory" || profile === "ai_activity";
  const isPersonal = profile === "personal_memory";
  const localStatus = status?.local_llm;
  const localEnabledForProfile = Boolean(
    localStatus?.enabled && (!isLocalOnly || localStatus.for_personal),
  );
  const localAvailable = Boolean(localStatus?.enabled && localStatus.available);
  const effectiveUseLocal = Boolean(useLocal && localEnabledForProfile && localAvailable);
  const effectiveResponseMode: ResponseMode =
    isLocalOnly || effectiveUseLocal ? "fast" : responseMode;
  const savedProviderIds = new Set((providerRegistry?.providers ?? []).map((provider) => provider.id));
  const providerValidationError = providerRegistry ? validateProviderDrafts(providerDrafts) : null;
  const providerPresets = (providerRegistry?.presets ?? []).filter(
    (preset) => !providerDrafts.some((provider) => provider.id === preset.id),
  );
  const activeCloudLabel =
    status && !isLocalOnly
      ? [status.cloud.provider_name, status.cloud.model, status.cloud.reasoning_effort]
          .filter(Boolean)
          .join(" · ")
      : "本地检索";
  const sourcedMessage = [...messages]
    .reverse()
    .find((message) => message.role === "assistant" && (message.sources?.length ?? 0) > 0);
  const sourceCount = sourcedMessage?.sources?.length ?? 0;

  useEffect(() => {
    let alive = true;
    api.getStatus()
      .then((next) => {
        if (alive) setStatus(next);
      })
      .catch(() => {
        if (alive) setStatus(null);
      });
    api.getSessions()
      .then(({ sessions: next }) => {
        if (alive) setSessions(uniqueSessions(next));
      })
      .catch(() => {
        if (alive) setSessions([]);
      });
    api.getMemories()
      .then(({ memories: next }) => {
        if (alive) setMemories(next);
      })
      .catch(() => {});
    api.getModelProviders()
      .then((next) => {
        if (alive) setProviderRegistry(normalizeProviderRegistry(next));
      })
      .catch(() => {
        if (alive) setProviderRegistry(FALLBACK_PROVIDER_REGISTRY);
      });
    return () => {
      alive = false;
    };
  }, [api]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey && event.altKey && event.key.toLowerCase() === "b") {
        event.preventDefault();
        setSourcesSidebarVisible((value) => !value);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const scrollToThreadBottom = () => {
    const thread = threadRef.current;
    if (typeof thread?.scrollTo !== "function") return;
    thread.scrollTo({ top: thread.scrollHeight, behavior: "auto" });
  };

  const resumeThreadFollowing = () => {
    followThreadRef.current = true;
    setShowScrollToBottom(false);
    scrollToThreadBottom();
  };

  const handleThreadScroll = () => {
    const thread = threadRef.current;
    if (!thread) return;
    const distanceFromBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight;
    const isAtBottom = distanceFromBottom <= THREAD_BOTTOM_TOLERANCE;
    followThreadRef.current = isAtBottom;
    setShowScrollToBottom(!isAtBottom);
  };

  useEffect(() => {
    if (followThreadRef.current) scrollToThreadBottom();
  }, [messages]);

  useEffect(() => {
    if (!localEnabledForProfile || !localAvailable) setUseLocal(false);
  }, [localEnabledForProfile, localAvailable]);

  useEffect(() => {
    if (isLocalOnly || effectiveUseLocal) setResponseMode("fast");
  }, [isLocalOnly, effectiveUseLocal]);

  useEffect(() => {
    if (providerRegistry) setProviderDrafts(providerRegistry.providers);
  }, [providerRegistry]);

  useEffect(() => {
    if (!modelSettingsOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setModelSettingsOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [modelSettingsOpen]);

  async function refreshSessions() {
    try {
      const next = await api.getSessions();
      setSessions(uniqueSessions(next.sessions));
    } catch {
      // Keep the current list visible if refresh fails.
    }
  }

  async function refreshMemories() {
    try {
      const { memories: next } = await api.getMemories();
      setMemories(next);
    } catch {
      // Keep existing memories visible.
    }
  }

  function validateProviderDrafts(providers: ProviderDraft[]): string | null {
    if (providers.length === 0) return "至少保留一个云模型供应商。";
    const ids = new Set<string>();
    for (const provider of providers) {
      const config = providerDraftToConfig(provider);
      if (
        !config.id ||
        !config.name ||
        !config.base_url ||
        !config.api_key_env ||
        !config.default_model
      ) {
        return "每个供应商都需要填写 id、名称、Base URL、Key 环境变量和默认模型。";
      }
      if (ids.has(config.id)) return `供应商 id 重复：${config.id}`;
      ids.add(config.id);
    }
    return null;
  }

  function updateProviderDraft(index: number, patch: Partial<ProviderDraft>) {
    setProviderDrafts((items) =>
      items.map((item, itemIndex) => (itemIndex === index ? { ...item, ...patch } : item)),
    );
  }

  function addProviderFromPreset(preset: ModelProviderPreset) {
    setProviderDrafts((items) => {
      const nextId = uniqueProviderId(preset.id, items);
      setExpandedProviders((prev) => ({ ...prev, [nextId]: true }));
      return [
        ...items,
        {
          ...providerConfigToDraft(preset),
          id: nextId,
        },
      ];
    });
  }

  function addCustomProvider() {
    setProviderDrafts((items) => {
      const nextId = uniqueProviderId("custom", items);
      setExpandedProviders((prev) => ({ ...prev, [nextId]: true }));
      return [
        ...items,
        {
          id: nextId,
          name: "Custom Provider",
          kind: "openai_chat_compatible",
          base_url: "",
          api_key_env: "CUSTOM_API_KEY",
          default_model: "",
          reasoning_model: undefined,
          reasoning_effort: undefined,
          supports_reasoning_effort: false,
          supports_model_discovery: true,
          api_key_configured: false,
        },
      ];
    });
  }

  function removeProviderDraft(index: number) {
    const provider = providerDrafts[index];
    if (!provider || provider.id === providerRegistry?.active_provider) return;
    if (PROTECTED_PROVIDER_IDS.has(provider.id)) return;
    setProviderDrafts((items) => items.filter((_, itemIndex) => itemIndex !== index));
  }

  async function refreshProviderStatus(nextRegistry: ModelProviderRegistry) {
    setProviderRegistry(normalizeProviderRegistry(nextRegistry));
    try {
      const nextStatus = await api.getStatus();
      setStatus(nextStatus);
    } catch {
      // Keep the previous status visible if the status refresh fails.
    }
  }

  async function reloadRuntimeConfig() {
    setProviderError(null);
    setRuntimeReloadMessage(null);
    setProviderAction("runtime-reload");
    try {
      const result = await api.reloadRuntimeConfig();
      setStatus(result.status);
      setProviderRegistry(normalizeProviderRegistry(result.model_providers));
      setRuntimeReloadMessage("配置已重载，下次提问会使用新运行时。");
    } catch {
      setProviderError("配置重载失败，请检查 .env 或模型配置。");
    } finally {
      setProviderAction(null);
    }
  }

  async function switchProvider(providerId: string) {
    if (!providerRegistry || providerId === providerRegistry.active_provider) return;
    setProviderError(null);
    setProviderAction(`switch:${providerId}`);
    try {
      const next = await api.setActiveProvider(providerId);
      await refreshProviderStatus({
        active_provider: next.active_provider,
        providers: next.providers.length > 0 ? next.providers : providerRegistry.providers,
        presets: next.presets ?? providerRegistry.presets,
      });
    } catch {
      setProviderError("切换模型供应商失败。");
    } finally {
      setProviderAction(null);
    }
  }

  async function saveProviderDrafts(activeProviderId = providerRegistry?.active_provider ?? "") {
    if (!providerRegistry) return;
    const validationError = validateProviderDrafts(providerDrafts);
    if (validationError) {
      setProviderError(validationError);
      return;
    }
    const providers = providerDrafts.map(providerDraftToConfig);
    const active_provider = providers.some((provider) => provider.id === activeProviderId)
      ? activeProviderId
      : providers[0].id;
    setProviderError(null);
    setProviderAction("save");
    try {
      const next = await api.saveModelProviders({ active_provider, providers });
      setProviderMessages({});
      await refreshProviderStatus(next);
    } catch {
      setProviderError("保存模型供应商配置失败，请检查字段或后端日志。");
    } finally {
      setProviderAction(null);
    }
  }

  async function saveProviderConfigIfNeeded(provider: ProviderDraft): Promise<boolean> {
    if (!providerRegistry) return false;
    if (savedProviderIds.has(provider.id)) return true;
    const validationError = validateProviderDrafts(providerDrafts);
    if (validationError) {
      setProviderError(validationError);
      return false;
    }
    const providers = providerDrafts.map(providerDraftToConfig);
    const active_provider = providers.some((item) => item.id === providerRegistry.active_provider)
      ? providerRegistry.active_provider
      : providers[0].id;
    const next = await api.saveModelProviders({ active_provider, providers });
    setProviderMessages({});
    await refreshProviderStatus(next);
    return true;
  }

  async function saveProviderKeyDraft(provider: ProviderDraft, required = false): Promise<boolean> {
    const apiKey = providerKeyDrafts[provider.id]?.trim();
    if (!apiKey) return !required;
    const next = await api.saveProviderKey(provider.id, apiKey);
    setProviderKeyDrafts((items) => ({ ...items, [provider.id]: "" }));
    await refreshProviderStatus(next);
    return true;
  }

  async function handleProviderKey(provider: ProviderDraft) {
    const apiKey = providerKeyDrafts[provider.id]?.trim();
    if (!apiKey || !providerRegistry) return;
    setProviderError(null);
    setProviderAction(`key:${provider.id}`);
    try {
      if (!(await saveProviderConfigIfNeeded(provider))) return;
      if (!(await saveProviderKeyDraft(provider, true))) return;
      setProviderMessages((items) => ({
        ...items,
        [provider.id]: "Key 已保存到本地配置文件。",
      }));
    } catch {
      setProviderMessages((items) => ({
        ...items,
        [provider.id]: "Key 保存失败，请先保存供应商配置。",
      }));
    } finally {
      setProviderAction(null);
    }
  }

  async function loadProviderModels(provider: ProviderDraft) {
    setProviderError(null);
    setProviderAction(`models:${provider.id}`);
    try {
      if (!(await saveProviderConfigIfNeeded(provider))) return;
      await saveProviderKeyDraft(provider);
      const result = await api.fetchProviderModels(provider.id);
      if (!result.supported) {
        setProviderMessages((items) => ({
          ...items,
          [provider.id]: "此供应商未启用模型列表接口。",
        }));
        return;
      }
      setProviderModelOptions((items) => ({ ...items, [provider.id]: result.models }));
      setProviderMessages((items) => ({
        ...items,
        [provider.id]:
          result.models.length > 0
            ? `已识别 ${result.models.length} 个模型，点击模型名即可选择。`
            : "未返回模型。",
      }));
    } catch (error) {
      setProviderMessages((items) => ({
        ...items,
        [provider.id]:
          error instanceof Error && error.message
            ? error.message
            : "模型列表拉取失败，请确认 Base URL、网络和 Key。",
      }));
    } finally {
      setProviderAction(null);
    }
  }

  function selectProviderModel(index: number, model: string) {
    const provider = providerDrafts[index];
    if (!provider) return;
    updateProviderDraft(index, { default_model: model });
    setProviderMessages((items) => ({
      ...items,
      [provider.id]: `已选择模型：${model}。保存配置后生效。`,
    }));
  }

  async function runProviderTest(provider: ProviderDraft) {
    setProviderError(null);
    setProviderAction(`test:${provider.id}`);
    try {
      if (!(await saveProviderConfigIfNeeded(provider))) return;
      await saveProviderKeyDraft(provider);
      const result = await api.testModelProvider(provider.id);
      setProviderMessages((items) => ({
        ...items,
        [provider.id]: `连接正常：${result.model}，${result.latency_ms} ms。`,
      }));
    } catch (error) {
      setProviderMessages((items) => ({
        ...items,
        [provider.id]:
          error instanceof Error && error.message
            ? error.message
            : "连接测试失败，请确认 Base URL、模型名和 Key。",
      }));
    } finally {
      setProviderAction(null);
    }
  }

  async function handleUpsertMemory() {
    if (!memoryKey.trim() || !memoryValue.trim() || memoryBusy) return;
    setMemoryBusy(true);
    try {
      await api.upsertMemory(memoryKey.trim(), memoryValue.trim());
      setMemoryKey("");
      setMemoryValue("");
      await refreshMemories();
    } catch {
      // Ignore transient memory write failures in the sidebar.
    } finally {
      setMemoryBusy(false);
    }
  }

  async function handleDeleteMemory(key: string) {
    setMemoryBusy(true);
    try {
      await api.deleteMemory(key);
      await refreshMemories();
    } catch {
      // Ignore transient memory write failures in the sidebar.
    } finally {
      setMemoryBusy(false);
    }
  }

  function switchProfile(next: ProfileName) {
    if (next === profile || busy) return;
    resumeThreadFollowing();
    setSurface("chat");
    setProfile(next);
    setActiveSessionId(null);
    setMessages([]);
    setAsMe(false);
    setResponseMode("fast");
    setUseLocal(false);
    setHybrid(true);
  }

  function newChat() {
    if (busy) return;
    resumeThreadFollowing();
    setSurface("chat");
    setActiveSessionId(null);
    setMessages([]);
    setSessionError(null);
    setUseLocal(false);
    setResponseMode("fast");
    setHybrid(true);
  }

  async function loadSession(id: string) {
    setSurface("chat");
    setSessionError(null);
    try {
      const session = await api.getSession(id);
      resumeThreadFollowing();
      setActiveSessionId(session.id);
      setProfile(session.profile);
      setMessages(toChatMessages(session));
      setAsMe(false);
      setResponseMode("fast");
      setUseLocal(false);
      setHybrid(true);
    } catch {
      setSessionError("读取历史对话失败，请确认服务正在运行。");
    }
  }

  function patchResponse(responseId: string, patch: Partial<ChatMessage>) {
    setMessages((items) => {
      const index = items.findIndex((item) => item.responseId === responseId);
      if (index < 0) return items;
      return items.map((item, itemIndex) =>
        itemIndex === index ? { ...item, ...patch } : item,
      );
    });
  }

  async function loadSourcePreviews(responseId: string) {
    if (previewRequestsRef.current.has(responseId)) return;
    previewRequestsRef.current.add(responseId);
    patchResponse(responseId, { previewLoading: true, previewError: undefined });
    try {
      if (!api.getSourcePreviews) throw new Error("source previews unavailable");
      const { previews } = await api.getSourcePreviews(responseId);
      patchResponse(responseId, {
        sourcePreviews: previews,
        previewLoading: false,
        previewError: undefined,
      });
    } catch {
      patchResponse(responseId, {
        previewLoading: false,
        previewError: "来源预览加载失败。",
      });
    }
  }

  async function updateFeedback(responseId: string, feedback: ResponseFeedback) {
    const previous = messages.find((item) => item.responseId === responseId)?.feedback;
    patchResponse(responseId, {
      feedback,
      feedbackSaving: true,
      feedbackError: undefined,
    });
    try {
      if (!api.setResponseFeedback) throw new Error("response feedback unavailable");
      const result = await api.setResponseFeedback(responseId, feedback);
      patchResponse(responseId, {
        feedback: result.feedback,
        feedbackSaving: false,
        feedbackError: undefined,
      });
    } catch {
      patchResponse(responseId, {
        feedback: previous,
        feedbackSaving: false,
        feedbackError: "反馈保存失败，请重试。",
      });
    }
  }

  async function removeSession(id: string) {
    if (busy) return;
    setSessionError(null);
    try {
      const result = await api.deleteSession(id);
      if (result.deleted) {
        setSessions((items) => items.filter((item) => item.id !== id));
        if (activeSessionId === id) {
          setActiveSessionId(null);
          setMessages([]);
        }
      }
    } catch {
      setSessionError("删除历史对话失败，请稍后重试。");
    }
  }

  function rememberSession(session: ChatSessionSummary) {
    setSessions((items) => uniqueSessions([session, ...items]));
    setActiveSessionId(session.id);
  }

  const grow = () => {
    const ta = taRef.current;
    if (!ta) return;
    ta.style.height = "auto";
    ta.style.height = `${ta.scrollHeight}px`;
  };

  async function send(text: string) {
    const question = text.trim();
    if (!question || busy) return;
    resumeThreadFollowing();
    const provisionalResponseId = `pending:${++pendingResponseSequenceRef.current}`;
    let responseId = provisionalResponseId;
    const history = messages
      .filter((m) => !m.error && m.content.trim())
      .slice(-12)
      .map((m) => ({ role: m.role, content: m.content, profile }));
    setInput("");
    requestAnimationFrame(grow);
    setBusy(true);
    setSessionError(null);
    setMessages((m) => [
      ...m,
      { role: "user", profile, content: question },
      {
        role: "assistant",
        profile,
        question,
        content: "",
        streaming: true,
        responseId: provisionalResponseId,
      },
    ]);

    const bindResponse = (nextResponseId: string, patch: Partial<ChatMessage>) => {
      patchResponse(responseId, { ...patch, responseId: nextResponseId });
      responseId = nextResponseId;
    };

    try {
      let sessionId = activeSessionId;
      if (!sessionId) {
        const created = await api.createSession({ profile });
        sessionId = created.id;
        rememberSession(created);
      }

      const answerMode: AnswerMode = isLocalOnly ? "grounded" : hybrid ? "hybrid" : "grounded";
      patchResponse(responseId, { answerMode, profile, sessionId });
      let answer = "";
      let thinking = "";
      for await (const ev of api.streamChat({
        profile,
        question,
        session_id: sessionId,
        as_me: isLocalOnly ? false : asMe,
        retrieval_only: isLocalOnly && !effectiveUseLocal,
        response_mode: effectiveResponseMode,
        use_local: effectiveUseLocal,
        answer_mode: answerMode,
        history,
      })) {
        if (ev.type === "progress") {
          bindResponse(ev.response_id, { progress: ev });
        } else if (ev.type === "timing") {
          bindResponse(ev.response_id, {
            timing: ev,
            feedback: { helpful: null, citation_inaccurate: null },
            progress: undefined,
          });
        } else if (ev.type === "token") {
          answer += ev.text;
          patchResponse(responseId, { content: answer });
        } else if (ev.type === "reasoning") {
          thinking += ev.text;
          patchResponse(responseId, { reasoning: thinking });
        } else if (ev.type === "meta") {
          patchResponse(responseId, {
            responseMode: ev.response_mode ?? undefined,
            streamingCapability: ev.streaming_capability,
            answerMode: ev.answer_mode,
          });
        } else if (ev.type === "sources") {
          patchResponse(responseId, { sources: ev.sources });
        } else if (ev.type === "error") {
          patchResponse(responseId, { error: ev.message, streaming: false });
        }
      }
      await refreshSessions();
    } catch {
      patchResponse(responseId, {
        error: "连接后端失败，请确认 personal-rag serve 正在运行。",
        streaming: false,
      });
    } finally {
      patchResponse(responseId, { streaming: false });
      setBusy(false);
    }
  }

  async function depositMessage(index: number) {
    const message = messages[index];
    if (
      !message ||
      message.role !== "assistant" ||
      message.profile !== "ai_research" ||
      !message.question ||
      !message.content.trim()
    ) {
      return;
    }
    setMessages((items) =>
      items.map((item, itemIndex) =>
        itemIndex === index ? { ...item, depositing: true, depositError: undefined } : item,
      ),
    );
    try {
      const result = await api.deposit({
        profile: "ai_research",
        question: message.question,
        answer: message.content,
        reasoning: message.reasoning ?? "",
        sources: message.sources ?? [],
        answer_mode: message.answerMode ?? "hybrid",
        session_id: message.sessionId,
      });
      const dupWarning = result.near_duplicate
        ? `注意：已存在相似片段，相似度 ${(result.near_duplicate.score * 100).toFixed(0)}%，可能重复。`
        : undefined;
      setMessages((items) =>
        items.map((item, itemIndex) =>
          itemIndex === index
            ? {
                ...item,
                depositing: false,
                depositedPath: result.path,
                depositError: dupWarning,
              }
            : item,
        ),
      );
      api.getStatus()
        .then((next) => setStatus(next))
        .catch(() => undefined);
    } catch {
      setMessages((items) =>
        items.map((item, itemIndex) =>
          itemIndex === index
            ? { ...item, depositing: false, depositError: "沉淀失败，请确认后端服务仍在运行。" }
            : item,
        ),
      );
    }
  }

  async function runTriagePreview() {
    if (triageBusy) return;
    setTriageBusy(true);
    setTriageError(null);
    setTriageItems(null);
    try {
      const result = await api.getTriagePreview();
      setTriageItems(result.items);
    } catch {
      setTriageError("Inbox 评分失败，请确认后端服务正在运行。");
    } finally {
      setTriageBusy(false);
    }
  }

  async function runTriageApply() {
    if (triageBusy || !triageItems) return;
    setTriageBusy(true);
    setTriageError(null);
    try {
      const result = await api.applyTriage();
      setTriageItems(null);
      setTriageError(`完成：${result.moved} 个已移动，${result.skipped} 个跳过。`);
    } catch {
      setTriageError("移动文件失败，请检查后端日志。");
    } finally {
      setTriageBusy(false);
    }
  }

  async function runGenerateDraft() {
    if (draftBusy) return;
    setDraftBusy(true);
    setDraftPath(null);
    try {
      const result = await api.generateDraft();
      setDraftPath(result.path);
    } catch {
      setDraftPath("生成失败，请确认后端服务正在运行。");
    } finally {
      setDraftBusy(false);
    }
  }

  return (
    <>
      <Background />
      {surface === "chat" && <h2 className="sr-only">知识库聊天界面</h2>}
      <div className="shell">
        <aside className="sidebar" aria-label="知识库导航">
          <div className="sidebar-head">
            <div>
              <span className="eyebrow">本地保存</span>
              <h1>历史对话</h1>
            </div>
            <button className="new-chat" disabled={busy} onClick={newChat} type="button">
              新对话
            </button>
          </div>
          {sessionError && <div className="session-error">{sessionError}</div>}
          <div className="session-list">
            {sessions.length === 0 ? (
              <p className="session-empty">还没有历史对话</p>
            ) : (
              sessions.map((session) => (
                <div className="session-row" key={session.id}>
                  <button
                    className={`session-button ${activeSessionId === session.id ? "on" : ""}`}
                    onClick={() => loadSession(session.id)}
                    type="button"
                  >
                    {session.title}
                  </button>
                  <button
                    aria-label={`删除 ${session.title}`}
                    className="session-delete"
                    disabled={busy}
                    onClick={() => removeSession(session.id)}
                    type="button"
                  >
                    ×
                  </button>
                </div>
              ))
            )}
          </div>

          <div className="memory-panel">
            <button
              className="memory-panel-head"
              onClick={() => setMemoriesOpen((value) => !value)}
              type="button"
              aria-expanded={memoriesOpen}
            >
              <span>记忆</span>
              <span className="memory-count">{memories.length > 0 ? memories.length : ""}</span>
              <span className="memory-chevron">{memoriesOpen ? "▾" : "▸"}</span>
            </button>
            {memoriesOpen && (
              <div className="memory-body">
                {memories.length === 0 && (
                  <p className="memory-empty">暂无记忆，AI 会在对话中自动积累。</p>
                )}
                {memories.map((m) => (
                  <div key={m.key} className="memory-item">
                    <span className="memory-value" title={m.key}>
                      {m.value}
                    </span>
                    <button
                      className="memory-delete"
                      disabled={memoryBusy}
                      onClick={() => handleDeleteMemory(m.key)}
                      type="button"
                      aria-label={`删除记忆：${m.value}`}
                    >
                      ×
                    </button>
                  </div>
                ))}
                <div className="memory-add">
                  <input
                    className="memory-input"
                    placeholder="key (英文)"
                    value={memoryKey}
                    onChange={(e) => setMemoryKey(e.target.value)}
                    disabled={memoryBusy}
                  />
                  <input
                    className="memory-input"
                    placeholder="记忆内容"
                    value={memoryValue}
                    onChange={(e) => setMemoryValue(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") handleUpsertMemory();
                    }}
                    disabled={memoryBusy}
                  />
                  <button
                    className="memory-save"
                    disabled={memoryBusy || !memoryKey.trim() || !memoryValue.trim()}
                    onClick={handleUpsertMemory}
                    type="button"
                  >
                    添加
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="sidebar-tools">
            <div className="sidebar-tools-head">工具</div>
            {triageError && <div className="session-error">{triageError}</div>}
            {draftPath && (
              <div className="session-error" style={{ color: "var(--accent, #4a9)" }}>
                {draftPath}
              </div>
            )}
            <button
              className="new-chat"
              disabled={triageBusy || busy}
              onClick={triageItems ? runTriageApply : runTriagePreview}
              type="button"
            >
              {triageBusy
                ? "处理中..."
                : triageItems
                  ? `确认移动 (${triageItems.length} 条)`
                  : "整理 Inbox"}
            </button>
            {triageItems && triageItems.length > 0 && (
              <div className="triage-preview">
                {triageItems.slice(0, 5).map((item, i) => (
                  <div key={`${item.path}-${i}`} className="triage-item">
                    <span className={`triage-grade grade-${item.grade.toLowerCase()}`}>
                      {item.grade}
                    </span>
                    <span className="triage-path">{item.path.split("/").pop()}</span>
                  </div>
                ))}
                {triageItems.length > 5 && (
                  <div className="triage-more">还有 {triageItems.length - 5} 条</div>
                )}
              </div>
            )}
            <button
              className="new-chat"
              disabled={draftBusy || busy}
              onClick={runGenerateDraft}
              type="button"
              style={{ marginTop: "6px" }}
            >
              {draftBusy ? "生成中..." : "生成周复盘"}
            </button>
            <button
              aria-pressed={surface === "reports"}
              className={`new-chat report-nav ${surface === "reports" ? "on" : ""}`}
              onClick={() => setSurface("reports")}
              type="button"
            >
              报告中心
            </button>
          </div>
        </aside>

        <main className="app">
          <header className="topbar">
            <div className="brand">
              <ObsidianLogoIcon />
              <span>Obsidian 知识库</span>
            </div>
            <div className="status">
              {status ? (
                <>
                  <span>
                    <b>{currentStatus?.documents ?? 0}</b> 文档 ·{" "}
                    <b>{currentStatus?.chunks ?? 0}</b> 片段
                  </span>
                  <span>{status.context_pack.enabled ? "上下文包已启用" : "上下文包未启用"}</span>
                  {status.local_llm?.enabled && (
                    <span>{status.local_llm?.available ? "本地模型可用" : "本地模型未启动"}</span>
                  )}
                  {status.retrieval_runtime.state === "warming" && (
                    <span className="runtime-status">正在预热检索模型</span>
                  )}
                  {status.retrieval_runtime.state === "failed" && (
                    <span className="runtime-status failed">检索模型预热失败</span>
                  )}
                  <span>{activeCloudLabel}</span>
                </>
              ) : (
                <span>未连接后端 (8010)</span>
              )}
              <button
                aria-expanded={modelSettingsOpen}
                className="model-button"
                onClick={() => setModelSettingsOpen((value) => !value)}
                type="button"
              >
                模型
              </button>
              <button
                aria-controls="retrieval-sidebar"
                aria-label={
                  sourcesSidebarVisible ? "隐藏检索资料侧边栏" : "显示检索资料侧边栏"
                }
                aria-pressed={sourcesSidebarVisible}
                className="retrieval-sidebar-toggle"
                onClick={() => setSourcesSidebarVisible((value) => !value)}
                title="显示/隐藏检索资料侧边栏  Ctrl+Alt+B"
                type="button"
              >
                <RetrievalSidebarIcon />
                {sourceCount > 0 && (
                  <span className="retrieval-toggle-count">{sourceCount}</span>
                )}
              </button>
            </div>
          </header>

          {modelSettingsOpen && (
            <div
              className="provider-modal-backdrop"
              onClick={(e) => {
                if (e.target === e.currentTarget) setModelSettingsOpen(false);
              }}
            >
              <div
                aria-modal="true"
                className="provider-modal"
                role="dialog"
              >
                <div className="provider-modal-head">
                  <div>
                    <h2>云模型供应商设置</h2>
                    <p>配置大模型 API Key、Base URL 与默认模型，全部安全保存在本机。</p>
                  </div>
                  <button
                    aria-label="关闭模型设置"
                    className="provider-modal-close"
                    onClick={() => setModelSettingsOpen(false)}
                    type="button"
                  >
                    ×
                  </button>
                </div>

                {providerRegistry ? (
                  <div className="provider-panel" aria-label="模型供应商设置">
                    <div className="provider-toolbar">
                      <div>
                        <strong>云模型供应商</strong>
                        <span>
                          {status ? "配置和 Key 都保存在本机。" : "⚠️ 后端未连接 (8010)，当前为离线草稿模式。"}
                        </span>
                      </div>
                      <button
                        className="provider-switch primary"
                        disabled={providerAction !== null || Boolean(providerValidationError)}
                        onClick={() => saveProviderDrafts()}
                        type="button"
                      >
                        {providerAction === "save" ? "保存中..." : "保存配置"}
                      </button>
                      <button
                        className="provider-switch"
                        disabled={providerAction !== null}
                        onClick={reloadRuntimeConfig}
                        type="button"
                      >
                        {providerAction === "runtime-reload" ? "重载中" : "重载配置"}
                      </button>
                    </div>

                    <div className="provider-preset-row">
                      <span style={{ fontSize: "12px", color: "var(--muted)", fontWeight: 600, marginRight: "4px" }}>
                        快速预设:
                      </span>
                      {providerPresets.map((preset) => (
                        <button
                          className="provider-switch"
                          key={preset.id}
                          onClick={() => addProviderFromPreset(preset)}
                          type="button"
                        >
                          添加 {preset.name}
                        </button>
                      ))}
                      <button className="provider-switch" onClick={addCustomProvider} type="button">
                        添加自定义
                      </button>
                    </div>

                    <div className="provider-search-row">
                      <input
                        aria-label="搜索供应商或模型"
                        className="provider-search-input"
                        onChange={(e) => setProviderSearch(e.target.value)}
                        placeholder="🔍 搜索供应商名称、模型或 Base URL..."
                        value={providerSearch}
                      />
                      {providerSearch && (
                        <button
                          aria-label="清空搜索"
                          className="provider-search-clear"
                          onClick={() => setProviderSearch("")}
                          type="button"
                        >
                          ×
                        </button>
                      )}
                      <button
                        className="provider-switch"
                        onClick={() => {
                          const allExpanded = providerDrafts.every(
                            (p) => expandedProviders[p.id],
                          );
                          const next: Record<string, boolean> = {};
                          providerDrafts.forEach((p) => {
                            next[p.id] = !allExpanded;
                          });
                          setExpandedProviders(next);
                        }}
                        type="button"
                      >
                        {providerDrafts.every((p) => expandedProviders[p.id])
                          ? "全部折叠"
                          : "全部展开"}
                      </button>
                    </div>

                    {providerDrafts
                      .filter((provider) => {
                        if (!providerSearch.trim()) return true;
                        const q = providerSearch.toLowerCase().trim();
                        return (
                          (provider.name || "").toLowerCase().includes(q) ||
                          (provider.id || "").toLowerCase().includes(q) ||
                          (provider.default_model || "").toLowerCase().includes(q) ||
                          (provider.base_url || "").toLowerCase().includes(q)
                        );
                      })
                      .map((provider, index) => {
                      const active = provider.id === providerRegistry.active_provider;
                      const saved = savedProviderIds.has(provider.id);
                      const isExpanded = expandedProviders[provider.id] ?? false;
                      const options = providerModelOptions[provider.id] ?? [];
                      const isSwitching = providerAction === `switch:${provider.id}`;
                      const isSavingKey = providerAction === `key:${provider.id}`;
                      const isLoadingModels = providerAction === `models:${provider.id}`;
                      const isTesting = providerAction === `test:${provider.id}`;
                      const keyDraft = providerKeyDrafts[provider.id] ?? "";
                      const canDelete = !active && !PROTECTED_PROVIDER_IDS.has(provider.id);
                      const modelInputId = `provider-models-${provider.id}`;
                      return (
                        <div
                          className={`provider-card ${active ? "active" : ""} ${
                            isExpanded ? "expanded" : "collapsed"
                          }`}
                          key={`${provider.id}-${index}`}
                        >
                          <div className="provider-card-head">
                            <div
                              className="provider-item-left"
                              onClick={() =>
                                setExpandedProviders((prev) => ({
                                  ...prev,
                                  [provider.id]: !isExpanded,
                                }))
                              }
                              style={{ cursor: "pointer" }}
                            >
                              <span className="provider-drag-dots">⠿</span>
                              <div
                                className={`provider-avatar ${
                                  provider.id.includes("deepseek")
                                    ? "deepseek"
                                    : provider.id.includes("openai")
                                      ? "openai"
                                      : provider.id.includes("anthropic") ||
                                          provider.id.includes("claude")
                                        ? "claude"
                                        : "custom"
                                }`}
                              >
                                {provider.id.includes("deepseek")
                                  ? "深"
                                  : provider.id.includes("openai")
                                    ? "AI"
                                    : provider.id.includes("anthropic") ||
                                        provider.id.includes("claude")
                                      ? "CL"
                                      : provider.name?.slice(0, 1) || "客"}
                              </div>
                              <div className="provider-main">
                                <div className="provider-main-title">
                                  <strong>{provider.name || "未命名供应商"}</strong>
                                  {active && (
                                    <span className="provider-badge-active">
                                      当前使用中
                                    </span>
                                  )}
                                  {provider.default_model && (
                                    <span
                                      style={{
                                        fontSize: "11.5px",
                                        color: "var(--muted)",
                                        background: "rgba(120, 95, 70, 0.08)",
                                        padding: "1px 6px",
                                        borderRadius: "4px",
                                        fontFamily: "var(--font-mono)",
                                      }}
                                    >
                                      {provider.default_model}
                                    </span>
                                  )}
                                </div>
                                <span className="provider-url-text">
                                  {provider.base_url || "未设置 Base URL"}
                                </span>
                              </div>
                            </div>
                            <div className="provider-actions">
                              <button
                                className={`provider-switch ${active ? "primary" : ""}`}
                                disabled={!saved || active || providerAction !== null}
                                onClick={() => switchProvider(provider.id)}
                                type="button"
                              >
                                {active ? "当前" : isSwitching ? "切换中..." : "切换"}
                              </button>
                              <button
                                aria-expanded={isExpanded}
                                className="provider-switch"
                                onClick={() =>
                                  setExpandedProviders((prev) => ({
                                    ...prev,
                                    [provider.id]: !isExpanded,
                                  }))
                                }
                                type="button"
                              >
                                {isExpanded ? "收起 ▲" : "配置 ⚙️"}
                              </button>
                              <button
                                className="provider-switch danger"
                                disabled={!canDelete || providerAction !== null}
                                onClick={() => removeProviderDraft(index)}
                                type="button"
                              >
                                删除
                              </button>
                            </div>
                          </div>

                          <div className="provider-card-body">
                            <div className="provider-grid">
                              <label>
                                <span>ID</span>
                                <input
                                  disabled={saved}
                                  value={provider.id}
                                  onChange={(e) => updateProviderDraft(index, { id: e.target.value })}
                                />
                              </label>
                              <label>
                                <span>名称</span>
                                <input
                                  value={provider.name}
                                  onChange={(e) => updateProviderDraft(index, { name: e.target.value })}
                                />
                              </label>
                              <label>
                                <span>类型</span>
                                <select
                                  value={provider.kind}
                                  onChange={(e) =>
                                    updateProviderDraft(index, { kind: e.target.value as ProviderKind })
                                  }
                                >
                                  {PROVIDER_KIND_OPTIONS.map((option) => (
                                    <option key={option.value} value={option.value}>
                                      {option.label}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label>
                                <span>Base URL</span>
                                <input
                                  value={provider.base_url}
                                  onChange={(e) => updateProviderDraft(index, { base_url: e.target.value })}
                                  placeholder="https://api.example.com/v1"
                                />
                              </label>
                              <label>
                                <span>默认模型</span>
                                <input
                                  list={options.length > 0 ? modelInputId : undefined}
                                  value={provider.default_model}
                                  onChange={(e) =>
                                    updateProviderDraft(index, { default_model: e.target.value })
                                  }
                                  placeholder="model-name"
                                />
                                {options.length > 0 && (
                                  <datalist id={modelInputId}>
                                    {options.map((model) => (
                                      <option key={model} value={model} />
                                    ))}
                                  </datalist>
                                )}
                              </label>
                              <label>
                                <span>Key 环境变量</span>
                                <input
                                  value={provider.api_key_env}
                                  onChange={(e) =>
                                    updateProviderDraft(index, { api_key_env: e.target.value })
                                  }
                                  placeholder="OPENAI_API_KEY"
                                />
                              </label>
                            </div>

                            <div className="provider-toggle-row">
                              <label className="provider-check">
                                <input
                                  type="checkbox"
                                  checked={provider.supports_model_discovery}
                                  onChange={(e) =>
                                    updateProviderDraft(index, { supports_model_discovery: e.target.checked })
                                  }
                                />
                                支持模型列表
                              </label>
                              <label className="provider-check">
                                <input
                                  type="checkbox"
                                  checked={provider.supports_reasoning_effort}
                                  onChange={(e) =>
                                    updateProviderDraft(index, {
                                      supports_reasoning_effort: e.target.checked,
                                      reasoning_effort: e.target.checked ? provider.reasoning_effort : undefined,
                                    })
                                  }
                                />
                                支持 reasoning_effort
                              </label>
                              {provider.supports_reasoning_effort && (
                                <label className="provider-effort">
                                  <span>推理强度</span>
                                  <select
                                    value={provider.reasoning_effort ?? ""}
                                    onChange={(e) =>
                                      updateProviderDraft(index, {
                                        reasoning_effort:
                                          e.target.value === ""
                                            ? undefined
                                            : (e.target.value as ReasoningEffort),
                                      })
                                    }
                                  >
                                    {[
                                      ...REASONING_EFFORT_OPTIONS,
                                      ...(provider.id === "deepseek"
                                        ? [DEEPSEEK_MAX_REASONING_EFFORT_OPTION]
                                        : []),
                                    ].map((option) => (
                                      <option key={option.value || "default"} value={option.value}>
                                        {option.label}
                                      </option>
                                    ))}
                                  </select>
                                </label>
                              )}
                            </div>

                            <div className="provider-key-row">
                              <span className="provider-meta">
                                {provider.api_key_configured ? "Key 已配置" : `需要 ${provider.api_key_env}`}
                              </span>
                              <input
                                className="provider-key-input"
                                type="password"
                                value={keyDraft}
                                placeholder="粘贴 API Key"
                                onChange={(e) =>
                                  setProviderKeyDrafts((items) => ({
                                    ...items,
                                    [provider.id]: e.target.value,
                                  }))
                                }
                              />
                              <button
                                className="provider-switch"
                                disabled={
                                  !keyDraft.trim() || providerAction !== null || !providerIsValid(provider)
                                }
                                onClick={() => handleProviderKey(provider)}
                                type="button"
                              >
                                {isSavingKey ? "保存中..." : "保存 Key"}
                              </button>
                              <button
                                className="provider-switch"
                                disabled={
                                  !provider.supports_model_discovery ||
                                  providerAction !== null ||
                                  !providerIsValid(provider)
                                }
                                onClick={() => loadProviderModels(provider)}
                                type="button"
                              >
                                {isLoadingModels ? "识别中..." : "识别模型"}
                              </button>
                              <button
                                className="provider-switch"
                                disabled={providerAction !== null || !providerIsValid(provider)}
                                onClick={() => runProviderTest(provider)}
                                type="button"
                              >
                                {isTesting ? "测试中..." : "测试连接"}
                              </button>
                            </div>
                            {options.length > 0 && (
                              <div
                                aria-label={`${provider.name || provider.id} 识别到的模型`}
                                className="provider-model-list"
                              >
                                {options.map((model) => (
                                  <button
                                    aria-label={`选择 ${model}`}
                                    className={`provider-model-option ${
                                      provider.default_model === model ? "selected" : ""
                                    }`}
                                    key={model}
                                    onClick={() => selectProviderModel(index, model)}
                                    title={model}
                                    type="button"
                                  >
                                    {model}
                                  </button>
                                ))}
                              </div>
                            )}
                            {providerMessages[provider.id] && (
                              <div className="provider-message">{providerMessages[provider.id]}</div>
                            )}
                          </div>
                        </div>
                      );
                    })}

                    {runtimeReloadMessage && (
                      <div className="provider-message">{runtimeReloadMessage}</div>
                    )}
                    {(providerError || providerValidationError) && (
                      <div className="session-error">{providerError ?? providerValidationError}</div>
                    )}
                  </div>
                ) : (
                  <div className="provider-panel" aria-label="模型供应商设置">
                    <div className="provider-toolbar">
                      <div>
                        <strong>未连接到后端服务</strong>
                        <span>请确认 personal-rag 正在运行 (http://127.0.0.1:8010)。</span>
                      </div>
                      <button
                        className="provider-switch primary"
                        onClick={() => {
                          api.getModelProviders().then((r) => setProviderRegistry(normalizeProviderRegistry(r))).catch(() => {});
                          api.getStatus().then((s) => setStatus(s)).catch(() => {});
                        }}
                        type="button"
                      >
                        重试连接
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {surface === "reports" ? (
            <ReportCenter api={reportApi} onBack={() => setSurface("chat")} />
          ) : (
          <>
          <div className="tools" aria-label="profile selector">
            {PROFILES.map((item) => (
              <button
                className={`chip ${profile === item.name ? "on" : ""}`}
                key={item.name}
                onClick={() => switchProfile(item.name)}
                type="button"
              >
                {item.label}
              </button>
            ))}
          </div>

          {isPersonal && currentStatus?.state !== "ready" && (
            <div className="empty" role="status">
              尚未建立个人记忆索引，当前只能在 AI 研究库中提问。
            </div>
          )}

          <div className="chat-workspace">
            <div className="thread-shell">
              <div className="thread" onScroll={handleThreadScroll} ref={threadRef}>
              {messages.length === 0 ? (
                <div className="empty">
                  <h1>询问你的知识库</h1>
                  <p>AI 研究库可生成报告答案；个人记忆库只做本地检索。</p>
                  <div className="suggests">
                    <button
                      className="chip"
                      onClick={() => {
                        setInput("帮我从已有资料中提炼核心论点与研究选题");
                        taRef.current?.focus();
                      }}
                      type="button"
                    >
                      💡 提炼核心论点与研究选题
                    </button>
                    <button
                      className="chip"
                      onClick={() => {
                        setInput("梳理最近关于长周期智能体评估的研究进展");
                        taRef.current?.focus();
                      }}
                      type="button"
                    >
                      📊 梳理智能体长周期评估进展
                    </button>
                    <button
                      className="chip"
                      onClick={() => {
                        setInput("总结收件箱与近期学习资料中的关键方法论");
                        taRef.current?.focus();
                      }}
                      type="button"
                    >
                      📝 总结关键知识与方法论
                    </button>
                  </div>
                </div>
              ) : (
                  messages.map((m, i) => (
                    <Message
                      key={i}
                      message={m}
                      onDeposit={() => depositMessage(i)}
                      onFeedback={updateFeedback}
                    />
                  ))
                )}
              </div>
              {showScrollToBottom && (
                <button
                  aria-label="回到底部"
                  className="scroll-to-bottom"
                  onClick={resumeThreadFollowing}
                  type="button"
                >
                  ↓ 回到底部
                </button>
              )}
            </div>
            {sourcesSidebarVisible && (
              <RetrievalSourcesPanel
                message={sourcedMessage}
                onClose={() => setSourcesSidebarVisible(false)}
                onLoadPreviews={loadSourcePreviews}
              />
            )}
          </div>

          <div className="composer">
            <div className="box">
              <textarea
                ref={taRef}
                value={input}
                rows={1}
                placeholder="问点什么..."
                onChange={(e) => {
                  setInput(e.target.value);
                  grow();
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    send(input);
                  }
                }}
              />
              <button
                aria-label="发送"
                className="send"
                disabled={busy || !input.trim()}
                onClick={() => send(input)}
                type="button"
              >
                ↑
              </button>
            </div>
            <div className="tools">
              {!isLocalOnly && (
                <>
                  <span
                    className={`toggle ${hybrid ? "on" : ""}`}
                    onClick={() => setHybrid((value) => !value)}
                    role="switch"
                    aria-checked={hybrid}
                    aria-label="混合回答"
                  >
                    <span className="switch" />
                    混合回答
                  </span>
                  <span
                    className={`toggle ${asMe ? "on" : ""}`}
                    onClick={() => setAsMe((value) => !value)}
                    role="switch"
                    aria-checked={asMe}
                    aria-label="模拟我的风格"
                  >
                    <span className="switch" />
                    模拟我的风格
                  </span>
                  <div className="mode-control">
                    <div className="mode-segment" aria-label="回答模式">
                      <button
                        aria-pressed={effectiveResponseMode === "fast"}
                        className={effectiveResponseMode === "fast" ? "on" : ""}
                        onClick={() => setResponseMode("fast")}
                        type="button"
                      >
                        快速回答
                      </button>
                      <button
                        aria-pressed={effectiveResponseMode === "deep"}
                        className={effectiveResponseMode === "deep" ? "on" : ""}
                        disabled={effectiveUseLocal}
                        onClick={() => setResponseMode("deep")}
                        type="button"
                      >
                        深度回答
                      </button>
                    </div>
                    {effectiveResponseMode === "deep" && (
                      <span className="mode-warning">
                        深度回答会额外执行查询扩展、重排和推理模型，速度更慢。
                      </span>
                    )}
                  </div>
                  <span className="hint">非本地检索会发送召回证据到云模型</span>
                </>
              )}
              {localEnabledForProfile && (
                <span
                  className={`toggle ${effectiveUseLocal ? "on" : ""} ${
                    localAvailable ? "" : "disabled"
                  }`}
                  onClick={() => {
                    if (localAvailable) setUseLocal((value) => !value);
                  }}
                  role="switch"
                  aria-checked={effectiveUseLocal}
                  aria-disabled={!localAvailable}
                  aria-label="本地模型"
                >
                  <span className="switch" />
                  {localAvailable ? "本地模型" : "本地模型未运行"}
                </span>
              )}
              <span className="hint">Enter 发送 · Shift+Enter 换行</span>
            </div>
          </div>
          </>
          )}
        </main>
      </div>
    </>
  );
}
