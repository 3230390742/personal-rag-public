export type Role = "user" | "assistant";
export type ProfileName = "ai_research" | "personal_memory" | "ai_activity";
export type AnswerMode = "grounded" | "hybrid";
export type ResponseMode = "fast" | "deep";
export type StreamingCapability = "token" | "buffered";
export type ProviderKind =
  | "openai_responses"
  | "openai_chat_compatible"
  | "anthropic_messages"
  | "local_openai_compatible";
export type ReasoningEffort = "low" | "medium" | "high" | "max";

export interface HistoryTurn {
  role: Role;
  content: string;
  profile: ProfileName;
}

export interface Source {
  chunk_id: string;
  document_id_hash: string;
  locator: string;
  score: number;
  vector_score?: number;
  rerank_score?: number | null;
  relevance_score?: number;
}

export type ProgressStage = "runtime" | "retrieval" | "rerank_model" | "generation";

export interface ChatProgress {
  stage: ProgressStage;
  label: string;
  response_id: string;
}

export interface ChatTiming {
  response_id: string;
  runtime_wait_ms: number;
  query_expansion_ms: number;
  vector_search_ms: number;
  rerank_ms: number;
  retrieval_ms: number;
  provider_setup_ms: number;
  first_token_ms: number | null;
  total_ms: number;
  cache_hit: boolean;
  rerank_applied: boolean;
  observation_saved: boolean;
  observation_error_code: "observation_save_failed" | null;
  generated: boolean;
}

export interface ResponseFeedback {
  helpful: boolean | null;
  citation_inaccurate: boolean | null;
}

export interface SourcePreview {
  response_id: string;
  ordinal: number;
  profile: ProfileName;
  chunk_id: string;
  document_id_hash: string;
  locator: string;
  excerpt: string;
  vector_score: number;
  rerank_score: number | null;
  relevance_score: number;
}

export interface ChatMessage {
  role: Role;
  content: string;
  profile?: ProfileName;
  question?: string;
  sessionId?: string;
  sources?: Source[];
  reasoning?: string;
  deep?: boolean;
  responseMode?: ResponseMode;
  streamingCapability?: StreamingCapability;
  answerMode?: AnswerMode;
  error?: string;
  streaming?: boolean;
  responseId?: string;
  progress?: ChatProgress;
  timing?: ChatTiming;
  feedback?: ResponseFeedback;
  sourcePreviews?: SourcePreview[];
  previewLoading?: boolean;
  previewError?: string;
  feedbackSaving?: boolean;
  feedbackError?: string;
  depositedPath?: string;
  depositError?: string;
  depositing?: boolean;
}

export interface DepositBody {
  profile: ProfileName;
  question: string;
  answer: string;
  reasoning?: string;
  sources: Source[];
  answer_mode: AnswerMode;
  session_id?: string;
}

export interface DepositResult {
  path: string;
  title: string;
  created: boolean;
  near_duplicate?: { locator: string; score: number; chunk_id: string } | null;
}

export interface ChatSessionSummary {
  id: string;
  profile: ProfileName;
  title: string;
  created_at: string;
  updated_at: string;
}

export interface ChatMessageRecord {
  id: number;
  session_id: string;
  role: Role;
  profile: ProfileName;
  content: string;
  reasoning: string;
  sources: Source[];
  error: string;
  response_id: string | null;
  timing: ChatTiming | null;
  feedback: ResponseFeedback;
  created_at: string;
}

export interface ChatSessionDetail extends ChatSessionSummary {
  messages: ChatMessageRecord[];
}

export interface Status {
  documents: number;
  chunks: number;
  deepseek: boolean;
  model: string;
  fast_top_k: number;
  top_k: number;
  rerank_candidate_k: number;
  rerank_configured: boolean;
  rerank_ready: boolean;
  cloud: {
    enabled: boolean;
    active_provider: string;
    provider_name: string;
    kind: string;
    model: string;
    reasoning_model?: string | null;
    reasoning_effort?: ReasoningEffort | null;
    api_key_configured: boolean;
    error?: string;
  };
  local_llm?: {
    enabled: boolean;
    available: boolean;
    model_name?: string;
    model_configured: boolean;
    for_personal?: boolean;
  };
  has_style: boolean;
  context_pack: {
    enabled: boolean;
    sources: number;
    updated_at: string | null;
  };
  retrieval_runtime: {
    state: "idle" | "warming" | "ready" | "failed" | "closed";
    started_at: string | null;
    ready_at: string | null;
    warmup_ms: number | null;
    error_code: string | null;
  };
  profiles: Record<
    ProfileName,
    {
      state: "empty" | "ready" | string;
      documents: number;
      chunks: number;
      generation: string | null;
      count_match: boolean;
      busy: boolean;
      cloud_allowed: boolean;
    }
  >;
}

export interface ModelProviderPublic {
  id: string;
  name: string;
  kind: ProviderKind;
  base_url: string;
  api_key_env: string;
  default_model: string;
  reasoning_model?: string | null;
  reasoning_effort?: ReasoningEffort | null;
  supports_reasoning_effort: boolean;
  supports_model_discovery: boolean;
  api_key_configured: boolean;
}

export type ModelProviderConfig = Omit<ModelProviderPublic, "api_key_configured">;

export interface ModelProviderPreset extends ModelProviderConfig {}

export interface ModelProviderRegistry {
  active_provider: string;
  providers: ModelProviderPublic[];
  presets: ModelProviderPreset[];
}

export interface ProviderModelsResult {
  supported: boolean;
  models: string[];
}

export interface ProviderTestResult {
  ok: boolean;
  provider: string;
  model: string;
  latency_ms: number;
}

export interface RuntimeReloadResult {
  ok: boolean;
  runtime_reset: boolean;
  settings: {
    embedding_model: string;
    embedding_revision?: string | null;
    rerank_enabled: boolean;
    local_llm_enabled: boolean;
    local_llm_model_name: string;
    context_pack_enabled: boolean;
  };
  status: Status;
  model_providers: ModelProviderRegistry;
}

export type ChatEvent =
  | ({ type: "progress" } & ChatProgress)
  | ({ type: "timing" } & ChatTiming)
  | { type: "token"; text: string }
  | { type: "reasoning"; text: string }
  | {
      type: "meta";
      model: string;
      deep: boolean;
      answer_mode?: AnswerMode;
      response_mode: ResponseMode | null;
      reasoner_applied: boolean;
      query_expansion_applied: boolean;
      rerank_applied: boolean;
      max_output_tokens: number;
      fallback_code: string | null;
      streaming_capability: StreamingCapability;
      provider?: string;
      provider_name?: string;
    }
  | { type: "sources"; sources: Source[] }
  | { type: "done"; generated: boolean }
  | { type: "error"; message: string };
