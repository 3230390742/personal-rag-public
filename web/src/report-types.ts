export type ReportBucket = "draft" | "completed";

export type ReportQualityFailure =
  | "missing_conclusion_summary"
  | "missing_research_scope"
  | "missing_limitations"
  | "missing_references"
  | "insufficient_primary_sources"
  | "missing_knowledge_evidence"
  | "duplicate_required_section"
  | "citation_reference_mismatch"
  | "frontmatter_reference_mismatch"
  | "broken_wikilink"
  | "forbidden_evidence_link";

export type ReportFollowupFailure =
  | "report_not_completed"
  | "stale_backlinks"
  | "index_missing_completed"
  | "index_contains_draft"
  | "index_content_stale"
  | "eval_dataset_stale"
  | "current_evidence_missing";

export type ReportApiErrorCode =
  | "report_inventory_unavailable"
  | "report_not_found"
  | "report_invalid"
  | "report_evidence_unavailable"
  | "report_confirmation_required"
  | "report_changed"
  | "report_completion_busy"
  | "report_destination_conflict"
  | "report_quality_failed"
  | "report_followup_unavailable"
  | "report_open_unavailable"
  | "report_center_failed";

export interface ReportSummary {
  id: string;
  bucket: ReportBucket;
  display_name: string;
  filename: string;
  modified_at: string;
}

export interface ReportInventory {
  drafts: ReportSummary[];
  completed: ReportSummary[];
  read_at: string;
}

export interface ReportRevision {
  report_id: string;
  report_sha256: string;
  rag_evidence_sha256: string;
  index_generation: string;
}

export interface ReportQualityResult {
  passed: boolean;
  counts: {
    source_links: number;
    knowledge_links: number;
    topic_links: number;
    body_citations: number;
    references: number;
    total_links: number;
  };
  failures: ReportQualityFailure[];
  dataset_version: string;
  index_generation: string;
  revision: ReportRevision | null;
}

export interface ReportFollowupReady {
  status: "ready";
  passed: boolean;
  counts: {
    stale_backlinks: number;
    index_completed_matches: number;
    index_draft_matches: number;
    matching_trusted_datasets: number;
    current_evidence: number;
  };
  failures: ReportFollowupFailure[];
  affected_locators: string[];
  trusted_dataset_versions: string[];
}

export interface ReportFollowupUnavailable {
  status: "unavailable";
  error_code: "report_followup_unavailable";
}

export type ReportFollowupResult = ReportFollowupReady | ReportFollowupUnavailable;

export interface ReportCompletionResult {
  outcome: "completed" | "already_completed";
  report: ReportSummary;
  followup: ReportFollowupResult;
}
