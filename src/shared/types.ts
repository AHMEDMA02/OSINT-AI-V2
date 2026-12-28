export type TargetType = "ip" | "domain" | "email" | "username" | "phone" | "name" | "image";

export type InvestigationDepth = "quick" | "standard" | "deep";

export type VerificationStatus = "verified" | "inferred" | "unverified";

export type ReliabilityLevel = "high" | "medium" | "low";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";

export type AgentId =
  | "orchestrator"
  | "infrastructure"
  | "social"
  | "email"
  | "identity"
  | "web"
  | "threat"
  | "correlation"
  | "verification"
  | "reporting";

export type AgentStatus = "idle" | "queued" | "running" | "done" | "error" | "skipped";

export interface NvidiaStatus {
  configured: boolean;
  keySource: "env" | "session" | "none";
  maskedKey: string;
  baseUrl: string;
  model: string;
  connectionStatus: "untested" | "connected" | "invalid_key" | "rate_limited" | "model_unavailable" | "error";
  lastTestedAt: string | null;
  latencyMs: number | null;
  modelAvailable: boolean | null;
  availableModels: string[];
  lastError: string | null;
}

export interface AppSettings {
  defaultDepth: InvestigationDepth;
  maxConcurrentTools: number;
  autoVerify: boolean;
  includeWayback: boolean;
  saveReports: boolean;
}

export interface ParsedTarget {
  value: string;
  type: TargetType;
  confidence: number;
}

export interface ToolDefinition {
  id: string;
  name: string;
  category: "infrastructure" | "network" | "identity" | "social" | "email" | "web" | "media" | "threat";
  description: string;
  supportedTargets: TargetType[];
  sourceName: string;
  requiresKey?: string;
  defaultReliability: ReliabilityLevel;
  confidenceWeight: number;
  depthTier: InvestigationDepth;
}

export interface ToolExecutionResult {
  toolId: string;
  toolName: string;
  category: ToolDefinition["category"];
  target: string;
  status: "ok" | "empty" | "error" | "skipped";
  elapsedMs: number;
  sourceName: string;
  sourceUrl?: string;
  reliability: ReliabilityLevel;
  data: Record<string, any>;
  error?: string;
  note?: string;
  executedAt: string;
}

export interface EvidenceRecord {
  id: string;
  toolId: string;
  sourceName: string;
  sourceUrl?: string;
  target: string;
  summary: string;
  rawSnippet: string;
  reliability: ReliabilityLevel;
  collectedAt: string;
  agentId: AgentId;
}

export interface Finding {
  id: string;
  category:
    | "infrastructure"
    | "identity"
    | "social"
    | "email"
    | "exposure"
    | "geolocation"
    | "web"
    | "media"
    | "threat";
  title: string;
  detail: string;
  status: VerificationStatus;
  confidence: number;
  reliability: ReliabilityLevel;
  evidenceIds: string[];
  agentId: AgentId;
  contradiction?: string;
}

export interface EntityNode {
  id: string;
  value: string;
  type:
    | "ip"
    | "domain"
    | "subdomain"
    | "email"
    | "username"
    | "social"
    | "phone"
    | "name"
    | "org"
    | "location"
    | "asn"
    | "port"
    | "cve"
    | "breach"
    | "cert"
    | "technology"
    | "url"
    | "image";
  confidence: number;
  status: VerificationStatus;
  sources: string[];
  evidenceIds: string[];
  isRoot: boolean;
}

export interface EntityEdge {
  id: string;
  from: string;
  to: string;
  relation: string;
  evidenceId?: string;
  toolId: string;
  confidence: number;
}

export interface AgentSnapshot {
  id: AgentId;
  name: string;
  role: string;
  responsibilities: string[];
  status: AgentStatus;
  currentTask: string;
  tasksCompleted: number;
  findingsProduced: number;
  durationMs: number;
  errors: string[];
  warnings: string[];
}

export interface AgentMessage {
  id: string;
  ts: string;
  fromAgent: AgentId;
  toAgent: AgentId | "broadcast";
  kind: "plan" | "dispatch" | "finding" | "handoff" | "warning" | "error" | "verification" | "report";
  message: string;
}

export interface TimelineEvent {
  id: string;
  ts: string;
  phase: string;
  agentId?: AgentId;
  title: string;
  detail?: string;
  severity: "info" | "success" | "warning" | "error";
}

export interface InvestigationReport {
  executiveSummary: string;
  riskLevel: RiskLevel;
  riskRationale: string;
  methodology: string;
  keyFindings: string[];
  verifiedSummary: string;
  inferredSummary: string;
  unverifiedSummary: string;
  infrastructureSummary: string;
  digitalFootprintSummary: string;
  exposureSummary: string;
  recommendations: string[];
  limitations: string[];
  generatedByModel: string;
  generatedAt: string;
}

export interface InvestigationRecord {
  runId: string;
  title: string;
  rawInput: string;
  targets: ParsedTarget[];
  primaryTarget: string;
  primaryType: TargetType;
  intent: string;
  depth: InvestigationDepth;
  templateId?: string;
  status: "running" | "completed" | "failed" | "cancelled";
  bookmarked: boolean;
  notes: string;
  startedAt: string;
  finishedAt: string | null;
  elapsedMs: number;
  modelUsed: string;
  error: string | null;
  stats: {
    entitiesCount: number;
    edgesCount: number;
    evidenceCount: number;
    verifiedCount: number;
    inferredCount: number;
    unverifiedCount: number;
    toolsSucceeded: number;
    toolsEmpty: number;
    toolsFailed: number;
    exposuresCount: number;
    socialCount: number;
  };
  agents: AgentSnapshot[];
  messages: AgentMessage[];
  timeline: TimelineEvent[];
  toolResults: ToolExecutionResult[];
  evidence: EvidenceRecord[];
  findings: Finding[];
  entities: EntityNode[];
  edges: EntityEdge[];
  report: InvestigationReport | null;
  correlations?: Array<{
    runId: string;
    target: string;
    sharedEntities: Array<{ value: string; type: string }>;
  }>;
}

export interface InvestigationTemplate {
  id: string;
  name: string;
  description: string;
  targetTypes: TargetType[];
  depth: InvestigationDepth;
  focusAgents: AgentId[];
  exampleTarget: string;
}

export type SourceOutcome = "found" | "not_found" | "unknown";

export type UnknownReason =
  | "blocked"
  | "rate_limited"
  | "timeout"
  | "error"
  | "missing_key"
  | "login_required";

export interface SourceCheckRecord {
  source: string;
  url?: string;
  outcome: SourceOutcome;
  reason?: UnknownReason;
  statusCode?: number;
  detail?: string;
}

export interface ConfirmedEmailAccount {
  platform: string;
  handle?: string;
  url: string;
  displayName?: string;
  avatarUrl?: string;
  bio?: string;
  location?: string;
  evidenceType:
    | "github_commit_email"
    | "github_public_email"
    | "gravatar_v3_profile"
    | "gravatar_verified_account"
    | "brave_exact_email"
    | "self_published_link";
  evidenceDetail: string;
  source: string;
  sourceUrl: string;
}

export interface PossibleEmailMatch {
  platform: string;
  handle: string;
  variant: string;
  url: string;
  displayName?: string;
  avatarUrl?: string;
  bio?: string;
  location?: string;
  score: number;
  reasons: string[];
  source: string;
  method: "public_api" | "http_profile";
}

export interface ManualCheckSite {
  platform: string;
  searchUrl: string;
  label: "not checked automatically";
  reason: string;
}

export interface EmailPipelineResult {
  email: string;
  isRoleAccount: boolean;
  usernameVariants: string[];
  linkedAccounts: ConfirmedEmailAccount[];
  possibleMatches: PossibleEmailMatch[];
  manualChecks: ManualCheckSite[];
  sourceOutcomes: SourceCheckRecord[];
  summary: {
    confirmedCount: number;
    possibleCount: number;
    unknownCount: number;
    notFoundCount: number;
    manualCount: number;
    text: string;
  };
}

export interface OptionalKeyStatus {
  envVar: string;
  label: string;
  configured: boolean;
  usedBy: string;
}

