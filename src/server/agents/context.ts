import type {
  AgentId,
  AgentMessage,
  AgentSnapshot,
  AgentStatus,
  EntityEdge,
  EntityNode,
  EvidenceRecord,
  Finding,
  InvestigationDepth,
  InvestigationRecord,
  InvestigationReport,
  ParsedTarget,
  ReliabilityLevel,
  TargetType,
  TimelineEvent,
  ToolExecutionResult,
  VerificationStatus,
} from "../../shared/types.js";
import { getToolWeight, shortId } from "../config.js";
import { executeTool } from "../tools/index.js";
import { createInitialAgentSnapshots } from "./definitions.js";

export type StreamEmitter = (event: {
  type: "snapshot" | "message" | "timeline" | "agent" | "tool" | "error" | "done";
  payload: any;
}) => void;

export class InvestigationContext {
  runId: string;
  title: string;
  rawInput: string;
  targets: ParsedTarget[] = [];
  primaryTarget = "";
  primaryType: TargetType = "domain";
  intent = "full_osint";
  depth: InvestigationDepth;
  templateId?: string;
  status: InvestigationRecord["status"] = "running";
  startedAt: string;
  startedAtMs: number;
  finishedAt: string | null = null;
  modelUsed: string;
  error: string | null = null;

  agents: AgentSnapshot[];
  messages: AgentMessage[] = [];
  timeline: TimelineEvent[] = [];
  toolResults: ToolExecutionResult[] = [];
  evidence: EvidenceRecord[] = [];
  findings: Finding[] = [];
  entities: EntityNode[] = [];
  edges: EntityEdge[] = [];
  report: InvestigationReport | null = null;

  signal: AbortSignal;
  private emitFn?: StreamEmitter;
  private entityIdx = new Map<string, string>();
  private edgeKeys = new Set<string>();
  private toolCache = new Map<string, Promise<ToolExecutionResult>>();

  constructor(params: {
    runId: string;
    rawInput: string;
    depth: InvestigationDepth;
    modelUsed: string;
    templateId?: string;
    signal: AbortSignal;
    emit?: StreamEmitter;
  }) {
    this.runId = params.runId;
    this.rawInput = params.rawInput;
    this.title = params.rawInput.slice(0, 64);
    this.depth = params.depth;
    this.modelUsed = params.modelUsed;
    this.templateId = params.templateId;
    this.startedAtMs = Date.now();
    this.startedAt = new Date().toISOString();
    this.signal = params.signal;
    this.emitFn = params.emit;
    this.agents = createInitialAgentSnapshots();
  }

  private emit(type: Parameters<StreamEmitter>[0]["type"], payload: any) {
    this.emitFn?.({ type, payload });
  }

  updateAgent(
    id: AgentId,
    patch: Partial<Pick<AgentSnapshot, "status" | "currentTask" | "tasksCompleted" | "findingsProduced" | "durationMs">> & {
      addError?: string;
      addWarning?: string;
    }
  ): void {
    const ag = this.agents.find((a) => a.id === id);
    if (!ag) return;
    if (patch.status !== undefined) ag.status = patch.status as AgentStatus;
    if (patch.currentTask !== undefined) ag.currentTask = patch.currentTask;
    if (patch.tasksCompleted !== undefined) ag.tasksCompleted = patch.tasksCompleted;
    if (patch.findingsProduced !== undefined) ag.findingsProduced = patch.findingsProduced;
    if (patch.durationMs !== undefined) ag.durationMs = patch.durationMs;
    if (patch.addError) ag.errors.push(patch.addError);
    if (patch.addWarning) ag.warnings.push(patch.addWarning);
    this.emit("agent", ag);
  }

  postMessage(
    fromAgent: AgentId,
    toAgent: AgentId | "broadcast",
    kind: AgentMessage["kind"],
    message: string
  ): void {
    const msg: AgentMessage = {
      id: `msg_${shortId(4)}`,
      ts: new Date().toISOString(),
      fromAgent,
      toAgent,
      kind,
      message,
    };
    this.messages.push(msg);
    this.emit("message", msg);
  }

  addTimeline(
    phase: string,
    title: string,
    severity: TimelineEvent["severity"] = "info",
    agentId?: AgentId,
    detail?: string
  ): void {
    const ev: TimelineEvent = {
      id: `tl_${shortId(4)}`,
      ts: new Date().toISOString(),
      phase,
      agentId,
      title,
      detail,
      severity,
    };
    this.timeline.push(ev);
    this.emit("timeline", ev);
  }

  /**
   * Deduplicated tool runner — ensures two agents never send duplicate requests for the same (toolId, target).
   */
  async runToolOnce(toolId: string, target: string): Promise<ToolExecutionResult> {
    const key = `${toolId}::${target.trim().toLowerCase()}`;
    const cached = this.toolCache.get(key);
    if (cached) return cached;

    const p = executeTool(toolId, target, this.signal).then((res) => {
      this.toolResults.push(res);
      this.emit("tool", res);
      return res;
    });
    this.toolCache.set(key, p);
    return p;
  }

  addEvidence(params: {
    toolId: string;
    sourceName: string;
    sourceUrl?: string;
    target: string;
    summary: string;
    rawSnippet: string;
    reliability: ReliabilityLevel;
    agentId: AgentId;
  }): EvidenceRecord {
    const ev: EvidenceRecord = {
      id: `EV-${this.evidence.length + 1}`,
      ...params,
      rawSnippet: params.rawSnippet.slice(0, 600),
      collectedAt: new Date().toISOString(),
    };
    this.evidence.push(ev);
    return ev;
  }

  addEntity(params: {
    value: string;
    type: EntityNode["type"];
    confidence: number;
    status: VerificationStatus;
    source: string;
    evidenceId?: string;
    isRoot?: boolean;
  }): EntityNode {
    const cleanVal = params.value.trim();
    const key = `${params.type}:${cleanVal.toLowerCase()}`;
    const existingId = this.entityIdx.get(key);
    if (existingId) {
      const node = this.entities.find((e) => e.id === existingId)!;
      if (!node.sources.includes(params.source)) node.sources.push(params.source);
      if (params.evidenceId && !node.evidenceIds.includes(params.evidenceId)) {
        node.evidenceIds.push(params.evidenceId);
      }
      node.confidence = Math.max(node.confidence, params.confidence);
      if (params.status === "verified") node.status = "verified";
      else if (params.status === "inferred" && node.status === "unverified") node.status = "inferred";
      return node;
    }

    const node: EntityNode = {
      id: `ent_${shortId(4)}`,
      value: cleanVal,
      type: params.type,
      confidence: Math.min(1, Math.max(0.1, Number(params.confidence.toFixed(2)))),
      status: params.status,
      sources: [params.source],
      evidenceIds: params.evidenceId ? [params.evidenceId] : [],
      isRoot: Boolean(params.isRoot),
    };
    this.entities.push(node);
    this.entityIdx.set(key, node.id);
    return node;
  }

  addEdge(params: {
    fromId: string;
    toId: string;
    relation: string;
    toolId: string;
    evidenceId?: string;
    confidence?: number;
  }): void {
    if (params.fromId === params.toId) return;
    const key = `${params.fromId}->${params.toId}:${params.relation}`;
    if (this.edgeKeys.has(key)) return;
    this.edgeKeys.add(key);
    this.edges.push({
      id: `edg_${shortId(4)}`,
      from: params.fromId,
      to: params.toId,
      relation: params.relation,
      evidenceId: params.evidenceId,
      toolId: params.toolId,
      confidence: params.confidence ?? 0.85,
    });
  }

  addFinding(params: Omit<Finding, "id">): Finding {
    const weightedConf = Math.min(
      0.99,
      Math.max(0.1, Number((params.confidence * getToolWeight(params.evidenceIds[0] ? this.evidence.find((e) => e.id === params.evidenceIds[0])?.toolId || "" : "")).toFixed(2)))
    );
    // Avoid exact duplicate title+category
    const dup = this.findings.find(
      (f) => f.category === params.category && f.title.toLowerCase() === params.title.toLowerCase()
    );
    if (dup) {
      for (const eid of params.evidenceIds) {
        if (!dup.evidenceIds.includes(eid)) dup.evidenceIds.push(eid);
      }
      if (params.status === "verified") dup.status = "verified";
      return dup;
    }
    const f: Finding = {
      id: `F-${this.findings.length + 1}`,
      ...params,
      confidence: params.evidenceIds.length > 0 ? weightedConf : params.confidence,
    };
    this.findings.push(f);
    const ag = this.agents.find((a) => a.id === params.agentId);
    if (ag) ag.findingsProduced += 1;
    return f;
  }

  toRecord(): InvestigationRecord {
    const verifiedCount = this.findings.filter((f) => f.status === "verified").length;
    const inferredCount = this.findings.filter((f) => f.status === "inferred").length;
    const unverifiedCount = this.findings.filter((f) => f.status === "unverified").length;
    const exposuresCount = this.findings.filter((f) => f.category === "exposure" || f.category === "threat").length;
    const socialCount = this.entities.filter((e) => e.type === "social").length;

    return {
      runId: this.runId,
      title: this.title,
      rawInput: this.rawInput,
      targets: this.targets,
      primaryTarget: this.primaryTarget,
      primaryType: this.primaryType,
      intent: this.intent,
      depth: this.depth,
      templateId: this.templateId,
      status: this.status,
      bookmarked: false,
      notes: "",
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      elapsedMs: Date.now() - this.startedAtMs,
      modelUsed: this.modelUsed,
      error: this.error,
      stats: {
        entitiesCount: this.entities.length,
        edgesCount: this.edges.length,
        evidenceCount: this.evidence.length,
        verifiedCount,
        inferredCount,
        unverifiedCount,
        toolsSucceeded: this.toolResults.filter((t) => t.status === "ok").length,
        toolsEmpty: this.toolResults.filter((t) => t.status === "empty").length,
        toolsFailed: this.toolResults.filter((t) => t.status === "error").length,
        exposuresCount,
        socialCount,
      },
      agents: this.agents,
      messages: this.messages,
      timeline: this.timeline,
      toolResults: this.toolResults,
      evidence: this.evidence,
      findings: this.findings,
      entities: this.entities,
      edges: this.edges,
      report: this.report,
    };
  }
}
