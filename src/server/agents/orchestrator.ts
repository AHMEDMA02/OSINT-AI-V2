import path from "node:path";
import type {
  AgentId,
  InvestigationDepth,
  InvestigationRecord,
  InvestigationReport,
  ParsedTarget,
  RiskLevel,
  TargetType,
  VerificationStatus,
} from "../../shared/types.js";
import { z } from "zod";
import { getAppSettings, getNvidiaApiKey, getNvidiaModel, shortId } from "../config.js";
import { callNemotronVLJson, NvidiaApiError } from "../nvidiaClient.js";
import { UNTRUSTED_DATA_SYSTEM_RULE, wrapUntrustedData } from "../security.js";
import { saveInvestigation } from "../store.js";
import { selectToolsForTarget } from "../tools/index.js";
import { InvestigationContext, type StreamEmitter } from "./context.js";
import { ingestToolResult } from "./extractors.js";

const ACTIVE_CONTROLLERS = new Map<string, AbortController>();

export function getMaxConcurrentInvestigations(): number {
  const raw = Number(process.env.MAX_CONCURRENT_INVESTIGATIONS || 3);
  return Number.isFinite(raw) && raw >= 1 ? Math.min(20, Math.floor(raw)) : 3;
}

export function getActiveInvestigationCount(): number {
  return ACTIVE_CONTROLLERS.size;
}

const TargetExtractionSchema = z.object({
  targets: z
    .array(
      z.object({
        value: z.string().trim().min(1).max(256),
        type: z.enum(["ip", "domain", "email", "username", "phone", "name"]),
        confidence: z.number().min(0).max(1).optional().default(0.75),
      })
    )
    .optional()
    .default([]),
  intent: z.string().max(120).optional(),
});

const MissionPlanSchema = z.object({
  planSummary: z.string().max(1000).optional(),
  focusAreas: z.array(z.string().max(120)).max(12).optional(),
});

const CorrelationSchema = z.object({
  summary: z.string().max(1200).optional(),
  additionalLinks: z
    .array(
      z.object({
        title: z.string().max(200),
        detail: z.string().max(1000),
        confidence: z.number().min(0).max(1).optional().default(0.65),
      })
    )
    .max(8)
    .optional()
    .default([]),
});

const VerificationAuditSchema = z.object({
  summary: z.string().max(1200).optional(),
  assessments: z
    .array(
      z.object({
        id: z.string().max(40),
        status: z.enum(["verified", "inferred", "unverified"]),
        contradiction: z.string().max(500).optional(),
        note: z.string().max(500).optional(),
      })
    )
    .optional()
    .default([]),
});

const ReportSchema = z.object({
  executiveSummary: z.string().max(4000).optional(),
  riskLevel: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]).optional(),
  riskRationale: z.string().max(2000).optional(),
  methodology: z.string().max(2000).optional(),
  keyFindings: z.array(z.string().max(1000)).max(30).optional(),
  verifiedSummary: z.string().max(3000).optional(),
  inferredSummary: z.string().max(3000).optional(),
  unverifiedSummary: z.string().max(3000).optional(),
  infrastructureSummary: z.string().max(3000).optional(),
  digitalFootprintSummary: z.string().max(3000).optional(),
  exposureSummary: z.string().max(3000).optional(),
  recommendations: z.array(z.string().max(800)).max(20).optional(),
  limitations: z.array(z.string().max(800)).max(20).optional(),
});

export function cancelInvestigation(runId: string): boolean {
  const ctrl = ACTIVE_CONTROLLERS.get(runId);
  if (!ctrl) return false;
  ctrl.abort();
  return true;
}

function regexParseTargets(raw: string): ParsedTarget[] {
  const targets: ParsedTarget[] = [];
  const seen = new Set<string>();
  const add = (value: string, type: TargetType, confidence: number) => {
    const clean = value.trim();
    const k = `${type}:${clean.toLowerCase()}`;
    if (!clean || seen.has(k)) return;
    seen.add(k);
    targets.push({ value: clean, type, confidence });
  };

  for (const m of raw.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g)) {
    add(m[0], "ip", 0.99);
  }
  for (const m of raw.matchAll(/\b[a-zA-Z0-9._%+\-]{2,64}@[a-zA-Z0-9.\-]{2,64}\.[a-zA-Z]{2,}\b/g)) {
    add(m[0], "email", 0.99);
  }
  for (const m of raw.matchAll(/\+\d{7,15}\b/g)) {
    add(m[0], "phone", 0.97);
  }
  for (const m of raw.matchAll(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|dev|ai|gov|edu|co|uk|de|fr|dz|ru|info|biz|mil|app|xyz|me)\b/gi)) {
    const dom = m[0].toLowerCase();
    if (targets.some((t) => t.type === "email" && t.value.toLowerCase().includes(dom))) continue;
    add(dom, "domain", 0.94);
  }

  if (targets.length === 0) {
    const cleaned = raw.trim().replace(/^@/, "");
    if (/^[a-zA-Z0-9_.\-]{2,50}$/.test(cleaned)) {
      add(cleaned, "username", 0.8);
    } else if (/^[a-zA-Z\s'-]{3,60}$/.test(cleaned) && cleaned.includes(" ")) {
      add(cleaned, "name", 0.78);
    }
  }
  return targets;
}

function getAgentForTool(toolId: string): AgentId {
  if (["dns_lookup", "subdomain_enum", "whois_rdap", "ssl_cert", "http_probe", "ip_geo", "bgp_asn"].includes(toolId)) {
    return "infrastructure";
  }
  if (["shodan_intel", "email_breach"].includes(toolId)) return "threat";
  if (["username_scan", "github_intel"].includes(toolId)) return "social";
  if (["email_mx_intel", "email_identity_pipeline", "gravatar_lookup"].includes(toolId)) return "email";
  if (["phone_intel", "image_exif", "image_vision_vl"].includes(toolId)) return "identity";
  return "web";
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<void>
): Promise<void> {
  const queue = [...items];
  const workers = Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length > 0) {
      const next = queue.shift();
      if (next !== undefined) await fn(next);
    }
  });
  await Promise.all(workers);
}

export async function runMultiAgentInvestigation(params: {
  rawInput: string;
  depth?: InvestigationDepth;
  templateId?: string;
  imagePath?: string;
  imageOriginalName?: string;
  runId?: string;
  emit?: StreamEmitter;
}): Promise<InvestigationRecord> {
  const runId = params.runId || shortId(6);
  const settings = getAppSettings();
  const depth = params.depth || settings.defaultDepth;
  const modelUsed = getNvidiaModel();
  const abortController = new AbortController();
  ACTIVE_CONTROLLERS.set(runId, abortController);

  const displayInput = params.imageOriginalName || params.rawInput;
  const ctx = new InvestigationContext({
    runId,
    rawInput: displayInput,
    depth,
    modelUsed,
    templateId: params.templateId,
    signal: abortController.signal,
    emit: params.emit,
  });

  // Emit initial snapshot immediately so UI renders all 10 agents
  params.emit?.({ type: "snapshot", payload: ctx.toRecord() });

  try {
    // ── Mandatory NVIDIA API key check (zero silent fallbacks) ─────────────
    if (!getNvidiaApiKey()) {
      throw new NvidiaApiError(
        "NOT_CONFIGURED",
        "NVIDIA API key is required before launching an investigation. Configure it in Settings."
      );
    }

    // ── PHASE 1: Orchestrator Agent ────────────────────────────────────────
    const orchStart = Date.now();
    ctx.updateAgent("orchestrator", { status: "running", currentTask: "Parsing targets and planning mission" });
    ctx.addTimeline("planning", "Orchestrator started target parsing", "info", "orchestrator");

    const safeInput = params.rawInput.trim();

    let targets: ParsedTarget[];
    if (params.imagePath) {
      targets = [{ value: params.imagePath, type: "image", confidence: 1.0 }];
      ctx.intent = "image_forensics";
    } else {
      targets = regexParseTargets(safeInput);
      if (targets.length === 0) {
        ctx.postMessage("orchestrator", "orchestrator", "plan", "Using Nemotron VL to extract structured targets from free-form prompt.");
        const extracted = await callNemotronVLJson(
          {
            signal: ctx.signal,
            enableThinking: false,
            maxTokens: 1024,
            temperature: 0.1,
            messages: [
              {
                role: "system",
                content:
                  `${UNTRUSTED_DATA_SYSTEM_RULE}\nExtract public OSINT investigation targets from user input. Return strict JSON: {"targets":[{"value":"...","type":"ip|domain|email|username|phone|name","confidence":0.0}],"intent":"short label"}.`,
              },
              { role: "user", content: wrapUntrustedData("user_input", safeInput) },
            ],
          },
          TargetExtractionSchema
        );
        targets = extracted.targets.filter((t) => t.value && t.type);
        if (extracted.intent) ctx.intent = extracted.intent;
      }
    }

    if (targets.length === 0) {
      throw new Error("Could not identify a valid OSINT target (IP, domain, email, username, phone, name, or image).");
    }

    ctx.targets = targets.map((t) => ({
      ...t,
      value: t.type === "image" && params.imageOriginalName ? params.imageOriginalName : t.value,
    }));
    ctx.primaryTarget = ctx.targets[0].value;
    ctx.primaryType = ctx.targets[0].type;
    ctx.title = ctx.targets.length > 1 ? ctx.targets.map((t) => t.value).join(" + ") : ctx.primaryTarget;

    // Seed root entities
    const rootNodes = targets.map((t) =>
      ctx.addEntity({
        value: t.type === "image" && params.imageOriginalName ? params.imageOriginalName : t.value,
        type: t.type === "name" ? "name" : t.type === "phone" ? "phone" : t.type === "image" ? "image" : t.type,
        confidence: 1.0,
        status: "verified",
        source: "user_input",
        isRoot: true,
      })
    );

    // Build dynamic execution plan
    const plannedTasks: Array<{ toolId: string; target: string; rootIdx: number; agentId: AgentId }> = [];
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      const toolIds = selectToolsForTarget(t.type, depth);
      for (const toolId of toolIds) {
        if (toolId === "wayback_history" && !settings.includeWayback) continue;
        plannedTasks.push({
          toolId,
          target: t.value,
          rootIdx: i,
          agentId: getAgentForTool(toolId),
        });
      }
    }

    // Ask Nemotron VL Orchestrator for strategic mission plan (also verifies live model connectivity early!)
    const activeSpecialistIds = [...new Set(plannedTasks.map((t) => t.agentId))];
    let planNote = `Dispatched ${plannedTasks.length} tool(s) across ${activeSpecialistIds.length} specialized agent(s) at ${depth} depth.`;
    try {
      const planJson = await callNemotronVLJson(
        {
          signal: ctx.signal,
          enableThinking: false,
          maxTokens: 1024,
          temperature: 0.1,
          messages: [
            {
              role: "system",
              content:
                `${UNTRUSTED_DATA_SYSTEM_RULE}\nYou are the Orchestrator Agent of an OSINT platform. Respond ONLY with strict JSON: {"planSummary":"1-2 sentence mission plan","focusAreas":["area1","area2"]}.`,
            },
            {
              role: "user",
              content: wrapUntrustedData("mission_inputs", {
                targets: ctx.targets,
                depth,
                plannedAgents: activeSpecialistIds,
                plannedTools: plannedTasks.map((p) => p.toolId),
              }),
            },
          ],
        },
        MissionPlanSchema
      );
      if (planJson.planSummary) planNote = planJson.planSummary;
    } catch (err) {
      // If Nemotron VL rejects key / unavailable / rate-limited, fail loudly & honestly!
      throw err;
    }

    ctx.postMessage("orchestrator", "broadcast", "plan", planNote);
    ctx.updateAgent("orchestrator", {
      status: "done",
      currentTask: `Planned ${plannedTasks.length} tasks`,
      tasksCompleted: 1,
      durationMs: Date.now() - orchStart,
    });
    ctx.addTimeline("planning", `Mission plan finalized (${plannedTasks.length} tasks)`, "success", "orchestrator", planNote);

    // Mark unused specialist agents as skipped
    const specialistIds: AgentId[] = ["infrastructure", "social", "email", "identity", "web", "threat"];
    for (const sid of specialistIds) {
      if (activeSpecialistIds.includes(sid)) {
        const count = plannedTasks.filter((t) => t.agentId === sid).length;
        ctx.updateAgent(sid, { status: "queued", currentTask: `${count} task(s) queued` });
      } else {
        ctx.updateAgent(sid, { status: "skipped", currentTask: "Not required for target type" });
      }
    }

    // ── PHASE 2: Parallel Specialist Tool Execution ────────────────────────
    ctx.addTimeline("collection", `Executing ${plannedTasks.length} OSINT tool tasks`, "info", "orchestrator");

    const agentStartTimes = new Map<AgentId, number>();
    await runWithConcurrency(plannedTasks, settings.maxConcurrentTools, async (task) => {
      if (ctx.signal.aborted) return;
      if (!agentStartTimes.has(task.agentId)) {
        agentStartTimes.set(task.agentId, Date.now());
      }
      ctx.updateAgent(task.agentId, { status: "running", currentTask: `Running ${task.toolId}` });
      ctx.postMessage("orchestrator", task.agentId, "dispatch", `Execute ${task.toolId} on ${path.basename(task.target)}`);

      const res = await ctx.runToolOnce(task.toolId, task.target);
      ingestToolResult(ctx, task.agentId, rootNodes[task.rootIdx], res);

      const ag = ctx.agents.find((a) => a.id === task.agentId);
      if (ag) {
        ctx.updateAgent(task.agentId, {
          tasksCompleted: ag.tasksCompleted + 1,
          durationMs: Date.now() - (agentStartTimes.get(task.agentId) || Date.now()),
          addError: res.status === "error" ? `${res.toolId}: ${res.error}` : undefined,
        });
      }

      if (res.status === "ok") {
        ctx.postMessage(task.agentId, "correlation", "finding", `${res.toolName} returned verified public data (${res.elapsedMs}ms).`);
      } else if (res.status === "error") {
        ctx.postMessage(task.agentId, "orchestrator", "error", `${res.toolName} failed: ${res.error}`);
      }
    });

    if (ctx.signal.aborted) {
      throw new NvidiaApiError("TIMEOUT", "Investigation cancelled by user.");
    }

    // Finalize specialist agent statuses
    for (const sid of activeSpecialistIds) {
      const ag = ctx.agents.find((a) => a.id === sid);
      if (!ag) continue;
      const hadError = ag.errors.length > 0 && ag.findingsProduced === 0;
      ctx.updateAgent(sid, {
        status: hadError ? "error" : "done",
        currentTask: hadError ? "Completed with tool errors" : `Completed (${ag.tasksCompleted} tools)`,
      });
    }

    // Check if DNS discovered an IP for a domain target — enrich Threat Agent via Shodan if not yet checked
    if (ctx.primaryType === "domain") {
      const firstIp = ctx.entities.find((e) => e.type === "ip");
      const alreadyChecked = ctx.toolResults.some((r) => r.toolId === "shodan_intel" && r.target === firstIp?.value);
      if (firstIp && !alreadyChecked) {
        ctx.updateAgent("threat", { status: "running", currentTask: `Pivot Shodan scan on ${firstIp.value}` });
        ctx.postMessage("infrastructure", "threat", "handoff", `Handing off resolved IP ${firstIp.value} for exposure check.`);
        const res = await ctx.runToolOnce("shodan_intel", firstIp.value);
        ingestToolResult(ctx, "threat", firstIp, res);
        ctx.updateAgent("threat", { status: "done", currentTask: `Scanned ${firstIp.value}` });
      }
    }

    // ── PHASE 3: Data Correlation Agent ────────────────────────────────────
    const corrStart = Date.now();
    ctx.updateAgent("correlation", { status: "running", currentTask: "Correlating entities and building graph" });
    ctx.addTimeline("correlation", "Data Correlation Agent analyzing cross-source links", "info", "correlation");

    let correlationNote = `Linked ${ctx.entities.length} entities via ${ctx.edges.length} evidence-backed relationships.`;
    try {
      const corrJson = await callNemotronVLJson(
        {
          signal: ctx.signal,
          enableThinking: false,
          maxTokens: 2048,
          temperature: 0.15,
          messages: [
            {
              role: "system",
              content:
                `${UNTRUSTED_DATA_SYSTEM_RULE}\nYou are the Data Correlation Agent. Analyze ONLY the supplied OSINT entities and findings inside <UNTRUSTED_DATA>. Identify concrete cross-source relationships without inventing facts. Return strict JSON: {"summary":"1-2 sentences","additionalLinks":[{"title":"...","detail":"...","confidence":0.0}]}.`,
            },
            {
              role: "user",
              content: wrapUntrustedData("correlation_context", {
                targets: ctx.targets,
                entities: ctx.entities.slice(0, 45).map((e) => ({ value: e.value, type: e.type, status: e.status, sources: e.sources })),
                findings: ctx.findings.map((f) => ({ id: f.id, category: f.category, title: f.title, status: f.status })),
              }),
            },
          ],
        },
        CorrelationSchema
      );
      if (corrJson.summary) correlationNote = corrJson.summary;
      for (const link of corrJson.additionalLinks.slice(0, 4)) {
        if (link?.title && link?.detail) {
          ctx.addFinding({
            category: "identity",
            title: `Correlation: ${link.title}`,
            detail: link.detail,
            status: "inferred",
            confidence: Math.min(0.85, Math.max(0.3, Number(link.confidence ?? 0.65))),
            reliability: "medium",
            evidenceIds: [],
            agentId: "correlation",
          });
        }
      }
    } catch (err) {
      throw err;
    }

    ctx.postMessage("correlation", "verification", "handoff", correlationNote);
    ctx.updateAgent("correlation", {
      status: "done",
      currentTask: `${ctx.entities.length} nodes · ${ctx.edges.length} edges`,
      tasksCompleted: 1,
      durationMs: Date.now() - corrStart,
    });
    ctx.addTimeline("correlation", "Entity relationship graph built", "success", "correlation", correlationNote);

    // ── PHASE 4: Verification Agent ────────────────────────────────────────
    const verStart = Date.now();
    ctx.updateAgent("verification", { status: "running", currentTask: "Auditing evidence and checking contradictions" });
    ctx.addTimeline("verification", "Verification Agent auditing finding statuses", "info", "verification");

    if (settings.autoVerify && ctx.findings.length > 0) {
      try {
        const audit = await callNemotronVLJson(
          {
            signal: ctx.signal,
            enableThinking: false,
            maxTokens: 2560,
            temperature: 0.1,
            messages: [
              {
                role: "system",
                content:
                  `${UNTRUSTED_DATA_SYSTEM_RULE}\nYou are the Verification Agent. Audit every finding strictly against its evidenceIds. Rules: "verified" = directly returned by high-reliability public API/tool with evidence; "inferred" = logically deduced or approximate (e.g. IP geo, visual clues, username match); "unverified" = weak single source or missing evidence. Flag real contradictions only. Return strict JSON: {"summary":"...","assessments":[{"id":"F-1","status":"verified|inferred|unverified","contradiction":""}]}.`,
              },
              {
                role: "user",
                content: wrapUntrustedData("findings_to_audit", {
                  findings: ctx.findings.map((f) => ({
                    id: f.id,
                    category: f.category,
                    title: f.title,
                    detail: f.detail,
                    currentStatus: f.status,
                    evidenceIds: f.evidenceIds,
                    reliability: f.reliability,
                  })),
                }),
              },
            ],
          },
          VerificationAuditSchema
        );

        for (const a of audit.assessments) {
          const f = ctx.findings.find((item) => item.id === a.id);
          if (!f) continue;
          if (["verified", "inferred", "unverified"].includes(a.status)) {
            // Never allow upgrading a zero-evidence finding to verified
            if (a.status === "verified" && f.evidenceIds.length === 0) {
              f.status = "inferred";
            } else {
              f.status = a.status;
            }
          }
          if (a.contradiction && a.contradiction.trim()) {
            f.contradiction = a.contradiction.trim();
            ctx.updateAgent("verification", { addWarning: `${f.id}: ${f.contradiction}` });
          }
        }
        ctx.postMessage(
          "verification",
          "reporting",
          "verification",
          audit?.summary || "Verification complete: findings classified into Verified, Inferred, and Unverified."
        );
      } catch (err) {
        throw err;
      }
    }

    const vCount = ctx.findings.filter((f) => f.status === "verified").length;
    const iCount = ctx.findings.filter((f) => f.status === "inferred").length;
    const uCount = ctx.findings.filter((f) => f.status === "unverified").length;
    ctx.updateAgent("verification", {
      status: "done",
      currentTask: `${vCount} verified · ${iCount} inferred · ${uCount} unverified`,
      tasksCompleted: 1,
      durationMs: Date.now() - verStart,
    });
    ctx.addTimeline(
      "verification",
      `Audit complete (${vCount} verified, ${iCount} inferred, ${uCount} unverified)`,
      "success",
      "verification"
    );

    // ── PHASE 5: Reporting Agent ───────────────────────────────────────────
    const repStart = Date.now();
    ctx.updateAgent("reporting", { status: "running", currentTask: "Generating intelligence report via Nemotron VL" });
    ctx.addTimeline("reporting", "Reporting Agent synthesizing final dossier", "info", "reporting");

    const repJson = await callNemotronVLJson(
      {
        signal: ctx.signal,
        enableThinking: false,
        maxTokens: 4096,
        temperature: 0.2,
        messages: [
          {
            role: "system",
            content:
              `${UNTRUSTED_DATA_SYSTEM_RULE}\nYou are the Reporting Agent of a professional OSINT intelligence platform. Synthesize ONLY facts present in the supplied findings and evidence inside <UNTRUSTED_DATA>. Clearly distinguish verified, inferred, and unverified information, and cite evidence IDs like [EV-1]. Return strict JSON matching: {"executiveSummary":"","riskLevel":"LOW|MEDIUM|HIGH|CRITICAL","riskRationale":"","methodology":"","keyFindings":[""],"verifiedSummary":"","inferredSummary":"","unverifiedSummary":"","infrastructureSummary":"","digitalFootprintSummary":"","exposureSummary":"","recommendations":[""],"limitations":[""]}.`,
          },
          {
            role: "user",
            content: wrapUntrustedData("investigation_dossier", {
              targets: ctx.targets,
              depth,
              stats: ctx.toRecord().stats,
              findings: ctx.findings,
              evidenceIndex: ctx.evidence.map((e) => ({ id: e.id, source: e.sourceName, reliability: e.reliability, summary: e.summary })),
              failedTools: ctx.toolResults.filter((t) => t.status === "error").map((t) => ({ tool: t.toolId, error: t.error })),
            }),
          },
        ],
      },
      ReportSchema
    );

    const riskLevel: RiskLevel = repJson.riskLevel || "UNKNOWN";

    ctx.report = {
      executiveSummary: repJson?.executiveSummary || "No summary generated.",
      riskLevel,
      riskRationale: repJson?.riskRationale || "Assessed from collected evidence.",
      methodology: repJson?.methodology || `Executed ${ctx.toolResults.length} OSINT tools at ${depth} depth across active specialist agents.`,
      keyFindings: Array.isArray(repJson?.keyFindings) ? repJson.keyFindings : [],
      verifiedSummary: repJson?.verifiedSummary || "",
      inferredSummary: repJson?.inferredSummary || "",
      unverifiedSummary: repJson?.unverifiedSummary || "",
      infrastructureSummary: repJson?.infrastructureSummary || "",
      digitalFootprintSummary: repJson?.digitalFootprintSummary || "",
      exposureSummary: repJson?.exposureSummary || "",
      recommendations: Array.isArray(repJson?.recommendations) ? repJson.recommendations : [],
      limitations: Array.isArray(repJson?.limitations) ? repJson.limitations : [],
      generatedByModel: modelUsed,
      generatedAt: new Date().toISOString(),
    };

    ctx.postMessage("reporting", "broadcast", "report", `Intelligence report finalized — Risk Level: ${riskLevel}.`);
    ctx.updateAgent("reporting", {
      status: "done",
      currentTask: `Report complete (${riskLevel})`,
      tasksCompleted: 1,
      durationMs: Date.now() - repStart,
    });
    ctx.addTimeline("reporting", `Final report ready — Risk: ${riskLevel}`, "success", "reporting");

    ctx.status = "completed";
    ctx.finishedAt = new Date().toISOString();
    const record = ctx.toRecord();
    if (settings.saveReports) {
      saveInvestigation(record);
    }
    params.emit?.({ type: "done", payload: record });
    return record;
  } catch (err) {
    const isCancelled = abortController.signal.aborted;
    const message = err instanceof Error ? err.message : String(err);
    ctx.status = isCancelled ? "cancelled" : "failed";
    ctx.error = isCancelled ? "Investigation cancelled by user." : message;
    ctx.finishedAt = new Date().toISOString();
    ctx.addTimeline(
      isCancelled ? "cancelled" : "error",
      isCancelled ? "Investigation cancelled" : "Investigation failed",
      isCancelled ? "warning" : "error",
      "orchestrator",
      ctx.error
    );
    ctx.postMessage("orchestrator", "broadcast", isCancelled ? "warning" : "error", ctx.error);
    for (const ag of ctx.agents) {
      if (ag.status === "running" || ag.status === "queued") {
        ctx.updateAgent(ag.id, {
          status: isCancelled ? "skipped" : "error",
          currentTask: isCancelled ? "Cancelled" : "Halted due to error",
          addError: isCancelled ? undefined : ctx.error,
        });
      }
    }
    const record = ctx.toRecord();
    if (settings.saveReports) {
      saveInvestigation(record);
    }
    params.emit?.({ type: "error", payload: { message: ctx.error, record } });
    return record;
  } finally {
    ACTIVE_CONTROLLERS.delete(runId);
  }
}
