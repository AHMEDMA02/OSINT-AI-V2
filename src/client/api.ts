import type {
  AgentSnapshot,
  AppSettings,
  InvestigationDepth,
  InvestigationRecord,
  InvestigationTemplate,
  NvidiaStatus,
  OptionalKeyStatus,
  RiskLevel,
  TargetType,
  ToolDefinition,
  ToolExecutionResult,
} from "../shared/types";

export interface InvestigationSummary {
  runId: string;
  title: string;
  primaryTarget: string;
  primaryType: TargetType;
  targets: Array<{ value: string; type: TargetType; confidence: number }>;
  depth: InvestigationDepth;
  status: "running" | "completed" | "failed" | "cancelled";
  bookmarked: boolean;
  startedAt: string;
  finishedAt: string | null;
  elapsedMs: number;
  riskLevel: RiskLevel;
  stats: InvestigationRecord["stats"];
  error: string | null;
  modelUsed: string;
}

export interface DashboardMetrics {
  totalInvestigations: number;
  completedCount: number;
  failedCount: number;
  bookmarkedCount: number;
  totalEntities: number;
  totalVerified: number;
  totalInferred: number;
  totalUnverified: number;
  totalExposures: number;
  totalToolsRun: number;
  byType: Record<string, number>;
  byRisk: Record<string, number>;
  recent: InvestigationSummary[];
  nvidia: NvidiaStatus;
  toolCount: number;
  agentCount: number;
}

export interface NvidiaTestResult {
  ok: boolean;
  status: "connected" | "invalid_key" | "rate_limited" | "model_unavailable" | "error";
  latencyMs: number;
  model: string;
  modelAvailable: boolean;
  availableModels: string[];
  message: string;
  finishReason?: string | null;
  responsePreview?: string;
  reasoningReturned?: boolean;
  tokensUsed?: number | null;
  errorCode?: string;
  nvidiaStatus?: NvidiaStatus;
}

export type StreamCallback = (event: string, data: any) => void;

export interface AuthStatus {
  authRequired: boolean;
  authenticated: boolean;
  tokenConfigured: boolean;
  mode: "production" | "development";
}

// Held strictly in JS memory (never localStorage, sessionStorage, or cookies).
let sessionToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  sessionToken = token && token.trim() ? token.trim() : null;
}

export function clearAuthToken(): void {
  sessionToken = null;
}

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

function buildAuthHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  if (sessionToken) {
    headers.set("Authorization", `Bearer ${sessionToken}`);
  }
  return headers;
}

async function jsonRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: buildAuthHeaders(init?.headers),
  });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    unauthorizedHandler?.();
  }
  if (!res.ok) {
    throw new Error(data?.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getAuthStatus: () => jsonRequest<AuthStatus>("/api/auth/status"),

  login: (token: string) =>
    jsonRequest<{ ok: boolean; authRequired: boolean; sessionToken: string | null }>("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    }),

  logout: () => jsonRequest<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),

  getNvidiaStatus: () => jsonRequest<NvidiaStatus>("/api/nvidia/status"),

  configureNvidia: (body: { apiKey: string; testNow?: boolean }) =>
    jsonRequest<{ status: NvidiaStatus; test?: NvidiaTestResult; error?: string }>("/api/nvidia/configure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),

  testNvidia: (body?: { apiKey?: string }) =>
    jsonRequest<NvidiaTestResult>("/api/nvidia/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    }),

  clearNvidiaKey: () =>
    jsonRequest<{ status: NvidiaStatus }>("/api/nvidia/key", { method: "DELETE" }),

  getSettings: () => jsonRequest<AppSettings>("/api/settings"),

  updateSettings: (patch: Partial<AppSettings>) =>
    jsonRequest<AppSettings>("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    }),

  getOptionalKeysStatus: () => jsonRequest<OptionalKeyStatus[]>("/api/settings/keys-status"),

  getAgents: () => jsonRequest<Array<Omit<AgentSnapshot, "status" | "currentTask" | "tasksCompleted" | "findingsProduced" | "durationMs" | "errors" | "warnings">>>("/api/agents"),

  getTemplates: () => jsonRequest<InvestigationTemplate[]>("/api/templates"),

  getTools: () => jsonRequest<{ tools: ToolDefinition[]; weights: Record<string, number> }>("/api/tools"),

  runTool: (toolId: string, target: string) =>
    jsonRequest<ToolExecutionResult>("/api/tools/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ toolId, target }),
    }),

  runImageTool: async (toolId: "image_exif" | "image_vision_vl", file: File) => {
    const fd = new FormData();
    fd.append("toolId", toolId);
    fd.append("image", file);
    return jsonRequest<ToolExecutionResult>("/api/tools/run-image", {
      method: "POST",
      body: fd,
    });
  },

  updateToolWeight: (toolId: string, delta: number) =>
    jsonRequest<{ toolId: string; weight: number; weights: Record<string, number> }>("/api/tools/weights", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ toolId, delta }),
    }),

  resetToolWeights: () =>
    jsonRequest<{ weights: Record<string, number>; tools: ToolDefinition[] }>("/api/tools/weights/reset", {
      method: "POST",
    }),

  getDashboard: () => jsonRequest<DashboardMetrics>("/api/dashboard"),

  listInvestigations: () => jsonRequest<InvestigationSummary[]>("/api/investigations"),

  getInvestigation: (runId: string) => jsonRequest<InvestigationRecord>(`/api/investigations/${encodeURIComponent(runId)}`),

  toggleBookmark: (runId: string) =>
    jsonRequest<{ runId: string; bookmarked: boolean }>(`/api/investigations/${encodeURIComponent(runId)}/bookmark`, {
      method: "POST",
    }),

  saveNotes: (runId: string, notes: string) =>
    jsonRequest<{ runId: string; notes: string }>(`/api/investigations/${encodeURIComponent(runId)}/notes`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ notes }),
    }),

  deleteInvestigation: (runId: string) =>
    jsonRequest<{ ok: boolean }>(`/api/investigations/${encodeURIComponent(runId)}`, {
      method: "DELETE",
    }),

  cancelInvestigation: (runId: string) =>
    jsonRequest<{ ok: boolean }>(`/api/investigations/${encodeURIComponent(runId)}/cancel`, {
      method: "POST",
    }),

  getExportUrl: (runId: string) => `/api/investigations/${encodeURIComponent(runId)}/export`,

  downloadExport: async (runId: string) => {
    const res = await fetch(`/api/investigations/${encodeURIComponent(runId)}/export`, {
      method: "GET",
      headers: buildAuthHeaders(),
    });
    if (res.status === 401) {
      unauthorizedHandler?.();
      throw new Error("Authentication required.");
    }
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(errText || `Export failed (${res.status})`);
    }
    const blob = await res.blob();
    const disp = res.headers.get("content-disposition") || "";
    const match = disp.match(/filename="([^"]+)"/i);
    const filename = match ? match[1] : `osint-report-${runId}.json`;
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objectUrl);
  },
};

async function consumeSseResponse(res: Response, onEvent: StreamCallback): Promise<void> {
  if (res.status === 401) {
    unauthorizedHandler?.();
  }
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    let msg = `Investigation failed to start (${res.status})`;
    try {
      const parsed = JSON.parse(errText);
      if (parsed?.error) msg = parsed.error;
    } catch {
      if (errText) msg = errText;
    }
    throw new Error(msg);
  }
  const reader = res.body?.getReader();
  if (!reader) {
    throw new Error("Streaming response unavailable.");
  }
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    let sepIndex = buffer.indexOf("\n\n");
    while (sepIndex !== -1) {
      const chunk = buffer.slice(0, sepIndex);
      buffer = buffer.slice(sepIndex + 2);
      sepIndex = buffer.indexOf("\n\n");

      let eventType = "message";
      const dataLines: string[] = [];
      for (const line of chunk.split(/\r?\n/)) {
        if (line.startsWith("event:")) {
          eventType = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }
      if (dataLines.length > 0) {
        const raw = dataLines.join("\n");
        try {
          onEvent(eventType, JSON.parse(raw));
        } catch {
          onEvent(eventType, raw);
        }
      }
    }
  }
}

export async function streamInvestigation(params: {
  target: string;
  depth: InvestigationDepth;
  templateId?: string;
  signal?: AbortSignal;
  onEvent: StreamCallback;
}): Promise<void> {
  const res = await fetch("/api/investigations/start", {
    method: "POST",
    headers: buildAuthHeaders({ "Content-Type": "application/json", Accept: "text/event-stream" }),
    body: JSON.stringify({
      target: params.target,
      depth: params.depth,
      templateId: params.templateId,
    }),
    signal: params.signal,
  });
  await consumeSseResponse(res, params.onEvent);
}

export async function streamImageInvestigation(params: {
  file: File;
  depth: InvestigationDepth;
  templateId?: string;
  signal?: AbortSignal;
  onEvent: StreamCallback;
}): Promise<void> {
  const fd = new FormData();
  fd.append("image", params.file);
  fd.append("depth", params.depth);
  if (params.templateId) fd.append("templateId", params.templateId);

  const res = await fetch("/api/investigations/start-image", {
    method: "POST",
    headers: buildAuthHeaders({ Accept: "text/event-stream" }),
    body: fd,
    signal: params.signal,
  });
  await consumeSseResponse(res, params.onEvent);
}
