import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { AppSettings, NvidiaStatus, OptionalKeyStatus } from "../shared/types.js";

const PROJECT_ROOT = path.resolve(process.cwd());
export const DATA_DIR = path.join(PROJECT_ROOT, "data");
const SETTINGS_FILE = path.join(DATA_DIR, "settings.json");
const CONF_FILE = path.join(DATA_DIR, "tool_confidence.json");
const LEGACY_CONF_FILE = path.join(PROJECT_ROOT, "core", "tool_confidence.json");

export const DEFAULT_NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1";
export const DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3.5-super-vl-120b-a12b";

const DEFAULT_SETTINGS: AppSettings = {
  defaultDepth: "standard",
  maxConcurrentTools: 6,
  autoVerify: true,
  includeWayback: true,
  saveReports: true,
};

// Runtime-only API key holder — NEVER written to disk, logs, or reports
let sessionNvidiaKey: string | null = null;
let configuredBaseUrl = (process.env.NVIDIA_BASE_URL || DEFAULT_NVIDIA_BASE_URL).replace(/\/+$/, "");
let configuredModel = process.env.NVIDIA_MODEL || DEFAULT_NVIDIA_MODEL;

let connectionMeta: Omit<NvidiaStatus, "configured" | "keySource" | "maskedKey" | "baseUrl" | "model"> = {
  connectionStatus: "untested",
  lastTestedAt: null,
  latencyMs: null,
  modelAvailable: null,
  availableModels: [],
  lastError: null,
};

function ensureDataDir(): void {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  } catch {
    // ignore read-only fs
  }
}

export function getNvidiaApiKey(): string | null {
  const key = sessionNvidiaKey || process.env.NVIDIA_API_KEY || "";
  return key.trim() ? key.trim() : null;
}

export function getNvidiaBaseUrl(): string {
  return configuredBaseUrl;
}

export function getNvidiaModel(): string {
  return configuredModel;
}

export function maskApiKey(key: string | null): string {
  if (!key) return "";
  if (key.length <= 10) return "••••••••";
  return `${key.slice(0, 6)}••••••${key.slice(-4)}`;
}

export function redactSecrets(input: string): string {
  let out = input;
  const key = getNvidiaApiKey();
  if (key && key.length >= 8) {
    out = out.split(key).join("[REDACTED_NVIDIA_KEY]");
  }
  out = out.replace(/nvapi-[A-Za-z0-9_-]{12,}/g, "nvapi-[REDACTED]");
  const envSecrets: Array<[string | undefined, string]> = [
    [process.env.SHODAN_API_KEY, "[REDACTED_SHODAN_KEY]"],
    [process.env.HIBP_API_KEY, "[REDACTED_HIBP_KEY]"],
    [process.env.GITHUB_TOKEN, "[REDACTED_GITHUB_TOKEN]"],
    [process.env.GRAVATAR_API_KEY, "[REDACTED_GRAVATAR_KEY]"],
    [process.env.BRAVE_SEARCH_API_KEY, "[REDACTED_BRAVE_KEY]"],
    [process.env.APP_ACCESS_TOKEN, "[REDACTED_ACCESS_TOKEN]"],
  ];
  for (const [secret, label] of envSecrets) {
    const trimmed = secret?.trim();
    if (trimmed && trimmed.length >= 8) {
      out = out.split(trimmed).join(label);
    }
  }
  return out;
}

export function getOptionalKeysStatus(): OptionalKeyStatus[] {
  return [
    {
      envVar: "GITHUB_TOKEN",
      label: "GitHub Personal Access Token",
      configured: Boolean(process.env.GITHUB_TOKEN?.trim()),
      usedBy: "Email identity pipeline & GitHub intelligence (raises API rate limits)",
    },
    {
      envVar: "GRAVATAR_API_KEY",
      label: "Gravatar REST API v3 Key",
      configured: Boolean(process.env.GRAVATAR_API_KEY?.trim()),
      usedBy: "Email identity pipeline & Gravatar v3 profile lookup",
    },
    {
      envVar: "BRAVE_SEARCH_API_KEY",
      label: "Brave Search API Key",
      configured: Boolean(process.env.BRAVE_SEARCH_API_KEY?.trim()),
      usedBy: "Email identity pipeline exact-email web search",
    },
    {
      envVar: "HIBP_API_KEY",
      label: "Have I Been Pwned API Key",
      configured: Boolean(process.env.HIBP_API_KEY?.trim()),
      usedBy: "Email breach exposure checks",
    },
    {
      envVar: "SHODAN_API_KEY",
      label: "Shodan API Key",
      configured: Boolean(process.env.SHODAN_API_KEY?.trim()),
      usedBy: "IP & infrastructure port/vulnerability intelligence",
    },
  ];
}

export function setNvidiaConfig(params: {
  apiKey?: string | null;
  baseUrl?: string;
  model?: string;
}): void {
  if (params.apiKey !== undefined) {
    sessionNvidiaKey = params.apiKey && params.apiKey.trim() ? params.apiKey.trim() : null;
    connectionMeta = {
      connectionStatus: "untested",
      lastTestedAt: null,
      latencyMs: null,
      modelAvailable: null,
      availableModels: [],
      lastError: null,
    };
  }
  if (params.baseUrl && params.baseUrl.trim()) {
    configuredBaseUrl = params.baseUrl.trim().replace(/\/+$/, "");
  }
  if (params.model && params.model.trim()) {
    configuredModel = params.model.trim();
  }
}

export function clearNvidiaSessionKey(): void {
  sessionNvidiaKey = null;
  connectionMeta = {
    connectionStatus: "untested",
    lastTestedAt: null,
    latencyMs: null,
    modelAvailable: null,
    availableModels: [],
    lastError: null,
  };
}

export function updateNvidiaConnectionMeta(
  update: Partial<typeof connectionMeta>
): void {
  connectionMeta = { ...connectionMeta, ...update };
}

export function getNvidiaStatus(): NvidiaStatus {
  const key = getNvidiaApiKey();
  const keySource = sessionNvidiaKey
    ? "session"
    : process.env.NVIDIA_API_KEY?.trim()
      ? "env"
      : "none";
  return {
    configured: Boolean(key),
    keySource,
    maskedKey: maskApiKey(key),
    baseUrl: configuredBaseUrl,
    model: configuredModel,
    ...connectionMeta,
  };
}

export function getAppSettings(): AppSettings {
  try {
    if (fs.existsSync(SETTINGS_FILE)) {
      const raw = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf-8"));
      return { ...DEFAULT_SETTINGS, ...raw };
    }
  } catch {
    // ignore
  }
  return { ...DEFAULT_SETTINGS };
}

export function updateAppSettings(patch: Partial<AppSettings>): AppSettings {
  const next: AppSettings = {
    ...getAppSettings(),
    ...patch,
    maxConcurrentTools: Math.max(1, Math.min(12, Number(patch.maxConcurrentTools ?? getAppSettings().maxConcurrentTools))),
  };
  ensureDataDir();
  try {
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(next, null, 2), "utf-8");
  } catch {
    // ignore
  }
  return next;
}

const DEFAULT_WEIGHTS: Record<string, number> = {
  dns_lookup: 1.15,
  subdomain_enum: 1.0,
  whois_rdap: 1.1,
  ssl_cert: 1.1,
  http_probe: 1.0,
  ip_geo: 1.0,
  shodan_intel: 1.15,
  robots_sitemap: 0.9,
  bgp_asn: 1.05,
  email_mx_intel: 1.15,
  email_breach: 1.2,
  gravatar_lookup: 1.0,
  username_scan: 0.95,
  github_intel: 1.15,
  phone_intel: 1.05,
  web_search_ddg: 0.85,
  image_exif: 1.15,
  image_vision_vl: 0.95,
  wayback_history: 1.0,
};

let weightsCache: Record<string, number> | null = null;

export function getToolWeights(): Record<string, number> {
  if (weightsCache) return { ...weightsCache };
  let base = { ...DEFAULT_WEIGHTS };
  for (const file of [LEGACY_CONF_FILE, CONF_FILE]) {
    try {
      if (fs.existsSync(file)) {
        const parsed = JSON.parse(fs.readFileSync(file, "utf-8"));
        if (parsed && typeof parsed === "object") {
          base = { ...base, ...parsed };
        }
      }
    } catch {
      // ignore
    }
  }
  weightsCache = base;
  return { ...base };
}

export function getToolWeight(toolId: string): number {
  const weights = getToolWeights();
  return typeof weights[toolId] === "number" ? weights[toolId] : 1.0;
}

export function updateToolWeight(toolId: string, delta: number): number {
  const next = getToolWeights();
  const current = typeof next[toolId] === "number" ? next[toolId] : 1.0;
  const clamped = Math.max(0.1, Math.min(2.0, Number((current + delta).toFixed(2))));
  next[toolId] = clamped;
  weightsCache = next;
  ensureDataDir();
  try {
    fs.writeFileSync(CONF_FILE, JSON.stringify(next, null, 2), "utf-8");
  } catch {
    // ignore
  }
  return clamped;
}

export function resetToolWeights(): Record<string, number> {
  weightsCache = { ...DEFAULT_WEIGHTS };
  ensureDataDir();
  try {
    fs.writeFileSync(CONF_FILE, JSON.stringify(weightsCache, null, 2), "utf-8");
  } catch {
    // ignore
  }
  return { ...weightsCache };
}

export function shortId(bytes = 6): string {
  return crypto.randomBytes(bytes).toString("hex");
}
