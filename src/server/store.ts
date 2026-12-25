import fs from "node:fs";
import path from "node:path";
import type { InvestigationRecord } from "../shared/types.js";
import { DATA_DIR } from "./config.js";

const INVESTIGATIONS_FILE = path.join(DATA_DIR, "investigations.json");
const MAX_SAVED_INVESTIGATIONS = 100;

let storeCache: Map<string, InvestigationRecord> | null = null;

function ensureDir(): void {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  } catch {
    // ignore
  }
}

function loadStore(): Map<string, InvestigationRecord> {
  if (storeCache) return storeCache;
  storeCache = new Map();
  try {
    if (fs.existsSync(INVESTIGATIONS_FILE)) {
      const arr = JSON.parse(fs.readFileSync(INVESTIGATIONS_FILE, "utf-8"));
      if (Array.isArray(arr)) {
        for (const rec of arr) {
          if (rec?.runId) storeCache.set(rec.runId, rec);
        }
      }
    }
  } catch {
    // ignore corrupt file
  }
  return storeCache;
}

function persist(): void {
  const map = loadStore();
  ensureDir();
  try {
    const sorted = [...map.values()]
      .sort((a, b) => (b.startedAt || "").localeCompare(a.startedAt || ""))
      .slice(0, MAX_SAVED_INVESTIGATIONS);
    fs.writeFileSync(INVESTIGATIONS_FILE, JSON.stringify(sorted, null, 2), "utf-8");
  } catch {
    // keep in memory
  }
}

export function saveInvestigation(record: InvestigationRecord): void {
  const map = loadStore();
  const correlations = findCorrelations(record);
  map.set(record.runId, { ...record, correlations });
  persist();
}

export function getInvestigation(runId: string): InvestigationRecord | null {
  const map = loadStore();
  return map.get(runId) || null;
}

export function listInvestigations(): InvestigationRecord[] {
  const map = loadStore();
  return [...map.values()].sort((a, b) => (b.startedAt || "").localeCompare(a.startedAt || ""));
}

export function listInvestigationSummaries() {
  return listInvestigations().map((r) => ({
    runId: r.runId,
    title: r.title,
    primaryTarget: r.primaryTarget,
    primaryType: r.primaryType,
    targets: r.targets,
    depth: r.depth,
    status: r.status,
    bookmarked: r.bookmarked,
    startedAt: r.startedAt,
    finishedAt: r.finishedAt,
    elapsedMs: r.elapsedMs,
    riskLevel: r.report?.riskLevel || "UNKNOWN",
    stats: r.stats,
    error: r.error,
    modelUsed: r.modelUsed,
  }));
}

export function toggleBookmark(runId: string): InvestigationRecord | null {
  const map = loadStore();
  const existing = map.get(runId);
  if (!existing) return null;
  existing.bookmarked = !existing.bookmarked;
  persist();
  return existing;
}

export function updateInvestigationNotes(runId: string, notes: string): InvestigationRecord | null {
  const map = loadStore();
  const existing = map.get(runId);
  if (!existing) return null;
  existing.notes = notes.slice(0, 10000);
  persist();
  return existing;
}

export function deleteInvestigation(runId: string): boolean {
  const map = loadStore();
  const ok = map.delete(runId);
  if (ok) persist();
  return ok;
}

/**
 * Finds shared high-signal entities across saved investigations.
 */
export function findCorrelations(record: InvestigationRecord) {
  const map = loadStore();
  const myEntities = new Map<string, { value: string; type: string }>();
  for (const e of record.entities) {
    if (["ip", "domain", "email", "username", "org", "asn", "phone"].includes(e.type)) {
      myEntities.set(`${e.type}:${e.value.toLowerCase()}`, { value: e.value, type: e.type });
    }
  }
  const matches: Array<{
    runId: string;
    target: string;
    sharedEntities: Array<{ value: string; type: string }>;
  }> = [];

  for (const other of map.values()) {
    if (other.runId === record.runId) continue;
    const shared: Array<{ value: string; type: string }> = [];
    for (const oe of other.entities) {
      const k = `${oe.type}:${oe.value.toLowerCase()}`;
      if (myEntities.has(k) && !shared.some((s) => s.value.toLowerCase() === oe.value.toLowerCase() && s.type === oe.type)) {
        shared.push({ value: oe.value, type: oe.type });
      }
    }
    if (shared.length > 0) {
      matches.push({
        runId: other.runId,
        target: other.primaryTarget,
        sharedEntities: shared.slice(0, 10),
      });
    }
  }
  return matches.slice(0, 8);
}

export function getDashboardMetrics() {
  const all = listInvestigations();
  const totalEntities = all.reduce((acc, r) => acc + (r.stats?.entitiesCount || 0), 0);
  const totalVerified = all.reduce((acc, r) => acc + (r.stats?.verifiedCount || 0), 0);
  const totalInferred = all.reduce((acc, r) => acc + (r.stats?.inferredCount || 0), 0);
  const totalUnverified = all.reduce((acc, r) => acc + (r.stats?.unverifiedCount || 0), 0);
  const totalExposures = all.reduce((acc, r) => acc + (r.stats?.exposuresCount || 0), 0);
  const totalToolsRun = all.reduce(
    (acc, r) => acc + (r.stats?.toolsSucceeded || 0) + (r.stats?.toolsEmpty || 0) + (r.stats?.toolsFailed || 0),
    0
  );
  const byType: Record<string, number> = {};
  const byRisk: Record<string, number> = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0, UNKNOWN: 0 };
  for (const r of all) {
    byType[r.primaryType] = (byType[r.primaryType] || 0) + 1;
    const risk = r.report?.riskLevel || "UNKNOWN";
    byRisk[risk] = (byRisk[risk] || 0) + 1;
  }

  return {
    totalInvestigations: all.length,
    completedCount: all.filter((r) => r.status === "completed").length,
    failedCount: all.filter((r) => r.status === "failed").length,
    bookmarkedCount: all.filter((r) => r.bookmarked).length,
    totalEntities,
    totalVerified,
    totalInferred,
    totalUnverified,
    totalExposures,
    totalToolsRun,
    byType,
    byRisk,
    recent: listInvestigationSummaries().slice(0, 8),
  };
}
