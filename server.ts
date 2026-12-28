import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import express, { type Request, type Response, type NextFunction } from "express";
import multer from "multer";
import { z } from "zod";
import {
  clearNvidiaSessionKey,
  getAppSettings,
  getNvidiaApiKey,
  getNvidiaStatus,
  getOptionalKeysStatus,
  getToolWeights,
  resetToolWeights,
  setNvidiaConfig,
  shortId,
  updateAppSettings,
  updateNvidiaConnectionMeta,
  updateToolWeight,
  redactSecrets,
} from "./src/server/config.js";
import { testNvidiaConnection } from "./src/server/nvidiaClient.js";
import {
  deleteInvestigation,
  getDashboardMetrics,
  getInvestigation,
  listInvestigationSummaries,
  toggleBookmark,
  updateInvestigationNotes,
} from "./src/server/store.js";
import { executeTool, getToolCatalog, getToolDefinition } from "./src/server/tools/index.js";
import { AGENT_DEFINITIONS, INVESTIGATION_TEMPLATES } from "./src/server/agents/definitions.js";
import {
  cancelInvestigation,
  getActiveInvestigationCount,
  getMaxConcurrentInvestigations,
  runMultiAgentInvestigation,
} from "./src/server/agents/orchestrator.js";
import type { StreamEmitter } from "./src/server/agents/context.js";
import {
  assertAuthConfigForProduction,
  createSessionToken,
  extractBearerToken,
  getConfiguredAccessToken,
  isAuthRequired,
  isRequestAuthenticated,
  requireAuth,
  revokeSessionToken,
  timingSafeTokenEqual,
} from "./src/server/auth.js";
import { createRateLimiter } from "./src/server/rateLimit.js";

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === "production";
const ROOT_DIR = path.resolve(process.cwd());
const TMP_IMAGE_DIR = path.join(ROOT_DIR, "reports", "_tmp_images");
const DIST_DIR = path.join(ROOT_DIR, "dist");

fs.mkdirSync(TMP_IMAGE_DIR, { recursive: true });
fs.mkdirSync(path.join(ROOT_DIR, "data"), { recursive: true });

const ALLOWED_IMAGE_EXTS = new Set([".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff"]);
const ALLOWED_IMAGE_MIMES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "image/bmp",
  "image/tiff",
]);

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, TMP_IMAGE_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname || "").toLowerCase();
      const safeExt = ALLOWED_IMAGE_EXTS.has(ext) ? ext : ".bin";
      cb(null, `${shortId(8)}${safeExt}`);
    },
  }),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    if (!ALLOWED_IMAGE_EXTS.has(ext) || !ALLOWED_IMAGE_MIMES.has(file.mimetype)) {
      return cb(new Error("Only standard image files (JPEG, PNG, WebP, GIF, BMP, TIFF) are supported."));
    }
    cb(null, true);
  },
});

function cleanupFile(filePath: string | undefined): void {
  if (!filePath) return;
  try {
    const resolved = path.resolve(filePath);
    if (resolved.startsWith(TMP_IMAGE_DIR + path.sep) && fs.existsSync(resolved)) {
      fs.unlinkSync(resolved);
    }
  } catch {
    // ignore cleanup errors
  }
}

function writeSse(res: Response, event: string, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function initSseHeaders(res: Response): void {
  res.status(200);
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();
}

const configureNvidiaSchema = z.object({
  apiKey: z.string().trim().min(1).max(300),
  testNow: z.boolean().optional(),
});

const testNvidiaSchema = z.object({
  apiKey: z.string().trim().max(300).optional(),
});

const settingsPatchSchema = z.object({
  defaultDepth: z.enum(["quick", "standard", "deep"]).optional(),
  maxConcurrentTools: z.number().int().min(1).max(12).optional(),
  autoVerify: z.boolean().optional(),
  includeWayback: z.boolean().optional(),
  saveReports: z.boolean().optional(),
});

const toolRunSchema = z.object({
  toolId: z.string().trim().min(1).max(80),
  target: z.string().trim().min(1).max(400),
});

const toolWeightSchema = z.object({
  toolId: z.string().trim().min(1).max(80),
  delta: z.number().min(-1).max(1),
});

const startInvestigationSchema = z.object({
  target: z.string().trim().min(1).max(500),
  depth: z.enum(["quick", "standard", "deep"]).optional(),
  templateId: z.string().trim().max(80).optional(),
});

const notesSchema = z.object({
  notes: z.string().max(10000),
});

const loginSchema = z.object({
  token: z.string().trim().min(1).max(300),
});

async function startServer(): Promise<void> {
  // Fail closed in production if APP_ACCESS_TOKEN is unset.
  assertAuthConfigForProduction();

  const app = express();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  app.use(express.json({ limit: "2mb" }));

  // Security headers including CSP compatible with AI Studio preview iframe & Google Fonts
  const cspDirectives = [
    "default-src 'self'",
    IS_PROD
      ? "script-src 'self'"
      : "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https:",
    IS_PROD ? "connect-src 'self'" : "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self' https://*.google.com https://*.googleapis.com https://*.googleusercontent.com https://*.run.app https://aistudio.google.com",
  ].join("; ");

  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Content-Security-Policy", cspDirectives);
    next();
  });

  // Rate limiters (in-memory sliding window per client IP)
  const authLimiter = createRateLimiter({
    name: "authentication",
    windowMs: 5 * 60_000,
    maxRequests: 10,
    message: "Too many sign-in attempts. Wait a few minutes and try again.",
  });
  const keyTestLimiter = createRateLimiter({
    name: "NVIDIA key checks",
    windowMs: 60_000,
    maxRequests: 10,
  });
  const toolRunLimiter = createRateLimiter({
    name: "tool execution",
    windowMs: 60_000,
    maxRequests: 30,
  });
  const investigationLimiter = createRateLimiter({
    name: "investigations",
    windowMs: 5 * 60_000,
    maxRequests: 10,
  });

  // ── Public Health & Authentication Endpoints ─────────────────────────────
  app.get("/api/health", (_req, res) => {
    res.json({ ok: true, timestamp: new Date().toISOString() });
  });

  app.get("/api/auth/status", (req, res) => {
    const authRequired = isAuthRequired();
    res.json({
      authRequired,
      authenticated: !authRequired || isRequestAuthenticated(req),
      tokenConfigured: Boolean(getConfiguredAccessToken()),
      mode: IS_PROD ? "production" : "development",
    });
  });

  app.post("/api/auth/login", authLimiter, (req, res) => {
    const configured = getConfiguredAccessToken();
    if (!configured) {
      if (IS_PROD) {
        res.status(503).json({ error: "Server access token is not configured." });
        return;
      }
      res.json({ ok: true, authRequired: false, sessionToken: null });
      return;
    }
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success || !timingSafeTokenEqual(parsed.data.token, configured)) {
      res.status(401).json({ error: "Invalid access token.", code: "INVALID_TOKEN" });
      return;
    }
    const sessionToken = createSessionToken();
    res.json({ ok: true, authRequired: true, sessionToken });
  });

  app.post("/api/auth/logout", (req, res) => {
    revokeSessionToken(extractBearerToken(req));
    res.json({ ok: true });
  });

  // Protect every other /api/* route
  app.use("/api", requireAuth);

  // ── NVIDIA Nemotron VL Configuration ──────────────────────────────────────
  app.get("/api/nvidia/status", (_req, res) => {
    res.json(getNvidiaStatus());
  });

  app.post("/api/nvidia/configure", keyTestLimiter, async (req, res) => {
    const parsed = configureNvidiaSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Please enter a valid NVIDIA API key." });
      return;
    }

    if (parsed.data.testNow) {
      const testResult = await testNvidiaConnection({
        apiKey: parsed.data.apiKey,
      });
      if (testResult.ok) {
        setNvidiaConfig({ apiKey: parsed.data.apiKey });
        updateNvidiaConnectionMeta({
          connectionStatus: testResult.status,
          lastTestedAt: new Date().toISOString(),
          latencyMs: testResult.latencyMs,
          modelAvailable: testResult.modelAvailable,
          availableModels: testResult.availableModels,
          lastError: null,
        });
        res.json({ status: getNvidiaStatus(), test: testResult });
        return;
      }
      updateNvidiaConnectionMeta({
        connectionStatus: testResult.status,
        lastTestedAt: new Date().toISOString(),
        latencyMs: testResult.latencyMs,
        modelAvailable: testResult.modelAvailable,
        availableModels: testResult.availableModels,
        lastError: testResult.message,
      });
      res.status(400).json({ status: getNvidiaStatus(), test: testResult, error: testResult.message });
      return;
    }

    setNvidiaConfig({ apiKey: parsed.data.apiKey });
    res.json({ status: getNvidiaStatus() });
  });

  app.post("/api/nvidia/test", keyTestLimiter, async (req, res) => {
    const parsed = testNvidiaSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid connection test payload." });
      return;
    }
    const result = await testNvidiaConnection({
      apiKey: parsed.data.apiKey || undefined,
    });
    res.json({ ...result, nvidiaStatus: getNvidiaStatus() });
  });

  app.delete("/api/nvidia/key", (_req, res) => {
    clearNvidiaSessionKey();
    res.json({ status: getNvidiaStatus() });
  });

  // ── Settings & Catalogs ───────────────────────────────────────────────────
  app.get("/api/settings", (_req, res) => {
    res.json(getAppSettings());
  });

  app.patch("/api/settings", (req, res) => {
    const parsed = settingsPatchSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid settings payload." });
      return;
    }
    res.json(updateAppSettings(parsed.data));
  });

  app.get("/api/settings/keys-status", (_req, res) => {
    res.json(getOptionalKeysStatus());
  });

  app.get("/api/agents", (_req, res) => {
    res.json(AGENT_DEFINITIONS);
  });

  app.get("/api/templates", (_req, res) => {
    res.json(INVESTIGATION_TEMPLATES);
  });

  app.get("/api/tools", (_req, res) => {
    res.json({ tools: getToolCatalog(), weights: getToolWeights() });
  });

  app.post("/api/tools/weights", (req, res) => {
    const parsed = toolWeightSchema.safeParse(req.body);
    if (!parsed.success || !getToolDefinition(parsed.data.toolId)) {
      res.status(400).json({ error: "Invalid tool weight update." });
      return;
    }
    const weight = updateToolWeight(parsed.data.toolId, parsed.data.delta);
    res.json({ toolId: parsed.data.toolId, weight, weights: getToolWeights() });
  });

  app.post("/api/tools/weights/reset", (_req, res) => {
    res.json({ weights: resetToolWeights(), tools: getToolCatalog() });
  });

  // ── Direct Single Tool Execution ──────────────────────────────────────────
  app.post("/api/tools/run", toolRunLimiter, async (req, res) => {
    const parsed = toolRunSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Provide a valid toolId and target." });
      return;
    }
    const { toolId, target } = parsed.data;
    if (toolId === "image_exif" || toolId === "image_vision_vl") {
      res.status(400).json({ error: "Image tools require uploading an image file." });
      return;
    }
    if (!getToolDefinition(toolId)) {
      res.status(404).json({ error: `Unknown tool ID: ${toolId}` });
      return;
    }
    const result = await executeTool(toolId, target);
    res.json(result);
  });

  app.post("/api/tools/run-image", toolRunLimiter, upload.single("image"), async (req, res) => {
    const file = req.file;
    const toolId = String(req.body?.toolId || "image_exif").trim();
    if (!file) {
      res.status(400).json({ error: "Please attach an image file." });
      return;
    }
    if (toolId !== "image_exif" && toolId !== "image_vision_vl") {
      cleanupFile(file.path);
      res.status(400).json({ error: "Only image_exif and image_vision_vl accept uploaded images." });
      return;
    }
    if (toolId === "image_vision_vl" && !getNvidiaApiKey()) {
      cleanupFile(file.path);
      res.status(400).json({ error: "NVIDIA API key is required for Nemotron VL image analysis." });
      return;
    }
    try {
      const result = await executeTool(toolId, file.path);
      res.json({ ...result, target: file.originalname || "uploaded-image" });
    } finally {
      cleanupFile(file.path);
    }
  });

  // ── Dashboard & History ───────────────────────────────────────────────────
  app.get("/api/dashboard", (_req, res) => {
    res.json({
      ...getDashboardMetrics(),
      nvidia: getNvidiaStatus(),
      toolCount: getToolCatalog().length,
      agentCount: AGENT_DEFINITIONS.length,
    });
  });

  app.get("/api/investigations", (_req, res) => {
    res.json(listInvestigationSummaries());
  });

  app.get("/api/investigations/:runId", (req, res) => {
    const rec = getInvestigation(String(req.params.runId));
    if (!rec) {
      res.status(404).json({ error: "Investigation not found." });
      return;
    }
    res.json(rec);
  });

  app.post("/api/investigations/:runId/bookmark", (req, res) => {
    const rec = toggleBookmark(String(req.params.runId));
    if (!rec) {
      res.status(404).json({ error: "Investigation not found." });
      return;
    }
    res.json({ runId: rec.runId, bookmarked: rec.bookmarked });
  });

  app.patch("/api/investigations/:runId/notes", (req, res) => {
    const parsed = notesSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid notes payload." });
      return;
    }
    const rec = updateInvestigationNotes(String(req.params.runId), parsed.data.notes);
    if (!rec) {
      res.status(404).json({ error: "Investigation not found." });
      return;
    }
    res.json({ runId: rec.runId, notes: rec.notes });
  });

  app.delete("/api/investigations/:runId", (req, res) => {
    const ok = deleteInvestigation(String(req.params.runId));
    if (!ok) {
      res.status(404).json({ error: "Investigation not found." });
      return;
    }
    res.json({ ok: true });
  });

  app.get("/api/investigations/:runId/export", (req, res) => {
    const rec = getInvestigation(String(req.params.runId));
    if (!rec) {
      res.status(404).json({ error: "Investigation not found." });
      return;
    }
    const safeName = rec.primaryTarget.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 48) || rec.runId;
    const json = redactSecrets(JSON.stringify(rec, null, 2));
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="osint-report-${safeName}-${rec.runId}.json"`);
    res.send(json);
  });

  // ── Live Multi-Agent Investigation Streaming (SSE) ────────────────────────
  app.post("/api/investigations/start", investigationLimiter, async (req, res) => {
    const maxConcurrent = getMaxConcurrentInvestigations();
    if (getActiveInvestigationCount() >= maxConcurrent) {
      res.setHeader("Retry-After", "10");
      res.status(429).json({
        error: `Maximum concurrent investigations reached (${maxConcurrent}). Wait for an active run to finish.`,
        code: "CONCURRENCY_LIMIT",
      });
      return;
    }

    if (!getNvidiaApiKey()) {
      res.status(400).json({
        error: "NVIDIA API key is required before starting an investigation. Configure it in Settings.",
        code: "NOT_CONFIGURED",
      });
      return;
    }

    const parsed = startInvestigationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Provide a valid target to investigate." });
      return;
    }

    const runId = shortId(6);
    initSseHeaders(res);

    const onResponseClose = () => {
      if (!res.writableEnded) {
        cancelInvestigation(runId);
      }
    };
    res.on("close", onResponseClose);

    const heartbeat = setInterval(() => {
      if (!res.writableEnded && !res.destroyed) {
        try {
          res.write(": keepalive\n\n");
        } catch {
          // ignore write errors on closing socket
        }
      }
    }, 15000);

    const emit: StreamEmitter = (ev) => {
      writeSse(res, ev.type, ev.payload);
    };

    try {
      await runMultiAgentInvestigation({
        runId,
        rawInput: parsed.data.target,
        depth: parsed.data.depth,
        templateId: parsed.data.templateId,
        emit,
      });
    } finally {
      clearInterval(heartbeat);
      res.off("close", onResponseClose);
      writeSse(res, "stream_end", { runId });
      if (!res.writableEnded) res.end();
    }
  });

  app.post("/api/investigations/start-image", investigationLimiter, upload.single("image"), async (req, res) => {
    const file = req.file;
    const maxConcurrent = getMaxConcurrentInvestigations();
    if (getActiveInvestigationCount() >= maxConcurrent) {
      cleanupFile(file?.path);
      res.setHeader("Retry-After", "10");
      res.status(429).json({
        error: `Maximum concurrent investigations reached (${maxConcurrent}). Wait for an active run to finish.`,
        code: "CONCURRENCY_LIMIT",
      });
      return;
    }
    if (!getNvidiaApiKey()) {
      cleanupFile(file?.path);
      res.status(400).json({
        error: "NVIDIA API key is required before starting an image investigation. Configure it in Settings.",
        code: "NOT_CONFIGURED",
      });
      return;
    }
    if (!file) {
      res.status(400).json({ error: "Please upload an image file to investigate." });
      return;
    }

    const depthRaw = String(req.body?.depth || "quick");
    const depth = depthRaw === "deep" ? "deep" : depthRaw === "standard" ? "standard" : "quick";
    const templateId = req.body?.templateId ? String(req.body.templateId) : undefined;
    const runId = shortId(6);

    initSseHeaders(res);

    const onResponseClose = () => {
      if (!res.writableEnded) {
        cancelInvestigation(runId);
      }
    };
    res.on("close", onResponseClose);

    const heartbeat = setInterval(() => {
      if (!res.writableEnded && !res.destroyed) {
        try {
          res.write(": keepalive\n\n");
        } catch {
          // ignore write errors on closing socket
        }
      }
    }, 15000);

    const emit: StreamEmitter = (ev) => {
      writeSse(res, ev.type, ev.payload);
    };

    try {
      await runMultiAgentInvestigation({
        runId,
        rawInput: file.originalname || "uploaded-image",
        depth,
        templateId,
        imagePath: file.path,
        imageOriginalName: file.originalname || "uploaded-image",
        emit,
      });
    } finally {
      clearInterval(heartbeat);
      res.off("close", onResponseClose);
      cleanupFile(file.path);
      writeSse(res, "stream_end", { runId });
      if (!res.writableEnded) res.end();
    }
  });

  app.post("/api/investigations/:runId/cancel", (req, res) => {
    const cancelled = cancelInvestigation(String(req.params.runId));
    res.json({ ok: cancelled });
  });

  // Unknown API route handler
  app.use("/api/*", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });

  // Error middleware (handles multer & JSON errors without leaking secrets)
  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    const msg = redactSecrets(err instanceof Error ? err.message : "Unexpected server error");
    const status = err?.code === "LIMIT_FILE_SIZE" ? 413 : err?.status || 400;
    res.status(status).json({ error: msg });
  });

  // ── Frontend Serving (Vite dev middleware OR production dist/) ────────────
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(DIST_DIR, { index: false }));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(DIST_DIR, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`OSINT·AI server running on http://0.0.0.0:${PORT} (${IS_PROD ? "prod" : "dev"})`);
  });
}

startServer().catch((err) => {
  console.error("Fatal server startup error:", redactSecrets(String(err)));
  process.exit(1);
});
