import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";

const IS_PROD = process.env.NODE_ENV === "production";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

interface SessionEntry {
  expiresAt: number;
}

// In-memory session tokens (never written to disk or cookies).
const activeSessions = new Map<string, SessionEntry>();

function sha256(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

export function getConfiguredAccessToken(): string | null {
  const token = process.env.APP_ACCESS_TOKEN?.trim();
  return token ? token : null;
}

export function isAuthRequired(): boolean {
  return Boolean(getConfiguredAccessToken()) || IS_PROD;
}

export function assertAuthConfigForProduction(): void {
  if (IS_PROD && !getConfiguredAccessToken()) {
    throw new Error(
      "APP_ACCESS_TOKEN must be set when NODE_ENV=production. Refusing to start without API authentication."
    );
  }
}

export function timingSafeTokenEqual(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  return crypto.timingSafeEqual(sha256(provided), sha256(expected));
}

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [key, entry] of activeSessions.entries()) {
    if (entry.expiresAt <= now) {
      activeSessions.delete(key);
    }
  }
}

export function createSessionToken(): string {
  pruneExpiredSessions();
  const token = crypto.randomBytes(32).toString("base64url");
  activeSessions.set(token, { expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

export function revokeSessionToken(token: string | null): void {
  if (!token) return;
  activeSessions.delete(token);
}

export function isValidSessionToken(token: string): boolean {
  if (!token) return false;
  const entry = activeSessions.get(token);
  if (!entry) return false;
  if (entry.expiresAt <= Date.now()) {
    activeSessions.delete(token);
    return false;
  }
  return true;
}

export function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || typeof header !== "string") return null;
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

export function isRequestAuthenticated(req: Request): boolean {
  const configured = getConfiguredAccessToken();
  if (!configured) {
    // Dev preview only — production fails closed during startup.
    return !IS_PROD;
  }
  const provided = extractBearerToken(req);
  if (!provided) return false;
  if (isValidSessionToken(provided)) return true;
  return timingSafeTokenEqual(provided, configured);
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!isAuthRequired()) {
    next();
    return;
  }
  if (!isRequestAuthenticated(req)) {
    res.status(401).json({
      error: "Authentication required. Enter your workspace access token to continue.",
      code: "UNAUTHORIZED",
    });
    return;
  }
  next();
}
