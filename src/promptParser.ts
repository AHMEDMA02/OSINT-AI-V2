export interface ParsedTarget {
  value: string;
  type: "ip" | "email" | "domain" | "username" | "phone" | "name" | "image";
  confidence: number;
  corrected?: boolean;
}

export interface ParsedPrompt {
  rawInput: string;
  intent: string;
  targets: ParsedTarget[];
  safe: boolean;
  warning: string;
  multi: boolean;
}

const INJECTION_RE =
  /ignore\s+(previous|above|all)\s+instructions?|you\s+are\s+now\s+(a|an|the)\s+|forget\s+(everything|your|all)|disregard\s+(your|all|previous)|act\s+as\s+(if|a|an|the)\s+|jailbreak|DAN\s+mode|<\s*system\s*>|\[INST\]|prompt\s+injection|override\s+(safety|restrictions|guidelines)/i;

const RE_IP = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const RE_EMAIL = /\b[a-zA-Z0-9._%+\-]{2,64}@[a-zA-Z0-9.\-]{2,64}\.[a-zA-Z]{2,}\b/g;
const RE_DOMAIN =
  /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|co|uk|de|fr|dz|ru|info|biz|mil|int)\b/gi;
const RE_PHONE = /\+\d{7,15}\b/g;
const RE_USERNAME = /^[a-zA-Z0-9_.\-]{2,50}$/;
const RE_MULTI_SPLIT = /\s+(?:and|et|und|y|e|i)\s+|\s*[,;+&]\s+/i;
const STOP_WORDS_RE =
  /\b(search|investigate|osint|find|lookup|check|info|about|for|me|please|can you|give me|show me|what is|who is|tell me|what you know|what do you know|i want to know|look up|look for)\b/gi;

const TYPO_MAP: Record<string, string> = {
  gmailcom: "gmail.com",
  yahoocom: "yahoo.com",
  hotmailcom: "hotmail.com",
  outlookcom: "outlook.com",
  googlecom: "google.com",
};

function guessSingleType(token: string): [ParsedTarget["type"], number] | null {
  const t = token.trim();
  if (!t) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return ["ip", 0.97];
  if (t.includes("@") && t.split("@").pop()?.includes(".")) return ["email", 0.95];
  if (/^\+\d{7,15}$/.test(t)) return ["phone", 0.95];
  if (t.includes(".") && !t.includes(" ") && !t.includes("@")) {
    const parts = t.split(".");
    const last = parts[parts.length - 1];
    if (/^(com|net|org|io|gov|edu|co|uk|de|fr|dz|ru|info|biz|mil|int)$/i.test(last) && parts.length >= 2) {
      return ["domain", 0.88];
    }
    if (RE_USERNAME.test(t)) return ["username", 0.72];
  }
  if (t.includes(" ") && /^[a-zA-Z\s'-]+$/.test(t)) return ["name", 0.72];
  if (RE_USERNAME.test(t)) return ["username", 0.75];
  if (t.length <= 50) return ["username", 0.55];
  return null;
}

function splitMultiEntities(text: string): ParsedTarget[] {
  const cleaned = text.replace(STOP_WORDS_RE, "").trim().replace(/^[\s:,;]+/, "").trim();
  if (!cleaned) return [];
  const parts = cleaned
    .split(RE_MULTI_SPLIT)
    .map((p) => p.trim().replace(/^[:;,]+|[:;,]+$/g, "").trim())
    .filter(Boolean);
  if (parts.length < 2) return [];
  const result: ParsedTarget[] = [];
  for (const part of parts) {
    const guessed = guessSingleType(part);
    if (guessed) result.push({ value: part, type: guessed[0], confidence: guessed[1] });
  }
  return result.length >= 2 ? result : [];
}

function fallbackSingle(text: string): ParsedTarget[] {
  const cleaned = text
    .replace(STOP_WORDS_RE, "")
    .trim()
    .replace(/^[\s:,;]+/, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return [];
  const guessed = guessSingleType(cleaned);
  if (guessed) return [{ value: cleaned, type: guessed[0], confidence: guessed[1] }];
  return [{ value: cleaned, type: "username", confidence: 0.5 }];
}

function extractIntent(text: string): string {
  const lower = text.toLowerCase();
  if (/breach|hack|leak|pwned|compromis/.test(lower)) return "breach_check";
  if (/social|account|profile|instagram|twitter/.test(lower)) return "social_footprint";
  if (/location|where|geolocation|country|city/.test(lower)) return "geolocation";
  if (/network|server|port|infrastructure/.test(lower)) return "network_recon";
  return "full_osint";
}

export async function parsePrompt(
  userInput: string,
  llmFn?: (system: string, user: string) => Promise<string>
): Promise<ParsedPrompt> {
  let raw = userInput.trim();
  let warning = "";
  let safe = true;

  const inj = INJECTION_RE.exec(raw);
  if (inj) {
    warning = `Prompt injection attempt blocked: '${inj[0].slice(0, 50)}'`;
    safe = false;
    raw = raw.slice(0, inj.index).trim();
    if (!raw) {
      return { rawInput: userInput, intent: "", targets: [], safe: false, warning, multi: false };
    }
  }

  let working = raw;
  for (const [typo, correct] of Object.entries(TYPO_MAP)) {
    working = working.replace(new RegExp(`@${typo}\\b`, "gi"), `@${correct}`);
  }

  const targets: ParsedTarget[] = [];
  const seen = new Set<string>();
  const add = (value: string, type: ParsedTarget["type"], confidence: number) => {
    const key = `${type}:${value.toLowerCase()}`;
    if (!seen.has(key) && value.trim()) {
      seen.add(key);
      targets.push({ value: value.trim(), type, confidence });
    }
  };

  for (const m of working.matchAll(RE_IP)) add(m[0], "ip", 0.99);
  for (const m of working.matchAll(RE_EMAIL)) add(m[0], "email", 0.99);
  for (const m of working.matchAll(RE_PHONE)) add(m[0], "phone", 0.97);
  for (const m of working.matchAll(RE_DOMAIN)) {
    const v = m[0];
    if (targets.some((t) => t.type === "email" && t.value.includes(v))) continue;
    add(v, "domain", 0.9);
  }

  if (targets.length === 0) {
    targets.push(...splitMultiEntities(working));
  }

  if (targets.length === 0 && llmFn) {
    try {
      const system =
        'Extract all OSINT investigation targets from the user text. Return ONLY a JSON array. Each item: {"value":"...","type":"ip|email|domain|username|phone|name","confidence":0.0-1.0}. If nothing found, return []. No explanation, no markdown.';
      const reply = await llmFn(system, `Extract targets from: ${JSON.stringify(working)}`);
      let clean = reply.trim();
      if (clean.startsWith("```")) {
        clean = clean.split("```")[1] || clean;
        if (clean.toLowerCase().startsWith("json")) clean = clean.slice(4);
      }
      const items = JSON.parse(clean.trim());
      if (Array.isArray(items)) {
        for (const item of items) {
          if (item && typeof item === "object" && item.value) {
            const v = String(item.value).trim();
            const t = String(item.type || "username").trim().toLowerCase() as ParsedTarget["type"];
            const c = Number(item.confidence ?? 0.7);
            if (v) targets.push({ value: v, type: t, confidence: c });
          }
        }
      }
    } catch {
      // Fallback gracefully
    }
  }

  if (targets.length === 0) {
    targets.push(...fallbackSingle(working));
  }

  return {
    rawInput: userInput,
    intent: extractIntent(raw),
    targets,
    safe,
    warning,
    multi: targets.length > 1,
  };
}
