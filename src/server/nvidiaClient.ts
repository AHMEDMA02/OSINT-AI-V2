import {
  getNvidiaApiKey,
  getNvidiaBaseUrl,
  getNvidiaModel,
  redactSecrets,
  updateNvidiaConnectionMeta,
} from "./config.js";

export type NvidiaErrorCode =
  | "NOT_CONFIGURED"
  | "INVALID_KEY"
  | "RATE_LIMITED"
  | "MODEL_UNAVAILABLE"
  | "TIMEOUT"
  | "NETWORK_ERROR"
  | "EMPTY_COMPLETION"
  | "REASONING_TRUNCATED"
  | "TOOL_CALL_ONLY"
  | "CONTENT_FILTERED"
  | "INVALID_RESPONSE";

export class NvidiaApiError extends Error {
  code: NvidiaErrorCode;
  statusCode?: number;
  finishReason?: string | null;
  reasoningPreview?: string;

  constructor(
    code: NvidiaErrorCode,
    message: string,
    opts?: { statusCode?: number; finishReason?: string | null; reasoningPreview?: string }
  ) {
    super(redactSecrets(message));
    this.name = "NvidiaApiError";
    this.code = code;
    this.statusCode = opts?.statusCode;
    this.finishReason = opts?.finishReason;
    this.reasoningPreview = opts?.reasoningPreview ? redactSecrets(opts.reasoningPreview).slice(0, 300) : undefined;
  }
}

export interface ChatContentPart {
  type: "text" | "image_url";
  text?: string;
  image_url?: { url: string };
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | ChatContentPart[];
  tool_call_id?: string;
}

export interface NvidiaCallOptions {
  messages: ChatMessage[];
  temperature?: number;
  topP?: number;
  maxTokens?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Controls NVIDIA Nemotron chat_template_kwargs.enable_thinking. Defaults to false for deterministic agent output. */
  enableThinking?: boolean;
  /** Optional streaming mode using SSE chunk parsing. */
  stream?: boolean;
  /** Optional callback for live streaming chunks (separates reasoning from final content). */
  onDelta?: (delta: { content?: string; reasoningContent?: string }) => void;
  /** Optional OpenAI-compatible tool definitions. */
  tools?: Array<Record<string, any>>;
  toolChoice?: string | Record<string, any>;
  /** Optional response format hint. */
  responseFormat?: Record<string, any>;
  apiKeyOverride?: string;
  baseUrlOverride?: string;
  modelOverride?: string;
}

export interface NvidiaCompletionResult {
  content: string;
  reasoningContent: string;
  finishReason: string | null;
  toolCalls: Array<Record<string, any>>;
  usage: {
    promptTokens?: number;
    completionTokens?: number;
    totalTokens?: number;
  } | null;
  model: string;
}

function classifyHttpError(status: number, bodyText: string, model: string): NvidiaApiError {
  let detail = bodyText;
  try {
    const parsed = JSON.parse(bodyText);
    if (parsed?.error?.message) detail = parsed.error.message;
    else if (typeof parsed?.error === "string") detail = parsed.error;
    else if (parsed?.detail) detail = typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail);
  } catch {
    // keep raw text
  }
  const safeSnippet = redactSecrets(String(detail || "")).slice(0, 320);

  if (status === 401 || status === 403) {
    return new NvidiaApiError(
      "INVALID_KEY",
      `NVIDIA API rejected the API key (HTTP ${status}). Verify your key in Settings.${safeSnippet ? ` (${safeSnippet})` : ""}`,
      { statusCode: status }
    );
  }
  if (status === 429) {
    return new NvidiaApiError(
      "RATE_LIMITED",
      `NVIDIA API rate limit reached (HTTP 429). Wait briefly and retry.${safeSnippet ? ` (${safeSnippet})` : ""}`,
      { statusCode: status }
    );
  }
  if (status === 503 && /content safety screening|safety screening/i.test(safeSnippet)) {
    return new NvidiaApiError(
      "MODEL_UNAVAILABLE",
      `NVIDIA's hosted multimodal safety-screening service is temporarily unavailable (HTTP 503). This is an upstream outage on NVIDIA's side affecting image requests; text analysis and local EXIF extraction continue to work.`,
      { statusCode: status }
    );
  }
  if (status === 404 || status === 503 || status === 502 || status === 504) {
    return new NvidiaApiError(
      "MODEL_UNAVAILABLE",
      `NVIDIA model '${model}' is currently unavailable (HTTP ${status}): ${safeSnippet || "Service unavailable"}`,
      { statusCode: status }
    );
  }
  return new NvidiaApiError(
    "NETWORK_ERROR",
    `NVIDIA API request failed (HTTP ${status}): ${safeSnippet || "Unexpected error"}`,
    { statusCode: status }
  );
}

function combineSignals(timeoutMs: number, external?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!external) return timeoutSignal;
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([timeoutSignal, external]);
  }
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort(external.reason);
  external.addEventListener("abort", onAbort, { once: true });
  timeoutSignal.addEventListener("abort", () => ctrl.abort(timeoutSignal.reason), { once: true });
  return ctrl.signal;
}

function sleepMs(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(new NvidiaApiError("TIMEOUT", "Investigation cancelled by user."));
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new NvidiaApiError("TIMEOUT", "Investigation cancelled by user."));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Extracts plain text from either a string content field or an array of content parts.
 */
function normalizeContentField(raw: unknown): string {
  if (typeof raw === "string") return raw;
  if (Array.isArray(raw)) {
    return raw
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part === "object" && typeof (part as any).text === "string") {
          return (part as any).text;
        }
        return "";
      })
      .join("");
  }
  return "";
}

/**
 * Separates inline <think>...</think> reasoning blocks from final answer content
 * in case a gateway returns thinking tags inside message.content instead of reasoning_content.
 */
export function splitThinkTags(rawText: string): { content: string; reasoning: string } {
  if (!rawText) return { content: "", reasoning: "" };
  const reasoningParts: string[] = [];

  // Complete <think>...</think> blocks
  let cleaned = rawText.replace(/<think>([\s\S]*?)<\/think>/gi, (_m, inner) => {
    const trimmed = String(inner || "").trim();
    if (trimmed) reasoningParts.push(trimmed);
    return "";
  });

  // Unclosed leading <think>... (happens when model hits max_tokens mid-thought)
  const unclosedMatch = cleaned.match(/<think>([\s\S]*)$/i);
  if (unclosedMatch) {
    const inner = String(unclosedMatch[1] || "").trim();
    if (inner) reasoningParts.push(inner);
    cleaned = cleaned.slice(0, unclosedMatch.index).trim();
  }

  return {
    content: cleaned.trim(),
    reasoning: reasoningParts.join("\n").trim(),
  };
}

function recordConnectionErrorMeta(classified: NvidiaApiError, isOverride: boolean): void {
  if (isOverride) return;
  updateNvidiaConnectionMeta({
    connectionStatus:
      classified.code === "INVALID_KEY"
        ? "invalid_key"
        : classified.code === "RATE_LIMITED"
          ? "rate_limited"
          : classified.code === "MODEL_UNAVAILABLE"
            ? "model_unavailable"
            : "error",
    lastError: classified.message,
    lastTestedAt: new Date().toISOString(),
  });
}

/**
 * Parses a streaming SSE response from NVIDIA's OpenAI-compatible /chat/completions endpoint,
 * accumulating delta.content, delta.reasoning_content / delta.reasoning, delta.tool_calls, and finish_reason.
 */
async function parseStreamingResponse(
  response: Response,
  fallbackModel: string,
  onDelta?: NvidiaCallOptions["onDelta"]
): Promise<NvidiaCompletionResult> {
  const reader = response.body?.getReader();
  if (!reader) {
    throw new NvidiaApiError("INVALID_RESPONSE", "NVIDIA API streaming body was unreadable.");
  }

  const decoder = new TextDecoder();
  let buffer = "";
  let contentAcc = "";
  let reasoningAcc = "";
  let finishReason: string | null = null;
  let model = fallbackModel;
  let usage: NvidiaCompletionResult["usage"] = null;
  const toolCallsByIdx = new Map<number, Record<string, any>>();

  const processLine = (rawLine: string) => {
    const line = rawLine.trim();
    if (!line || line.startsWith(":") || !line.startsWith("data:")) return;
    const dataStr = line.slice(5).trim();
    if (!dataStr || dataStr === "[DONE]") return;

    let chunk: any;
    try {
      chunk = JSON.parse(dataStr);
    } catch {
      return;
    }

    if (chunk?.error) {
      const msg = chunk.error?.message || (typeof chunk.error === "string" ? chunk.error : JSON.stringify(chunk.error));
      throw new NvidiaApiError("NETWORK_ERROR", `NVIDIA streaming error: ${redactSecrets(String(msg)).slice(0, 320)}`);
    }

    if (typeof chunk?.model === "string" && chunk.model) {
      model = chunk.model;
    }

    if (chunk?.usage) {
      usage = {
        promptTokens: typeof chunk.usage.prompt_tokens === "number" ? chunk.usage.prompt_tokens : undefined,
        completionTokens: typeof chunk.usage.completion_tokens === "number" ? chunk.usage.completion_tokens : undefined,
        totalTokens: typeof chunk.usage.total_tokens === "number" ? chunk.usage.total_tokens : undefined,
      };
    }

    const choice = chunk?.choices?.[0];
    if (!choice) return;
    if (typeof choice.finish_reason === "string" && choice.finish_reason) {
      finishReason = choice.finish_reason;
    }

    const delta = choice.delta || choice.message;
    if (!delta) return;

    const deltaReasoning =
      typeof delta.reasoning_content === "string"
        ? delta.reasoning_content
        : typeof delta.reasoning === "string"
          ? delta.reasoning
          : "";
    if (deltaReasoning) {
      reasoningAcc += deltaReasoning;
      onDelta?.({ reasoningContent: deltaReasoning });
    }

    const deltaContent = normalizeContentField(delta.content);
    if (deltaContent) {
      contentAcc += deltaContent;
      onDelta?.({ content: deltaContent });
    }

    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        const idx = typeof tc?.index === "number" ? tc.index : 0;
        const existing = toolCallsByIdx.get(idx) || {
          id: tc?.id || "",
          type: tc?.type || "function",
          function: { name: "", arguments: "" },
        };
        if (tc?.id) existing.id = tc.id;
        if (tc?.type) existing.type = tc.type;
        if (tc?.function?.name) existing.function.name += tc.function.name;
        if (tc?.function?.arguments) existing.function.arguments += tc.function.arguments;
        toolCallsByIdx.set(idx, existing);
      }
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let nlIdx = buffer.indexOf("\n");
    while (nlIdx !== -1) {
      processLine(buffer.slice(0, nlIdx));
      buffer = buffer.slice(nlIdx + 1);
      nlIdx = buffer.indexOf("\n");
    }
  }
  if (buffer.trim()) {
    processLine(buffer);
  }

  const split = splitThinkTags(contentAcc);
  const combinedReasoning = [reasoningAcc.trim(), split.reasoning].filter(Boolean).join("\n").trim();

  return {
    content: split.content,
    reasoningContent: combinedReasoning,
    finishReason,
    toolCalls: [...toolCallsByIdx.values()],
    usage,
    model,
  };
}

function parseJsonResponse(payload: any, fallbackModel: string): NvidiaCompletionResult {
  if (payload?.error) {
    const msg =
      payload.error?.message || (typeof payload.error === "string" ? payload.error : JSON.stringify(payload.error));
    throw new NvidiaApiError("NETWORK_ERROR", `NVIDIA API returned an error: ${redactSecrets(String(msg)).slice(0, 320)}`);
  }

  const choice = payload?.choices?.[0];
  if (!choice) {
    throw new NvidiaApiError(
      "INVALID_RESPONSE",
      `NVIDIA model '${fallbackModel}' returned no completion choices.`
    );
  }

  const message = choice.message || choice.delta || {};
  const finishReason = typeof choice.finish_reason === "string" ? choice.finish_reason : null;

  const rawContent = normalizeContentField(message.content);
  const explicitReasoning =
    typeof message.reasoning_content === "string"
      ? message.reasoning_content
      : typeof message.reasoning === "string"
        ? message.reasoning
        : "";

  const split = splitThinkTags(rawContent);
  const reasoningContent = [explicitReasoning.trim(), split.reasoning].filter(Boolean).join("\n").trim();
  const toolCalls = Array.isArray(message.tool_calls) ? message.tool_calls : [];

  const usage = payload?.usage
    ? {
        promptTokens: typeof payload.usage.prompt_tokens === "number" ? payload.usage.prompt_tokens : undefined,
        completionTokens:
          typeof payload.usage.completion_tokens === "number" ? payload.usage.completion_tokens : undefined,
        totalTokens: typeof payload.usage.total_tokens === "number" ? payload.usage.total_tokens : undefined,
      }
    : null;

  return {
    content: split.content,
    reasoningContent,
    finishReason,
    toolCalls,
    usage,
    model: typeof payload?.model === "string" && payload.model ? payload.model : fallbackModel,
  };
}

/**
 * Low-level exclusive NVIDIA Nemotron VL completion caller.
 * Properly handles thinking controls (chat_template_kwargs.enable_thinking),
 * reasoning_content vs content separation, tool_calls, finish_reason, and SSE streaming.
 * Never falls back to any other provider or model.
 */
export async function callNemotronVLRaw(opts: NvidiaCallOptions): Promise<NvidiaCompletionResult> {
  const apiKey = (opts.apiKeyOverride || getNvidiaApiKey() || "").trim();
  if (!apiKey) {
    throw new NvidiaApiError(
      "NOT_CONFIGURED",
      "NVIDIA API key is required before running Nemotron VL agents. Configure it in Settings."
    );
  }

  const baseUrl = (opts.baseUrlOverride || getNvidiaBaseUrl()).replace(/\/+$/, "");
  const model = (opts.modelOverride || getNvidiaModel()).trim();
  const timeoutMs = opts.timeoutMs ?? 90000;
  const enableThinking = opts.enableThinking ?? false;
  const stream = Boolean(opts.stream);
  const isOverride = Boolean(opts.apiKeyOverride);

  // Generous output budget so reasoning/final JSON answers never truncate prematurely
  const defaultMaxTokens = enableThinking ? 8192 : 2048;
  const requestedMaxTokens = Math.max(opts.maxTokens ?? defaultMaxTokens, enableThinking ? 2048 : 128);

  const buildBody = (includeTemplateKwargs: boolean, maxTokensValue: number): Record<string, any> => {
    const body: Record<string, any> = {
      model,
      messages: opts.messages,
      temperature: opts.temperature ?? (enableThinking ? 0.6 : 0.1),
      top_p: opts.topP ?? 0.95,
      max_tokens: maxTokensValue,
      stream,
    };
    if (includeTemplateKwargs) {
      body.chat_template_kwargs = { enable_thinking: enableThinking };
    }
    if (stream) {
      body.stream_options = { include_usage: true };
    }
    if (opts.tools?.length) {
      body.tools = opts.tools;
      if (opts.toolChoice !== undefined) body.tool_choice = opts.toolChoice;
    }
    if (opts.responseFormat) {
      body.response_format = opts.responseFormat;
    }
    return body;
  };

  const executeFetch = async (includeTemplateKwargs: boolean, maxTokensValue: number): Promise<Response> => {
    try {
      return await fetch(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
          Accept: stream ? "text/event-stream" : "application/json",
        },
        body: JSON.stringify(buildBody(includeTemplateKwargs, maxTokensValue)),
        signal: combineSignals(timeoutMs, opts.signal),
      });
    } catch (err: any) {
      if (opts.signal?.aborted) {
        throw new NvidiaApiError("TIMEOUT", "Investigation cancelled by user.");
      }
      const name = err?.name || "";
      if (name === "TimeoutError" || name === "AbortError") {
        throw new NvidiaApiError(
          "TIMEOUT",
          `NVIDIA Nemotron VL timed out after ${Math.round(timeoutMs / 1000)}s.`
        );
      }
      throw new NvidiaApiError(
        "NETWORK_ERROR",
        `Failed to reach NVIDIA endpoint (${baseUrl}): ${err instanceof Error ? err.message : String(err)}`
      );
    }
  };

  let includeTemplateKwargs = true;
  let maxTokensForAttempt = requestedMaxTokens;
  let response = await executeFetch(includeTemplateKwargs, maxTokensForAttempt);

  // If a gateway explicitly rejects chat_template_kwargs (HTTP 400), retry once on the same NVIDIA endpoint
  // without chat_template_kwargs and with an expanded token budget so thinking doesn't starve content.
  if (!response.ok && response.status === 400) {
    const errText = await response.text().catch(() => "");
    if (/chat_template_kwargs|enable_thinking|extra|unknown field|unexpected/i.test(errText)) {
      includeTemplateKwargs = false;
      maxTokensForAttempt = Math.max(requestedMaxTokens, 4096);
      response = await executeFetch(includeTemplateKwargs, maxTokensForAttempt);
    } else {
      const classified = classifyHttpError(response.status, errText, model);
      recordConnectionErrorMeta(classified, isOverride);
      throw classified;
    }
  }

  // Bounded backoff retries for transient upstream 502/503/504 gateway/capacity blips
  // (skip retries immediately when NVIDIA explicitly reports the safety-screening outage).
  const TRANSIENT_STATUSES = new Set([502, 503, 504]);
  const MAX_TRANSIENT_RETRIES = 2;
  let transientAttempt = 0;
  while (!response.ok && TRANSIENT_STATUSES.has(response.status)) {
    const errText = await response.text().catch(() => "");
    const isSafetyScreeningOutage =
      response.status === 503 && /content safety screening|safety screening/i.test(errText);
    if (isSafetyScreeningOutage || transientAttempt >= MAX_TRANSIENT_RETRIES) {
      const classified = classifyHttpError(response.status, errText, model);
      recordConnectionErrorMeta(classified, isOverride);
      throw classified;
    }
    const backoffMs = 1500 * Math.pow(2, transientAttempt);
    transientAttempt += 1;
    await sleepMs(backoffMs, opts.signal);
    response = await executeFetch(includeTemplateKwargs, maxTokensForAttempt);
  }

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    const classified = classifyHttpError(response.status, errText, model);
    recordConnectionErrorMeta(classified, isOverride);
    throw classified;
  }

  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  if (stream || contentType.includes("text/event-stream")) {
    return parseStreamingResponse(response, model, opts.onDelta);
  }

  let payload: any;
  try {
    payload = await response.json();
  } catch {
    throw new NvidiaApiError("INVALID_RESPONSE", "NVIDIA API returned malformed JSON.");
  }

  return parseJsonResponse(payload, model);
}

/**
 * Exclusive NVIDIA Nemotron VL text completion helper.
 * Returns final answer content only (separated from reasoning_content).
 * Provides exact diagnostic errors for reasoning-only truncation, tool-call-only responses,
 * content filtering, or truly empty completions. Never falls back to any other model/provider.
 */
export async function callNemotronVL(opts: NvidiaCallOptions): Promise<string> {
  const result = await callNemotronVLRaw(opts);

  if (result.content) {
    return result.content;
  }

  // Case 1: Model returned reasoning tokens only (usually hit max_tokens before final answer)
  if (result.reasoningContent) {
    const reasonHint =
      result.finishReason === "length"
        ? `Output token limit reached while generating reasoning (${result.usage?.completionTokens ?? "unknown"} tokens).`
        : `Model produced reasoning only (finish_reason: ${result.finishReason || "unknown"}) with no final answer text.`;
    throw new NvidiaApiError(
      "REASONING_TRUNCATED",
      `NVIDIA model '${result.model}' returned reasoning without a final answer. ${reasonHint}`,
      {
        finishReason: result.finishReason,
        reasoningPreview: result.reasoningContent,
      }
    );
  }

  // Case 2: Model responded strictly with tool_calls instead of text
  if (result.toolCalls.length > 0) {
    throw new NvidiaApiError(
      "TOOL_CALL_ONLY",
      `NVIDIA model '${result.model}' responded with ${result.toolCalls.length} tool call(s) and no final text content.`,
      { finishReason: result.finishReason }
    );
  }

  // Case 3: Blocked by safety filter
  if (result.finishReason === "content_filter") {
    throw new NvidiaApiError(
      "CONTENT_FILTERED",
      `NVIDIA model '${result.model}' withheld its response due to content filtering.`,
      { finishReason: result.finishReason }
    );
  }

  // Case 4: Truly empty response
  throw new NvidiaApiError(
    "EMPTY_COMPLETION",
    `NVIDIA model '${result.model}' returned an empty completion (finish_reason: ${result.finishReason || "none"}, completion_tokens: ${result.usage?.completionTokens ?? "unknown"}).`,
    { finishReason: result.finishReason }
  );
}

export function extractJsonFromText<T>(raw: string): T {
  const { content } = splitThinkTags(raw);
  let clean = content.trim();
  const fenceMatch = clean.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch) {
    clean = fenceMatch[1].trim();
  }
  try {
    return JSON.parse(clean) as T;
  } catch {
    const objStart = clean.indexOf("{");
    const objEnd = clean.lastIndexOf("}");
    const arrStart = clean.indexOf("[");
    const arrEnd = clean.lastIndexOf("]");
    if (objStart >= 0 && objEnd > objStart && (arrStart < 0 || objStart < arrStart)) {
      return JSON.parse(clean.slice(objStart, objEnd + 1)) as T;
    }
    if (arrStart >= 0 && arrEnd > arrStart) {
      return JSON.parse(clean.slice(arrStart, arrEnd + 1)) as T;
    }
    throw new NvidiaApiError("INVALID_RESPONSE", "Model output did not contain valid JSON.");
  }
}

export async function callNemotronVLJson<T>(
  opts: NvidiaCallOptions,
  schema?: { safeParse: (input: unknown) => { success: true; data: T } | { success: false; error: { issues: Array<{ path: PropertyKey[]; message: string }> } } }
): Promise<T> {
  const raw = await callNemotronVL(opts);
  const parsed = extractJsonFromText<unknown>(raw);
  if (schema) {
    const validated = schema.safeParse(parsed);
    if (validated.success === false) {
      const issueSummary = validated.error.issues
        .slice(0, 3)
        .map((i) => `${i.path.map(String).join(".") || "root"}: ${i.message}`)
        .join("; ");
      throw new NvidiaApiError(
        "INVALID_RESPONSE",
        `Model JSON response did not match expected schema (${issueSummary}).`
      );
    }
    return validated.data;
  }
  return parsed as T;
}

export interface NvidiaDiagnosticResult {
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
  errorCode?: NvidiaErrorCode;
}

export async function testNvidiaConnection(params?: {
  apiKey?: string;
  baseUrl?: string;
  model?: string;
}): Promise<NvidiaDiagnosticResult> {
  const apiKey = (params?.apiKey || getNvidiaApiKey() || "").trim();
  const baseUrl = (params?.baseUrl || getNvidiaBaseUrl()).replace(/\/+$/, "");
  const model = (params?.model || getNvidiaModel()).trim();
  const start = Date.now();

  if (!apiKey) {
    return {
      ok: false,
      status: "invalid_key",
      latencyMs: 0,
      model,
      modelAvailable: false,
      availableModels: [],
      message: "Please enter an NVIDIA API key (starts with nvapi-).",
      errorCode: "NOT_CONFIGURED",
    };
  }

  let availableModels: string[] = [];
  let modelAvailable = false;

  try {
    const modelsRes = await fetch(`${baseUrl}/models`, {
      headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" },
      signal: AbortSignal.timeout(12000),
    });

    if (modelsRes.status === 401 || modelsRes.status === 403) {
      const msg = `NVIDIA API key rejected (HTTP ${modelsRes.status}). Check that your key is active and valid.`;
      updateNvidiaConnectionMeta({
        connectionStatus: "invalid_key",
        lastTestedAt: new Date().toISOString(),
        latencyMs: Date.now() - start,
        modelAvailable: false,
        lastError: msg,
      });
      return {
        ok: false,
        status: "invalid_key",
        latencyMs: Date.now() - start,
        model,
        modelAvailable: false,
        availableModels: [],
        message: msg,
        errorCode: "INVALID_KEY",
      };
    }

    if (modelsRes.status === 429) {
      const msg = "NVIDIA API rate limit hit while checking models (HTTP 429).";
      updateNvidiaConnectionMeta({
        connectionStatus: "rate_limited",
        lastTestedAt: new Date().toISOString(),
        latencyMs: Date.now() - start,
        lastError: msg,
      });
      return {
        ok: false,
        status: "rate_limited",
        latencyMs: Date.now() - start,
        model,
        modelAvailable: false,
        availableModels: [],
        message: msg,
        errorCode: "RATE_LIMITED",
      };
    }

    if (modelsRes.ok) {
      const json = (await modelsRes.json()) as { data?: Array<{ id?: string }> };
      const allIds = (json?.data || []).map((m) => String(m?.id || "")).filter(Boolean);
      availableModels = allIds.filter((id) => id.toLowerCase().includes("nemotron"));
      modelAvailable = allIds.includes(model);
    }
  } catch {
    // Some gateways skip /models; continue directly to real /chat/completions probe
  }

  try {
    // Send a real text-only diagnostic prompt with thinking disabled and sufficient output budget
    // so reasoning tokens never starve the final answer.
    const completion = await callNemotronVLRaw({
      apiKeyOverride: apiKey,
      baseUrlOverride: baseUrl,
      modelOverride: model,
      enableThinking: false,
      maxTokens: 256,
      temperature: 0,
      timeoutMs: 35000,
      messages: [
        { role: "system", content: "You are a connectivity diagnostic. Reply briefly with plain text." },
        { role: "user", content: "Respond with the exact word: READY" },
      ],
    });

    const latencyMs = Date.now() - start;
    const usableContent = completion.content.trim();
    const tokensUsed = completion.usage?.totalTokens ?? completion.usage?.completionTokens ?? null;

    if (!usableContent) {
      const errCode: NvidiaErrorCode = completion.reasoningContent
        ? "REASONING_TRUNCATED"
        : completion.toolCalls.length > 0
          ? "TOOL_CALL_ONLY"
          : completion.finishReason === "content_filter"
            ? "CONTENT_FILTERED"
            : "EMPTY_COMPLETION";
      const msg = completion.reasoningContent
        ? `Model '${model}' returned reasoning tokens without a final answer (finish_reason: ${completion.finishReason || "unknown"}, tokens: ${tokensUsed ?? "unknown"}).`
        : `Model '${model}' returned no usable content (finish_reason: ${completion.finishReason || "none"}, tokens: ${tokensUsed ?? "unknown"}).`;

      updateNvidiaConnectionMeta({
        connectionStatus: "error",
        lastTestedAt: new Date().toISOString(),
        latencyMs,
        modelAvailable,
        availableModels: availableModels.slice(0, 20),
        lastError: msg,
      });

      return {
        ok: false,
        status: "error",
        latencyMs,
        model,
        modelAvailable,
        availableModels: availableModels.slice(0, 20),
        message: msg,
        finishReason: completion.finishReason,
        reasoningReturned: Boolean(completion.reasoningContent),
        tokensUsed,
        errorCode: errCode,
      };
    }

    const preview = usableContent.slice(0, 80);
    const msg = `Connected to ${model} (${latencyMs}ms). Diagnostic reply: "${preview}"`;

    updateNvidiaConnectionMeta({
      connectionStatus: "connected",
      lastTestedAt: new Date().toISOString(),
      latencyMs,
      modelAvailable: true,
      availableModels: availableModels.slice(0, 20),
      lastError: null,
    });

    return {
      ok: true,
      status: "connected",
      latencyMs,
      model,
      modelAvailable: true,
      availableModels: availableModels.slice(0, 20),
      message: msg,
      finishReason: completion.finishReason,
      responsePreview: preview,
      reasoningReturned: Boolean(completion.reasoningContent),
      tokensUsed,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const nvidiaErr =
      err instanceof NvidiaApiError ? err : new NvidiaApiError("NETWORK_ERROR", String(err));
    const status =
      nvidiaErr.code === "INVALID_KEY"
        ? "invalid_key"
        : nvidiaErr.code === "RATE_LIMITED"
          ? "rate_limited"
          : nvidiaErr.code === "MODEL_UNAVAILABLE"
            ? "model_unavailable"
            : "error";

    updateNvidiaConnectionMeta({
      connectionStatus: status,
      lastTestedAt: new Date().toISOString(),
      latencyMs,
      modelAvailable: status === "model_unavailable" ? false : modelAvailable,
      availableModels: availableModels.slice(0, 20),
      lastError: nvidiaErr.message,
    });

    return {
      ok: false,
      status,
      latencyMs,
      model,
      modelAvailable: status === "model_unavailable" ? false : modelAvailable,
      availableModels: availableModels.slice(0, 20),
      message: nvidiaErr.message,
      finishReason: nvidiaErr.finishReason,
      reasoningReturned: Boolean(nvidiaErr.reasoningPreview),
      errorCode: nvidiaErr.code,
    };
  }
}
