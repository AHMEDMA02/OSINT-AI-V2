import crypto from "node:crypto";
import type {
  ConfirmedEmailAccount,
  EmailPipelineResult,
  ManualCheckSite,
  PossibleEmailMatch,
  SourceCheckRecord,
  SourceOutcome,
  UnknownReason,
} from "../../shared/types.js";
import { safePublicFetch, type SafePublicFetchOptions, type SafePublicFetchResponse } from "../security.js";

export const ROLE_PREFIXES = new Set([
  "admin",
  "administrator",
  "support",
  "info",
  "contact",
  "sales",
  "help",
  "security",
  "abuse",
  "postmaster",
  "webmaster",
  "noreply",
  "no-reply",
  "billing",
  "hr",
  "jobs",
  "careers",
  "press",
  "media",
  "legal",
  "privacy",
  "office",
  "team",
  "hello",
  "hi",
  "marketing",
  "accounts",
  "service",
  "alerts",
]);

export interface TypedHttpResponse {
  outcome: SourceOutcome;
  reason?: UnknownReason;
  statusCode?: number;
  text?: string;
  json?: any;
  url: string;
  error?: string;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;
export type SafeFetchLike = (url: string, opts?: SafePublicFetchOptions) => Promise<SafePublicFetchResponse>;

export interface PlatformDetectionResult {
  outcome: SourceOutcome;
  reason?: UnknownReason;
  displayName?: string;
  avatarUrl?: string;
  bio?: string;
  location?: string;
  crossLinks?: string[];
  detail?: string;
}

export interface UsernamePlatformSpec {
  platform: string;
  url: (encodedUsername: string) => string;
  profileUrl: (encodedUsername: string) => string;
  mode: "json_exists" | "html";
  highSignal?: boolean;
  detectJson?: (json: any, username: string) => PlatformDetectionResult;
  detectHtml?: (html: string, username: string, statusCode: number) => PlatformDetectionResult;
}

export interface ManualPlatformSpec {
  platform: string;
  searchUrl: (email: string, primaryHandle: string) => string;
  reason: string;
}

export const MANUAL_CHECK_PLATFORMS: ManualPlatformSpec[] = [
  {
    platform: "LinkedIn",
    searchUrl: (email) => `https://www.linkedin.com/search/results/all/?keywords=${encodeURIComponent(email)}`,
    reason: "Requires authenticated session; blocks automated server checks.",
  },
  {
    platform: "Facebook",
    searchUrl: (email) => `https://www.facebook.com/search/people/?q=${encodeURIComponent(email)}`,
    reason: "Requires login; blocks server-side profile enumeration.",
  },
  {
    platform: "Instagram",
    searchUrl: (_email, h) => `https://www.instagram.com/${encodeURIComponent(h)}/`,
    reason: "Blocks unauthenticated automated requests and returns login walls.",
  },
  {
    platform: "X (Twitter)",
    searchUrl: (email) => `https://x.com/search?q=${encodeURIComponent(email)}&f=user`,
    reason: "Requires login and rate-limits unauthenticated server checks.",
  },
  {
    platform: "TikTok",
    searchUrl: (_email, h) => `https://www.tiktok.com/@${encodeURIComponent(h)}`,
    reason: "Uses bot challenges that make server checks unreliable.",
  },
  {
    platform: "YouTube",
    searchUrl: (email) => `https://www.youtube.com/results?search_query=${encodeURIComponent(email)}`,
    reason: "Consent walls and dynamic pages make exact handle checks unreliable.",
  },
  {
    platform: "Telegram",
    searchUrl: (_email, h) => `https://t.me/${encodeURIComponent(h)}`,
    reason: "Returns HTTP 200 generic preview pages for missing handles.",
  },
  {
    platform: "Threads",
    searchUrl: (_email, h) => `https://www.threads.net/@${encodeURIComponent(h)}`,
    reason: "Requires login / blocks automated checks.",
  },
  {
    platform: "Snapchat",
    searchUrl: (_email, h) => `https://www.snapchat.com/add/${encodeURIComponent(h)}`,
    reason: "Unreliable automated detection due to bot protection.",
  },
  {
    platform: "Pinterest",
    searchUrl: (_email, h) => `https://www.pinterest.com/${encodeURIComponent(h)}/`,
    reason: "Frequent challenge pages on server-side requests.",
  },
];

function extractTitle(html: string): string {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? m[1].replace(/\s+/g, " ").trim().toLowerCase() : "";
}

function extractMetaContent(html: string, attrName: string, attrValue: string): string {
  const esc = attrValue.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const r1 = new RegExp(`<meta[^>]+${attrName}=["']${esc}["'][^>]+content=["']([^"']*)["']`, "i");
  const r2 = new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]+${attrName}=["']${esc}["']`, "i");
  return (html.match(r1)?.[1] || html.match(r2)?.[1] || "").trim();
}

function looksLikeBotChallenge(html: string, title: string): boolean {
  const t = title.toLowerCase();
  if (
    t.includes("just a moment") ||
    t.includes("attention required") ||
    t.includes("verify you are human") ||
    t.includes("access denied") ||
    t.includes("captcha")
  ) {
    return true;
  }
  const head = html.slice(0, 6000).toLowerCase();
  return head.includes("cf-challenge") || head.includes("challenge-platform") || head.includes("px-captcha");
}

function extractCanonical(html: string): string {
  const m = html.match(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i);
  return m ? m[1].trim().toLowerCase() : "";
}

function isNotFoundTitle(title: string): boolean {
  const t = title.trim().toLowerCase();
  return (
    t === "404" ||
    t.includes("page not found") ||
    t.includes("user not found") ||
    t.includes("profile not found") ||
    /\b404\s*(?:error|not found|page)\b/i.test(t) ||
    /(?:^|[-–|:]\s*)404(?:\s*[-–|:]|$)/i.test(t)
  );
}

function makeSimpleJsonDetector(
  check: (json: any) => boolean,
  mapMeta?: (json: any) => Pick<PlatformDetectionResult, "displayName" | "avatarUrl" | "bio" | "location" | "crossLinks">
) {
  return (json: any): PlatformDetectionResult => {
    if (!json || typeof json !== "object") {
      return { outcome: "unknown", reason: "error", detail: "Unexpected non-JSON response" };
    }
    if (!check(json)) {
      return { outcome: "not_found" };
    }
    return {
      outcome: "found",
      ...(mapMeta ? mapMeta(json) : {}),
    };
  };
}

export const USERNAME_PLATFORMS: UsernamePlatformSpec[] = [
  {
    platform: "github",
    url: (u) => `https://api.github.com/users/${u}`,
    profileUrl: (u) => `https://github.com/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.login),
      (j) => ({
        displayName: j.name || undefined,
        avatarUrl: j.avatar_url || undefined,
        bio: j.bio || undefined,
        location: j.location || undefined,
        crossLinks: [j.blog, j.twitter_username ? `https://x.com/${j.twitter_username}` : undefined].filter(Boolean) as string[],
      })
    ),
  },
  {
    platform: "gitlab",
    url: (u) => `https://gitlab.com/api/v4/users?username=${u}`,
    profileUrl: (u) => `https://gitlab.com/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: (j) => {
      if (!Array.isArray(j)) return { outcome: "unknown", reason: "error", detail: "Unexpected GitLab API payload" };
      if (j.length === 0) return { outcome: "not_found" };
      const u = j[0];
      return {
        outcome: "found",
        displayName: u.name || undefined,
        avatarUrl: u.avatar_url || undefined,
      };
    },
  },
  {
    platform: "reddit",
    url: (u) => `https://www.reddit.com/user/${u}/about.json`,
    profileUrl: (u) => `https://www.reddit.com/user/${u}/`,
    mode: "json_exists",
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.data?.name),
      (j) => ({
        displayName: j.data?.subreddit?.title || undefined,
        avatarUrl: typeof j.data?.icon_img === "string" ? j.data.icon_img.split("?")[0] : undefined,
        bio: j.data?.subreddit?.public_description || undefined,
      })
    ),
  },
  {
    platform: "keybase",
    url: (u) => `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${u}`,
    profileUrl: (u) => `https://keybase.io/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: (j) => {
      if (!j || typeof j !== "object" || !Array.isArray(j.them)) {
        return { outcome: "unknown", reason: "error", detail: "Unexpected Keybase API payload" };
      }
      const user = j.them.find((t: any) => Boolean(t?.basics?.username));
      if (!user) return { outcome: "not_found" };
      const proofs = Array.isArray(user?.proofs_summary?.all)
        ? user.proofs_summary.all.map((p: any) => p.service_url).filter(Boolean)
        : [];
      return {
        outcome: "found",
        displayName: user.profile?.full_name || undefined,
        bio: user.profile?.bio || undefined,
        location: user.profile?.location || undefined,
        avatarUrl: user.pictures?.primary?.url || undefined,
        crossLinks: proofs,
      };
    },
  },
  {
    platform: "chess.com",
    url: (u) => `https://api.chess.com/pub/player/${u.toLowerCase()}`,
    profileUrl: (u) => `https://www.chess.com/member/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.username),
      (j) => ({
        displayName: j.name || undefined,
        avatarUrl: j.avatar || undefined,
        location: j.location || undefined,
      })
    ),
  },
  {
    platform: "lichess",
    url: (u) => `https://lichess.org/api/user/${u}`,
    profileUrl: (u) => `https://lichess.org/@/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.id && !j?.error),
      (j) => ({
        displayName: j.profile?.realName || undefined,
        bio: j.profile?.bio || undefined,
        location: j.profile?.location || undefined,
      })
    ),
  },
  {
    platform: "dev.to",
    url: (u) => `https://dev.to/api/users/by_username?url=${u}`,
    profileUrl: (u) => `https://dev.to/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.username),
      (j) => ({
        displayName: j.name || undefined,
        avatarUrl: j.profile_image || undefined,
        bio: j.summary || undefined,
        location: j.location || undefined,
        crossLinks: [j.website_url, j.github_username ? `https://github.com/${j.github_username}` : undefined].filter(Boolean) as string[],
      })
    ),
  },
  {
    platform: "hackernews",
    url: (u) => `https://hacker-news.firebaseio.com/v0/user/${u}.json`,
    profileUrl: (u) => `https://news.ycombinator.com/user?id=${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: (j) => {
      if (j === null) return { outcome: "not_found" };
      if (!j || typeof j !== "object") return { outcome: "unknown", reason: "error" };
      return j.id
        ? { outcome: "found", bio: typeof j.about === "string" ? j.about.replace(/<[^>]+>/g, " ").slice(0, 220) : undefined }
        : { outcome: "not_found" };
    },
  },
  {
    platform: "dockerhub",
    url: (u) => `https://hub.docker.com/v2/users/${u}/`,
    profileUrl: (u) => `https://hub.docker.com/u/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.username),
      (j) => ({
        displayName: j.full_name || undefined,
        location: j.location || undefined,
        avatarUrl: j.gravatar_url || undefined,
      })
    ),
  },
  {
    platform: "mastodon.social",
    url: (u) => `https://mastodon.social/api/v1/accounts/lookup?acct=${u}`,
    profileUrl: (u) => `https://mastodon.social/@${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.acct),
      (j) => ({
        displayName: j.display_name || undefined,
        avatarUrl: j.avatar || undefined,
        bio: typeof j.note === "string" ? j.note.replace(/<[^>]+>/g, " ").slice(0, 220) : undefined,
      })
    ),
  },
  {
    platform: "bluesky",
    url: (u) => `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${u}.bsky.social`,
    profileUrl: (u) => `https://bsky.app/profile/${u}.bsky.social`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.did),
      (j) => ({
        displayName: j.displayName || undefined,
        avatarUrl: j.avatar || undefined,
        bio: j.description || undefined,
      })
    ),
  },
  {
    platform: "huggingface",
    url: (u) => `https://huggingface.co/api/users/${u}/overview`,
    profileUrl: (u) => `https://huggingface.co/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.user || j?.name),
      (j) => ({
        displayName: j.fullname || j.name || undefined,
        avatarUrl: j.avatarUrl || undefined,
        bio: j.details || undefined,
      })
    ),
  },
  {
    platform: "crates.io",
    url: (u) => `https://crates.io/api/v1/users/${u}`,
    profileUrl: (u) => `https://crates.io/users/${u}`,
    mode: "json_exists",
    highSignal: true,
    detectJson: makeSimpleJsonDetector(
      (j) => Boolean(j?.user?.login),
      (j) => ({
        displayName: j.user?.name || undefined,
        avatarUrl: j.user?.avatar || undefined,
      })
    ),
  },
  {
    platform: "pypi",
    url: (u) => `https://pypi.org/user/${u}/`,
    profileUrl: (u) => `https://pypi.org/user/${u}/`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked", detail: "Bot challenge detected" };
      if (title.includes(`profile of ${username.toLowerCase()}`)) {
        return { outcome: "found", displayName: extractMetaContent(html, "property", "og:title") || undefined };
      }
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      return { outcome: "unknown", reason: "error", detail: "Ambiguous PyPI HTML response" };
    },
  },
  {
    platform: "npm",
    url: (u) => `https://www.npmjs.com/~${u}`,
    profileUrl: (u) => `https://www.npmjs.com/~${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked", detail: "Cloudflare challenge detected" };
      if (title.includes("page not found") || title === "npm | not found") return { outcome: "not_found" };
      const lowerU = username.toLowerCase();
      if (title.includes(`npm | ${lowerU}`) || title.startsWith(`${lowerU} `)) {
        return { outcome: "found" };
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous npm HTML response" };
    },
  },
  {
    platform: "medium",
    url: (u) => `https://medium.com/@${u}`,
    profileUrl: (u) => `https://medium.com/@${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked", detail: "Challenge page returned" };
      if (title.includes("page not found") || title === "medium – 404") return { outcome: "not_found" };
      const ogTitle = extractMetaContent(html, "property", "og:title");
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`/@${username.toLowerCase()}`)) {
        return {
          outcome: "found",
          displayName: ogTitle ? ogTitle.replace(/\s*[-–|]\s*medium$/i, "").trim() : undefined,
          avatarUrl: extractMetaContent(html, "property", "og:image") || undefined,
          bio: extractMetaContent(html, "property", "og:description") || undefined,
        };
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Medium HTML response" };
    },
  },
  {
    platform: "steam",
    url: (u) => `https://steamcommunity.com/id/${u}`,
    profileUrl: (u) => `https://steamcommunity.com/id/${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      if (html.toLowerCase().includes("the specified profile could not be found")) return { outcome: "not_found" };
      const ogTitle = extractMetaContent(html, "property", "og:title");
      if (title.includes("steam community ::") && !title.endsWith(":: error")) {
        const canonical = extractCanonical(html);
        if (canonical.includes(`/id/${username.toLowerCase()}`) || ogTitle) {
          return {
            outcome: "found",
            displayName: ogTitle || undefined,
            avatarUrl: extractMetaContent(html, "property", "og:image") || undefined,
          };
        }
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Steam HTML response" };
    },
  },
  {
    platform: "linktree",
    url: (u) => `https://linktr.ee/${u}`,
    profileUrl: (u) => `https://linktr.ee/${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      if (title.includes("page not found") || html.toLowerCase().includes("the page you’re looking for doesn’t exist") || html.toLowerCase().includes("the page you're looking for doesn't exist")) {
        return { outcome: "not_found" };
      }
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`linktr.ee/${username.toLowerCase()}`)) {
        return {
          outcome: "found",
          displayName: extractMetaContent(html, "property", "og:title") || undefined,
          avatarUrl: extractMetaContent(html, "property", "og:image") || undefined,
          bio: extractMetaContent(html, "property", "og:description") || undefined,
        };
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Linktree HTML response" };
    },
  },
  {
    platform: "letterboxd",
    url: (u) => `https://letterboxd.com/${u}/`,
    profileUrl: (u) => `https://letterboxd.com/${u}/`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      if (title.includes("not found") || title.includes("sorry, we can’t find") || title.includes("sorry, we can't find")) {
        return { outcome: "not_found" };
      }
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`letterboxd.com/${username.toLowerCase()}/`)) {
        return {
          outcome: "found",
          displayName: extractMetaContent(html, "property", "og:title") || undefined,
          avatarUrl: extractMetaContent(html, "property", "og:image") || undefined,
        };
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Letterboxd HTML response" };
    },
  },
  {
    platform: "codepen",
    url: (u) => `https://codepen.io/${u}`,
    profileUrl: (u) => `https://codepen.io/${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`codepen.io/${username.toLowerCase()}`)) {
        return {
          outcome: "found",
          displayName: extractMetaContent(html, "property", "og:title") || undefined,
        };
      }
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      return { outcome: "unknown", reason: "error", detail: "Ambiguous CodePen HTML response" };
    },
  },
  {
    platform: "behance",
    url: (u) => `https://www.behance.net/${u}`,
    profileUrl: (u) => `https://www.behance.net/${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`behance.net/${username.toLowerCase()}`)) {
        return {
          outcome: "found",
          displayName: extractMetaContent(html, "property", "og:title") || undefined,
          avatarUrl: extractMetaContent(html, "property", "og:image") || undefined,
        };
      }
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Behance HTML response" };
    },
  },
  {
    platform: "hackerrank",
    url: (u) => `https://www.hackerrank.com/profile/${u}`,
    profileUrl: (u) => `https://www.hackerrank.com/profile/${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`/profile/${username.toLowerCase()}`)) {
        return { outcome: "found", displayName: extractMetaContent(html, "property", "og:title") || undefined };
      }
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      return { outcome: "unknown", reason: "error", detail: "Ambiguous HackerRank HTML response" };
    },
  },
  {
    platform: "leetcode",
    url: (u) => `https://leetcode.com/u/${u}/`,
    profileUrl: (u) => `https://leetcode.com/u/${u}/`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      const ogTitle = extractMetaContent(html, "property", "og:title").toLowerCase();
      if (title.includes(username.toLowerCase()) || ogTitle.includes(username.toLowerCase())) {
        return { outcome: "found", displayName: extractMetaContent(html, "property", "og:title") || undefined };
      }
      return { outcome: "unknown", reason: "error", detail: "Ambiguous LeetCode HTML response" };
    },
  },
  {
    platform: "replit",
    url: (u) => `https://replit.com/@${u}`,
    profileUrl: (u) => `https://replit.com/@${u}`,
    mode: "html",
    detectHtml: (html, username) => {
      const title = extractTitle(html);
      if (looksLikeBotChallenge(html, title)) return { outcome: "unknown", reason: "blocked" };
      const ogUrl = extractMetaContent(html, "property", "og:url").toLowerCase();
      if (ogUrl.includes(`replit.com/@${username.toLowerCase()}`)) {
        return { outcome: "found", displayName: extractMetaContent(html, "property", "og:title") || undefined };
      }
      if (isNotFoundTitle(title)) return { outcome: "not_found" };
      return { outcome: "unknown", reason: "error", detail: "Ambiguous Replit HTML response" };
    },
  },
];

export function isRoleEmail(email: string): boolean {
  const local = email.trim().toLowerCase().split("@")[0] || "";
  const base = local.split("+")[0];
  return ROLE_PREFIXES.has(base);
}

/**
 * Generates up to 8 realistic username variants from an email local part.
 * Returns an empty list for role addresses (e.g. info@, admin@, support@).
 */
export function generateUsernameVariants(email: string): string[] {
  const clean = email.trim().toLowerCase();
  const rawLocal = clean.split("@")[0] || "";
  const local = rawLocal.split("+")[0].trim(); // strip plus-tag aliases
  if (!local || isRoleEmail(clean)) return [];

  const candidates: string[] = [];
  const add = (v: string) => {
    const cleaned = v.replace(/^[._-]+|[._-]+$/g, "").toLowerCase();
    if (cleaned.length >= 2 && cleaned.length <= 39 && /^[a-z0-9._-]+$/.test(cleaned) && !candidates.includes(cleaned)) {
      candidates.push(cleaned);
    }
  };

  add(local);
  const noSep = local.replace(/[._-]+/g, "");
  add(noSep);

  // Version without trailing digits (e.g. first.last92 -> first.last, firstlast)
  const noDigits = local.replace(/\d{1,4}$/, "").replace(/[._-]+$/, "");
  const noSepNoDigits = noDigits.replace(/[._-]+/g, "");

  if (/[._-]/.test(local)) {
    const parts = local.split(/[._-]+/).filter(Boolean);
    if (parts.length >= 2) {
      const [a, b] = parts;
      add(`${a}_${b}`);
      add(`${a}-${b}`);
      add(`${a}.${b}`);
      add(`${a}${b}`);
      if (noDigits && noDigits !== local) {
        add(noDigits);
        add(noSepNoDigits);
      }
      const bClean = b.replace(/\d+$/, "");
      if (a.length >= 1 && bClean.length >= 2) {
        add(`${a[0]}${bClean}`);
        add(`${a}${bClean[0]}`);
      }
    }
  } else if (noDigits && noDigits !== local) {
    add(noDigits);
  }

  return candidates.slice(0, 8);
}

function classifyHttpStatus(status: number, bodyText = ""): { outcome: SourceOutcome; reason?: UnknownReason } {
  if (status === 404 || status === 410) return { outcome: "not_found" };
  if (status === 429) return { outcome: "unknown", reason: "rate_limited" };
  if (status === 401 || status === 403 || status === 451) return { outcome: "unknown", reason: "blocked" };
  if (status >= 500) return { outcome: "unknown", reason: "error" };
  if (status === 200) {
    const title = extractTitle(bodyText);
    if (bodyText && looksLikeBotChallenge(bodyText, title)) {
      return { outcome: "unknown", reason: "blocked" };
    }
    return { outcome: "found" };
  }
  return { outcome: "unknown", reason: "error" };
}

export async function typedFetch(
  url: string,
  opts: {
    headers?: Record<string, string>;
    timeoutMs?: number;
    expectJson?: boolean;
    signal?: AbortSignal;
    fetchImpl?: FetchLike;
  } = {}
): Promise<TypedHttpResponse> {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const doFetch = opts.fetchImpl ?? fetch;
  try {
    const combined =
      opts.signal && typeof AbortSignal.any === "function"
        ? AbortSignal.any([AbortSignal.timeout(timeoutMs), opts.signal])
        : opts.signal || AbortSignal.timeout(timeoutMs);
    const res = await doFetch(url, {
      headers: {
        "User-Agent": "OSINT-AI-Platform/2.0",
        Accept: opts.expectJson ? "application/json" : "text/html,application/xhtml+xml",
        ...(opts.headers || {}),
      },
      redirect: "follow",
      signal: combined,
    });

    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    const rawText = (await res.text()).slice(0, 80_000);

    if (res.status === 404 || res.status === 410) {
      return { outcome: "not_found", statusCode: res.status, url: res.url || url };
    }
    if (res.status === 429) {
      return {
        outcome: "unknown",
        reason: "rate_limited",
        statusCode: res.status,
        url: res.url || url,
        error: "Rate limited (HTTP 429)",
      };
    }
    if (res.status === 401 || res.status === 403 || res.status === 451) {
      return {
        outcome: "unknown",
        reason: "blocked",
        statusCode: res.status,
        url: res.url || url,
        error: `Access blocked or unauthorized (HTTP ${res.status})`,
      };
    }
    if (res.status >= 500 || res.status !== 200) {
      return {
        outcome: "unknown",
        reason: "error",
        statusCode: res.status,
        url: res.url || url,
        error: `HTTP ${res.status}`,
      };
    }

    if (opts.expectJson) {
      try {
        const json = JSON.parse(rawText);
        return { outcome: "found", statusCode: res.status, json, text: rawText, url: res.url || url };
      } catch {
        const statusCheck = classifyHttpStatus(res.status, rawText);
        return {
          outcome: "unknown",
          reason: statusCheck.reason === "blocked" ? "blocked" : "error",
          statusCode: res.status,
          text: rawText,
          url: res.url || url,
          error: statusCheck.reason === "blocked" ? "Bot challenge returned instead of JSON" : "Malformed JSON response",
        };
      }
    }

    const cls = classifyHttpStatus(res.status, rawText);
    if (cls.outcome === "unknown") {
      return {
        outcome: "unknown",
        reason: cls.reason,
        statusCode: res.status,
        text: rawText,
        url: res.url || url,
        error: cls.reason === "blocked" ? "Bot challenge detected" : `HTTP ${res.status}`,
      };
    }
    return { outcome: "found", statusCode: res.status, text: rawText, url: res.url || url };
  } catch (err: any) {
    if (err?.name === "TimeoutError" || err?.name === "AbortError") {
      return { outcome: "unknown", reason: "timeout", url, error: "Request timed out or cancelled" };
    }
    return {
      outcome: "unknown",
      reason: "error",
      url,
      error: err instanceof Error ? err.message : "Network error",
    };
  }
}

function buildGithubHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "OSINT-AI-Platform/2.0",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

function inferPlatformFromUrl(rawUrl: string): string {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
    if (host.includes("github.com")) return "github";
    if (host.includes("gitlab.com")) return "gitlab";
    if (host.includes("linkedin.com")) return "linkedin";
    if (host.includes("x.com") || host.includes("twitter.com")) return "x";
    if (host.includes("instagram.com")) return "instagram";
    if (host.includes("facebook.com")) return "facebook";
    if (host.includes("youtube.com")) return "youtube";
    if (host.includes("tiktok.com")) return "tiktok";
    if (host.includes("bsky.app")) return "bluesky";
    if (host.includes("mastodon")) return "mastodon";
    if (host.includes("dev.to")) return "dev.to";
    if (host.includes("medium.com")) return "medium";
    if (host.includes("reddit.com")) return "reddit";
    return host;
  } catch {
    return "website";
  }
}

function normalizeUrl(raw: string): string | null {
  try {
    const cleaned = raw.trim();
    if (!cleaned) return null;
    const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
    const u = new URL(withScheme);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.toString();
  } catch {
    return null;
  }
}

function scorePossibleMatch(
  hit: {
    platform: string;
    handle: string;
    variant: string;
    url: string;
    displayName?: string;
    avatarUrl?: string;
    bio?: string;
    location?: string;
    crossLinks?: string[];
  },
  confirmed: ConfirmedEmailAccount[]
): { score: number; reasons: string[] } {
  let score = 0.25;
  const reasons: string[] = [];

  if (hit.variant === hit.handle.toLowerCase()) {
    reasons.push(`Handle matches generated variant '${hit.variant}'`);
  }

  const confirmedNames = new Set(confirmed.map((c) => c.displayName?.trim().toLowerCase()).filter(Boolean) as string[]);
  const confirmedAvatars = new Set(confirmed.map((c) => c.avatarUrl?.split("?")[0].toLowerCase()).filter(Boolean) as string[]);
  const confirmedLocations = new Set(confirmed.map((c) => c.location?.trim().toLowerCase()).filter(Boolean) as string[]);
  const confirmedUrls = new Set(confirmed.map((c) => c.url.replace(/\/+$/, "").toLowerCase()));
  const confirmedBioWords = new Set(
    confirmed
      .flatMap((c) => (c.bio || "").toLowerCase().split(/[^a-z0-9]+/))
      .filter((w) => w.length >= 5)
  );

  if (hit.displayName && confirmedNames.has(hit.displayName.trim().toLowerCase())) {
    score += 0.3;
    reasons.push(`Display name matches confirmed profile (${hit.displayName})`);
  }
  if (hit.avatarUrl && confirmedAvatars.has(hit.avatarUrl.split("?")[0].toLowerCase())) {
    score += 0.35;
    reasons.push("Avatar URL matches confirmed profile");
  }
  if (hit.location && confirmedLocations.has(hit.location.trim().toLowerCase())) {
    score += 0.15;
    reasons.push(`Location matches confirmed profile (${hit.location})`);
  }
  if (hit.bio) {
    const overlap = hit.bio
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length >= 5 && confirmedBioWords.has(w));
    const uniqueOverlap = [...new Set(overlap)];
    if (uniqueOverlap.length >= 2) {
      score += 0.15;
      reasons.push(`Bio shares keywords: ${uniqueOverlap.slice(0, 4).join(", ")}`);
    }
  }
  if (Array.isArray(hit.crossLinks)) {
    for (const link of hit.crossLinks) {
      const norm = normalizeUrl(link)?.replace(/\/+$/, "").toLowerCase();
      if (norm && confirmedUrls.has(norm)) {
        score += 0.35;
        reasons.push(`Links directly to confirmed profile (${link})`);
        break;
      }
    }
  }

  return {
    score: Math.min(0.9, Number(score.toFixed(2))),
    reasons,
  };
}

export async function runSingleUsernameScan(
  username: string,
  signal?: AbortSignal,
  opts?: { fetchImpl?: FetchLike; platforms?: UsernamePlatformSpec[] }
): Promise<{
  found: Array<{
    platform: string;
    url: string;
    method: "public_api" | "http_profile";
    displayName?: string;
    avatarUrl?: string;
    bio?: string;
    location?: string;
    crossLinks?: string[];
  }>;
  results: SourceCheckRecord[];
  foundCount: number;
  notFoundCount: number;
  unknownCount: number;
}> {
  const clean = username.trim().replace(/^@/, "");
  const platforms = opts?.platforms ?? USERNAME_PLATFORMS;
  const enc = encodeURIComponent(clean);
  const found: Array<{
    platform: string;
    url: string;
    method: "public_api" | "http_profile";
    displayName?: string;
    avatarUrl?: string;
    bio?: string;
    location?: string;
    crossLinks?: string[];
  }> = [];
  const results: SourceCheckRecord[] = [];
  const githubToken = process.env.GITHUB_TOKEN?.trim();

  await Promise.all(
    platforms.map(async (p) => {
      const targetUrl = p.url(enc);
      const res = await typedFetch(targetUrl, {
        expectJson: p.mode === "json_exists",
        timeoutMs: 6500,
        signal,
        fetchImpl: opts?.fetchImpl,
        headers:
          p.platform === "github"
            ? buildGithubHeaders(githubToken)
            : {
                "User-Agent":
                  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
              },
      });

      if (res.outcome !== "found") {
        results.push({
          source: p.platform,
          url: p.profileUrl(enc),
          outcome: res.outcome,
          reason: res.reason,
          statusCode: res.statusCode,
          detail: res.error,
        });
        return;
      }

      const detected =
        p.mode === "json_exists"
          ? p.detectJson?.(res.json, clean) || { outcome: "unknown", reason: "error" }
          : p.detectHtml?.(res.text || "", clean, res.statusCode || 200) || { outcome: "unknown", reason: "error" };

      results.push({
        source: p.platform,
        url: p.profileUrl(enc),
        outcome: detected.outcome,
        reason: detected.reason,
        statusCode: res.statusCode,
        detail: detected.detail,
      });

      if (detected.outcome === "found") {
        found.push({
          platform: p.platform,
          url: p.profileUrl(enc),
          method: p.mode === "json_exists" ? "public_api" : "http_profile",
          displayName: detected.displayName,
          avatarUrl: detected.avatarUrl,
          bio: detected.bio,
          location: detected.location,
          crossLinks: detected.crossLinks,
        });
      }
    })
  );

  found.sort((a, b) => a.platform.localeCompare(b.platform));
  results.sort((a, b) => a.source.localeCompare(b.source));

  return {
    found,
    results,
    foundCount: results.filter((r) => r.outcome === "found").length,
    notFoundCount: results.filter((r) => r.outcome === "not_found").length,
    unknownCount: results.filter((r) => r.outcome === "unknown").length,
  };
}

export async function toolEmailIdentityPipeline(
  rawEmail: string,
  signal?: AbortSignal,
  opts?: {
    fetchImpl?: FetchLike;
    safeFetchImpl?: SafeFetchLike;
    githubToken?: string;
    gravatarApiKey?: string;
    braveApiKey?: string;
    skipPossibleScan?: boolean;
  }
): Promise<{ data: EmailPipelineResult; sourceUrl?: string }> {
  const email = rawEmail.trim().toLowerCase();
  const [localPart, domain] = email.split("@");
  if (!localPart || !domain || !domain.includes(".")) {
    throw new Error("Invalid email address format.");
  }

  const githubToken = opts?.githubToken ?? process.env.GITHUB_TOKEN?.trim();
  const gravatarApiKey = opts?.gravatarApiKey ?? process.env.GRAVATAR_API_KEY?.trim();
  const braveApiKey = opts?.braveApiKey ?? process.env.BRAVE_SEARCH_API_KEY?.trim();
  const doSafeFetch = opts?.safeFetchImpl ?? safePublicFetch;

  const isRole = isRoleEmail(email);
  const usernameVariants = generateUsernameVariants(email);
  const primaryHandle = usernameVariants[0] || localPart.split("+")[0];
  const linkedAccounts: ConfirmedEmailAccount[] = [];
  const sourceOutcomes: SourceCheckRecord[] = [];
  const seenLinkedUrls = new Set<string>();
  const selfPublishedWebsites: Array<{ url: string; source: string }> = [];

  const addLinked = (acc: ConfirmedEmailAccount) => {
    const key = acc.url.replace(/\/+$/, "").toLowerCase();
    if (seenLinkedUrls.has(key)) return;
    seenLinkedUrls.add(key);
    linkedAccounts.push(acc);
  };

  // ── GROUP A: Direct evidence linked to this email ─────────────────────────
  const sha256 = crypto.createHash("sha256").update(email).digest("hex");
  const gravatarUrl = `https://api.gravatar.com/v3/profiles/${sha256}`;
  const ghCommitsUrl = `https://api.github.com/search/commits?q=${encodeURIComponent(`author-email:${email}`)}&per_page=5`;
  const ghUsersUrl = `https://api.github.com/search/users?q=${encodeURIComponent(`${email} in:email`)}&per_page=5`;

  const gravatarHeaders: Record<string, string> = {};
  if (gravatarApiKey) gravatarHeaders.Authorization = `Bearer ${gravatarApiKey}`;

  const [gravRes, ghCommitRes, ghUserRes, braveRes] = await Promise.all([
    typedFetch(gravatarUrl, {
      expectJson: true,
      timeoutMs: 9000,
      headers: gravatarHeaders,
      signal,
      fetchImpl: opts?.fetchImpl,
    }),
    typedFetch(ghCommitsUrl, {
      expectJson: true,
      timeoutMs: 9000,
      headers: buildGithubHeaders(githubToken),
      signal,
      fetchImpl: opts?.fetchImpl,
    }),
    typedFetch(ghUsersUrl, {
      expectJson: true,
      timeoutMs: 9000,
      headers: buildGithubHeaders(githubToken),
      signal,
      fetchImpl: opts?.fetchImpl,
    }),
    braveApiKey
      ? typedFetch(
          `https://api.search.brave.com/res/v1/web/search?q=${encodeURIComponent(`"${email}"`)}&count=10`,
          {
            expectJson: true,
            timeoutMs: 9000,
            headers: { "X-Subscription-Token": braveApiKey },
            signal,
            fetchImpl: opts?.fetchImpl,
          }
        )
      : Promise.resolve<TypedHttpResponse>({
          outcome: "unknown",
          reason: "missing_key",
          url: "https://api.search.brave.com/res/v1/web/search",
          error: "BRAVE_SEARCH_API_KEY is not set",
        }),
  ]);

  // 1) Gravatar v3
  if (gravRes.outcome === "found" && gravRes.json && typeof gravRes.json === "object") {
    const p = gravRes.json;
    const profileUrl = p.profile_url || `https://gravatar.com/${sha256}`;
    addLinked({
      platform: "gravatar",
      handle: p.preferred_username || p.profile_url?.split("/").pop() || undefined,
      url: profileUrl,
      displayName: p.display_name || undefined,
      avatarUrl: p.avatar_url || undefined,
      bio: p.description || undefined,
      location: p.location || undefined,
      evidenceType: "gravatar_v3_profile",
      evidenceDetail: `SHA-256 hash of '${email}' resolved to a Gravatar v3 profile.`,
      source: "Gravatar v3 API",
      sourceUrl: gravatarUrl,
    });
    const verifiedAccounts = Array.isArray(p.verified_accounts) ? p.verified_accounts : [];
    for (const va of verifiedAccounts) {
      if (va?.is_hidden || !va?.url) continue;
      const safeUrl = normalizeUrl(va.url);
      if (!safeUrl) continue;
      addLinked({
        platform: String(va.service_type || va.service_label || inferPlatformFromUrl(safeUrl)).toLowerCase(),
        url: safeUrl,
        displayName: p.display_name || undefined,
        avatarUrl: p.avatar_url || undefined,
        evidenceType: "gravatar_verified_account",
        evidenceDetail: `Listed in Gravatar v3 verified_accounts (${va.service_label || va.service_type || "verified link"}).`,
        source: "Gravatar v3 API",
        sourceUrl: profileUrl,
      });
    }
    const pubLinks = Array.isArray(p.links) ? p.links : [];
    for (const ln of pubLinks) {
      const safeUrl = normalizeUrl(String(ln?.url || ""));
      if (!safeUrl) continue;
      addLinked({
        platform: inferPlatformFromUrl(safeUrl),
        url: safeUrl,
        evidenceType: "self_published_link",
        evidenceDetail: `Self-published link on confirmed Gravatar profile${ln?.label ? ` (${ln.label})` : ""}.`,
        source: "Gravatar v3 API",
        sourceUrl: profileUrl,
      });
      if (selfPublishedWebsites.length < 2) {
        selfPublishedWebsites.push({ url: safeUrl, source: profileUrl });
      }
    }
    sourceOutcomes.push({
      source: "Gravatar v3 API",
      url: profileUrl,
      outcome: "found",
      statusCode: gravRes.statusCode,
      detail: gravatarApiKey
        ? `Authenticated v3 lookup returned ${verifiedAccounts.length} verified account(s).`
        : "Unauthenticated v3 lookup succeeded (set GRAVATAR_API_KEY for higher limits & full fields).",
    });
  } else {
    sourceOutcomes.push({
      source: "Gravatar v3 API",
      url: gravatarUrl,
      outcome: gravRes.outcome,
      reason: gravRes.reason,
      statusCode: gravRes.statusCode,
      detail: gravRes.error,
    });
  }

  // 2) GitHub Commit Search (author-email:)
  if (ghCommitRes.outcome === "found" && Array.isArray(ghCommitRes.json?.items)) {
    const items = ghCommitRes.json.items;
    const logins = new Set<string>();
    for (const item of items) {
      const commitEmail = String(item?.commit?.author?.email || "").toLowerCase();
      const login = item?.author?.login;
      const htmlUrl = item?.author?.html_url || item?.html_url;
      if (commitEmail === email && login && htmlUrl && !logins.has(login)) {
        logins.add(login);
        addLinked({
          platform: "github",
          handle: login,
          url: item.author?.html_url || `https://github.com/${encodeURIComponent(login)}`,
          displayName: item?.commit?.author?.name || undefined,
          avatarUrl: item?.author?.avatar_url || undefined,
          evidenceType: "github_commit_email",
          evidenceDetail: `GitHub commit ${String(item.sha || "").slice(0, 7)} in ${item.repository?.full_name || "repository"} uses author email ${email}.`,
          source: "GitHub Commit Search",
          sourceUrl: item.html_url || ghCommitsUrl,
        });
      }
    }
    sourceOutcomes.push({
      source: "GitHub Commit Search",
      url: ghCommitsUrl,
      outcome: logins.size > 0 ? "found" : "not_found",
      statusCode: ghCommitRes.statusCode,
      detail:
        logins.size > 0
          ? `Matched ${logins.size} GitHub account(s) via commit author email.`
          : "No public commits matched this exact author email.",
    });
  } else {
    sourceOutcomes.push({
      source: "GitHub Commit Search",
      url: ghCommitsUrl,
      outcome: ghCommitRes.outcome === "found" ? "unknown" : ghCommitRes.outcome,
      reason: ghCommitRes.outcome === "found" ? "error" : ghCommitRes.reason,
      statusCode: ghCommitRes.statusCode,
      detail:
        ghCommitRes.error ||
        (!githubToken && ghCommitRes.reason === "rate_limited"
          ? "Set GITHUB_TOKEN to increase GitHub search rate limits."
          : undefined),
    });
  }

  // 3) GitHub User Search (in:email)
  if (ghUserRes.outcome === "found" && Array.isArray(ghUserRes.json?.items)) {
    const items = ghUserRes.json.items;
    let matchedCount = 0;
    for (const item of items.slice(0, 5)) {
      if (!item?.login || !item?.html_url) continue;
      matchedCount++;
      addLinked({
        platform: "github",
        handle: item.login,
        url: item.html_url,
        avatarUrl: item.avatar_url || undefined,
        evidenceType: "github_public_email",
        evidenceDetail: `Returned by GitHub user search for '${email} in:email'.`,
        source: "GitHub User Search",
        sourceUrl: item.html_url,
      });
    }
    sourceOutcomes.push({
      source: "GitHub User Search",
      url: ghUsersUrl,
      outcome: matchedCount > 0 ? "found" : "not_found",
      statusCode: ghUserRes.statusCode,
      detail:
        matchedCount > 0
          ? `Matched ${matchedCount} public GitHub user(s) publishing this email.`
          : "No GitHub user profiles matched this public email.",
    });
  } else {
    sourceOutcomes.push({
      source: "GitHub User Search",
      url: ghUsersUrl,
      outcome: ghUserRes.outcome === "found" ? "unknown" : ghUserRes.outcome,
      reason: ghUserRes.outcome === "found" ? "error" : ghUserRes.reason,
      statusCode: ghUserRes.statusCode,
      detail: ghUserRes.error,
    });
  }

  // 4) Brave Search API (exact-phrase match strictly verified in returned text)
  if (braveRes.outcome === "found" && braveRes.json && typeof braveRes.json === "object") {
    const webResults = Array.isArray(braveRes.json?.web?.results) ? braveRes.json.web.results : [];
    let verifiedHits = 0;
    for (const row of webResults) {
      const title = String(row?.title || "");
      const desc = String(row?.description || "");
      const pageUrl = normalizeUrl(String(row?.url || ""));
      if (!pageUrl) continue;
      const haystack = `${title} ${desc} ${pageUrl}`.toLowerCase();
      if (!haystack.includes(email)) continue; // keep ONLY pages whose returned text contains the exact email
      verifiedHits++;
      addLinked({
        platform: inferPlatformFromUrl(pageUrl),
        url: pageUrl,
        displayName: title.slice(0, 120) || undefined,
        bio: desc.slice(0, 220) || undefined,
        evidenceType: "brave_exact_email",
        evidenceDetail: `Exact email string '${email}' appeared in Brave Search result text.`,
        source: "Brave Search API",
        sourceUrl: pageUrl,
      });
    }
    sourceOutcomes.push({
      source: "Brave Search API",
      url: "https://api.search.brave.com/res/v1/web/search",
      outcome: verifiedHits > 0 ? "found" : "not_found",
      statusCode: braveRes.statusCode,
      detail:
        verifiedHits > 0
          ? `${verifiedHits} page(s) contained the exact email string.`
          : "No web results returned text containing the exact email.",
    });
  } else {
    sourceOutcomes.push({
      source: "Brave Search API",
      url: "https://api.search.brave.com/res/v1/web/search",
      outcome: braveRes.outcome === "found" ? "unknown" : braveRes.outcome,
      reason: braveRes.outcome === "found" ? "error" : braveRes.reason,
      statusCode: braveRes.statusCode,
      detail: braveRes.error,
    });
  }

  // 5) One-hop follow on self-published websites from confirmed profiles (strictly via safePublicFetch)
  for (const site of selfPublishedWebsites.slice(0, 2)) {
    try {
      const page = await doSafeFetch(site.url, {
        headers: { "User-Agent": "OSINT-AI-Platform/2.0" },
        timeoutMs: 6000,
        maxRedirects: 4,
        maxBytes: 64 * 1024,
        signal,
      });
      if (page.statusCode >= 200 && page.statusCode < 300) {
        const anchorTags = page.text.match(/<a\b[^>]*>/gi) || [];
        const relMeUrls: string[] = [];
        for (const tag of anchorTags) {
          const relMatch = tag.match(/\brel\s*=\s*["']([^"']+)["']/i);
          if (!relMatch) continue;
          const relTokens = relMatch[1].toLowerCase().split(/\s+/);
          if (!relTokens.includes("me")) continue;
          const hrefMatch = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
          if (!hrefMatch) continue;
          const href = hrefMatch[1].trim();
          if (!/^https?:\/\//i.test(href)) continue;
          const linked = normalizeUrl(href);
          if (linked && !relMeUrls.includes(linked)) {
            relMeUrls.push(linked);
            if (relMeUrls.length >= 4) break;
          }
        }
        for (const linked of relMeUrls) {
          addLinked({
            platform: inferPlatformFromUrl(linked),
            url: linked,
            evidenceType: "self_published_link",
            evidenceDetail: `Published with rel="me" on confirmed website ${site.url} (1-hop follow).`,
            source: "Self-Published Link (1-hop)",
            sourceUrl: page.url,
          });
        }
        const relMeMatches = relMeUrls;
        sourceOutcomes.push({
          source: `Self-published site (${new URL(site.url).hostname})`,
          url: page.url,
          outcome: "found",
          statusCode: page.statusCode,
          detail: `Followed 1 hop; found ${relMeMatches.length} rel="me" link(s).`,
        });
      } else {
        sourceOutcomes.push({
          source: `Self-published site (${new URL(site.url).hostname})`,
          url: site.url,
          outcome: page.statusCode === 404 ? "not_found" : "unknown",
          reason: page.statusCode === 429 ? "rate_limited" : page.statusCode === 403 ? "blocked" : page.statusCode === 404 ? undefined : "error",
          statusCode: page.statusCode,
        });
      }
    } catch (err) {
      sourceOutcomes.push({
        source: `Self-published site`,
        url: site.url,
        outcome: "unknown",
        reason: "error",
        detail: err instanceof Error ? err.message : "Could not fetch self-published site",
      });
    }
  }

  // ── GROUP B: Possible matches across up to 8 username variants ────────────
  const possibleMatches: PossibleEmailMatch[] = [];
  const seenPossible = new Set<string>();

  if (!opts?.skipPossibleScan && !isRole && usernameVariants.length > 0) {
    // Check primary handle across all 24 platforms; additional variants (up to 7 more) across high-signal JSON APIs
    const highSignalPlatforms = USERNAME_PLATFORMS.filter((p) => p.highSignal);
    const variantBatches = usernameVariants.map((variant, idx) => ({
      variant,
      platforms: idx === 0 ? USERNAME_PLATFORMS : highSignalPlatforms,
    }));

    for (const batch of variantBatches) {
      const scan = await runSingleUsernameScan(batch.variant, signal, {
        fetchImpl: opts?.fetchImpl,
        platforms: batch.platforms,
      });

      // Record per-platform outcome for primary handle; summarize secondary variants without clutter
      if (batch.variant === primaryHandle) {
        for (const r of scan.results) {
          sourceOutcomes.push({
            ...r,
            source: `Username (${r.source})`,
          });
        }
      } else if (scan.unknownCount > 0) {
        sourceOutcomes.push({
          source: `Variant '${batch.variant}'`,
          outcome: "unknown",
          reason: "error",
          detail: `${scan.unknownCount} of ${batch.platforms.length} checks could not be completed.`,
        });
      }

      for (const hit of scan.found) {
        const normKey = `${hit.platform}:${batch.variant}`.toLowerCase();
        if (seenPossible.has(normKey)) continue;
        // Skip if already confirmed in Group A
        if (seenLinkedUrls.has(hit.url.replace(/\/+$/, "").toLowerCase())) continue;
        seenPossible.add(normKey);

        const scored = scorePossibleMatch(
          {
            platform: hit.platform,
            handle: batch.variant,
            variant: batch.variant,
            url: hit.url,
            displayName: hit.displayName,
            avatarUrl: hit.avatarUrl,
            bio: hit.bio,
            location: hit.location,
            crossLinks: hit.crossLinks,
          },
          linkedAccounts
        );

        possibleMatches.push({
          platform: hit.platform,
          handle: batch.variant,
          variant: batch.variant,
          url: hit.url,
          displayName: hit.displayName,
          avatarUrl: hit.avatarUrl,
          bio: hit.bio,
          location: hit.location,
          score: scored.score,
          reasons: scored.reasons,
          source: `Username scan (${batch.variant})`,
          method: hit.method,
        });
      }
    }

    possibleMatches.sort((a, b) => b.score - a.score || a.platform.localeCompare(b.platform));
  }

  // ── GROUP C: Check manually (login-walled / unreliable sites) ─────────────
  const manualChecks: ManualCheckSite[] = MANUAL_CHECK_PLATFORMS.map((m) => ({
    platform: m.platform,
    searchUrl: m.searchUrl(email, primaryHandle),
    label: "not checked automatically",
    reason: m.reason,
  }));

  const confirmedCount = linkedAccounts.length;
  const possibleCount = possibleMatches.length;
  const unknownCount = sourceOutcomes.filter((s) => s.outcome === "unknown").length;
  const notFoundCount = sourceOutcomes.filter((s) => s.outcome === "not_found").length;
  const manualCount = manualChecks.length;

  const summaryText = `${confirmedCount} confirmed, ${possibleCount} possible, ${unknownCount} could not be checked`;

  return {
    data: {
      email,
      isRoleAccount: isRole,
      usernameVariants,
      linkedAccounts,
      possibleMatches,
      manualChecks,
      sourceOutcomes,
      summary: {
        confirmedCount,
        possibleCount,
        unknownCount,
        notFoundCount,
        manualCount,
        text: summaryText,
      },
    },
    sourceUrl: `https://gravatar.com/${sha256}`,
  };
}
