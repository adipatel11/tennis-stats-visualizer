import { NextResponse } from "next/server";

/**
 * Maximum accepted JSON request body. These endpoints only ever receive small
 * credential or match-stat payloads, so a tight cap shuts down memory-pressure
 * style abuse without affecting legitimate clients.
 */
export const MAX_BODY_BYTES = 16 * 1024; // 16 KB

type ParsedBody<T> =
  | { ok: true; data: T }
  | { ok: false; status: number; error: string };

/**
 * Reads and parses a JSON request body while enforcing a hard size limit.
 * Rejects oversized or malformed payloads with an appropriate status instead
 * of trusting `req.json()` to behave for hostile input.
 */
export async function readJsonBody<T = unknown>(
  req: Request,
  maxBytes: number = MAX_BODY_BYTES
): Promise<ParsedBody<T>> {
  const contentLength = req.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    return { ok: false, status: 413, error: "Request body too large" };
  }

  let text: string;
  try {
    text = await req.text();
  } catch {
    return { ok: false, status: 400, error: "Invalid request body" };
  }

  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    return { ok: false, status: 413, error: "Request body too large" };
  }

  try {
    return { ok: true, data: JSON.parse(text) as T };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON body" };
  }
}

/**
 * JSON response that is never cached. Used for anything that depends on the
 * authenticated session so user data is not stored by shared caches/proxies.
 */
export function jsonNoStore(body: unknown, init?: ResponseInit) {
  const res = NextResponse.json(body, init);
  res.headers.set("Cache-Control", "no-store");
  return res;
}

/** Standard 429 response with a Retry-After hint. */
export function tooManyRequests(retryAfterSeconds: number) {
  const res = jsonNoStore(
    { error: "Too many requests. Please try again later." },
    { status: 429 }
  );
  res.headers.set("Retry-After", String(Math.max(retryAfterSeconds, 1)));
  return res;
}
