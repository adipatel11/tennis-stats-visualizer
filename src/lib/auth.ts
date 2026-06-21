import bcrypt from "bcryptjs";
import { createHmac, randomBytes, timingSafeEqual } from "crypto";

const SALT_ROUNDS = 12;
export const SESSION_COOKIE = "cm_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const MIN_SECRET_LENGTH = 32;
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_BYTES = 72; // bcrypt ignores input beyond 72 bytes

function getSessionSecret() {
  const secret = process.env.SESSION_SECRET;
  if (!secret) {
    throw new Error("SESSION_SECRET env var is required for auth sessions");
  }
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `SESSION_SECRET must be at least ${MIN_SECRET_LENGTH} characters`
    );
  }
  return secret;
}

/** Constant-time string comparison to avoid leaking via comparison timing. */
function safeEqual(a: string, b: string) {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export async function hashPassword(plain: string) {
  if (!plain || plain.length < PASSWORD_MIN_LENGTH) {
    throw new Error(`Password must be at least ${PASSWORD_MIN_LENGTH} characters`);
  }
  if (Buffer.byteLength(plain, "utf8") > PASSWORD_MAX_BYTES) {
    throw new Error(`Password must be at most ${PASSWORD_MAX_BYTES} characters`);
  }
  return bcrypt.hash(plain, SALT_ROUNDS);
}

export async function verifyPassword(plain: string, hash: string) {
  if (!plain || !hash) return false;
  return bcrypt.compare(plain, hash);
}

type SessionPayload = {
  email: string;
  nonce: string;
  issuedAt: number;
};

export function createSessionToken(email: string) {
  const payload: SessionPayload = {
    email,
    nonce: randomBytes(16).toString("hex"),
    issuedAt: Date.now(),
  };
  const secret = getSessionSecret();
  const payloadBuffer = Buffer.from(JSON.stringify(payload), "utf8");
  const signature = createHmac("sha256", secret)
    .update(payloadBuffer)
    .digest("base64url");
  const token = `${payloadBuffer.toString("base64url")}.${signature}`;
  return { token, payload };
}

export function readSessionToken(token: string): SessionPayload | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encodedPayload, signature] = parts;
  if (!encodedPayload || !signature) return null;
  try {
    const payloadBuffer = Buffer.from(encodedPayload, "base64url");
    const secret = getSessionSecret();
    const expectedSig = createHmac("sha256", secret)
      .update(payloadBuffer)
      .digest("base64url");

    // Verify the signature (constant-time) before trusting any payload bytes.
    if (!safeEqual(expectedSig, signature)) return null;

    const payload = JSON.parse(payloadBuffer.toString("utf8")) as SessionPayload;
    if (typeof payload?.email !== "string" || !payload.email) return null;
    if (typeof payload?.issuedAt !== "number") return null;
    if (Date.now() - payload.issuedAt > SESSION_TTL_MS) return null;
    return payload;
  } catch {
    return null;
  }
}
