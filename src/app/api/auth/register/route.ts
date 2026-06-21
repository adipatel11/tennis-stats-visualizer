import { ConditionalCheckFailedException } from "@aws-sdk/client-dynamodb";
import { createUser, normalizeEmail } from "@/lib/userRepository";
import { createSessionToken, hashPassword, SESSION_COOKIE } from "@/lib/auth";
import { validateCredentials } from "@/lib/validation";
import { jsonNoStore, readJsonBody, tooManyRequests } from "@/lib/http";
import { clientIp, rateLimit } from "@/lib/rateLimit";

const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

export async function POST(req: Request) {
  const limit = rateLimit(`register:${clientIp(req)}`, 5, 10 * 60 * 1000);
  if (!limit.allowed) {
    return tooManyRequests(limit.retryAfterSeconds);
  }

  const parsed = await readJsonBody<{ email?: unknown; password?: unknown }>(req);
  if (!parsed.ok) {
    return jsonNoStore({ error: parsed.error }, { status: parsed.status });
  }

  const creds = validateCredentials(parsed.data?.email, parsed.data?.password);
  if (!creds.ok) {
    return jsonNoStore({ error: creds.error }, { status: 400 });
  }

  try {
    const hashedPassword = await hashPassword(creds.password);
    const normalizedEmail = normalizeEmail(creds.email);
    await createUser({ email: normalizedEmail, hashedPassword });

    const { token } = createSessionToken(normalizedEmail);
    const response = jsonNoStore({ email: normalizedEmail }, { status: 201 });
    response.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: SESSION_MAX_AGE,
    });
    return response;
  } catch (err) {
    if (err instanceof ConditionalCheckFailedException) {
      return jsonNoStore(
        { error: "An account with that email already exists" },
        { status: 409 }
      );
    }

    console.error("Register route error", err);
    return jsonNoStore(
      { error: "Unable to create account" },
      { status: 500 }
    );
  }
}
