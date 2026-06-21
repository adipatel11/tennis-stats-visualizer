import bcrypt from "bcryptjs";
import { findUserByEmail, normalizeEmail } from "@/lib/userRepository";
import {
  createSessionToken,
  SESSION_COOKIE,
  verifyPassword,
} from "@/lib/auth";
import { validateCredentials } from "@/lib/validation";
import { jsonNoStore, readJsonBody, tooManyRequests } from "@/lib/http";
import { clientIp, rateLimit } from "@/lib/rateLimit";

// A throwaway hash compared against when the account does not exist, so login
// spends comparable time whether or not the email is registered. This closes
// the user-enumeration-by-timing side channel.
const DUMMY_HASH = bcrypt.hashSync("cm-nonexistent-account-placeholder", 12);

const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

export async function POST(req: Request) {
  const limit = rateLimit(`login:${clientIp(req)}`, 10, 5 * 60 * 1000);
  if (!limit.allowed) {
    return tooManyRequests(limit.retryAfterSeconds);
  }

  const parsed = await readJsonBody<{ email?: unknown; password?: unknown }>(req);
  if (!parsed.ok) {
    return jsonNoStore({ error: parsed.error }, { status: parsed.status });
  }

  const creds = validateCredentials(parsed.data?.email, parsed.data?.password);
  if (!creds.ok) {
    // Generic message avoids confirming which field (or account) is wrong.
    return jsonNoStore(
      { error: "Invalid email or password" },
      { status: 401 }
    );
  }

  try {
    const normalizedEmail = normalizeEmail(creds.email);
    const user = await findUserByEmail(normalizedEmail);

    let passwordOk = false;
    if (user) {
      passwordOk = await verifyPassword(creds.password, user.hashedPassword);
    } else {
      // Equalize timing for non-existent accounts.
      await bcrypt.compare(creds.password, DUMMY_HASH);
    }

    if (!passwordOk) {
      return jsonNoStore(
        { error: "Invalid email or password" },
        { status: 401 }
      );
    }

    const { token } = createSessionToken(normalizedEmail);
    const response = jsonNoStore({ email: normalizedEmail });
    response.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: SESSION_MAX_AGE,
    });

    return response;
  } catch (err) {
    console.error("Login route error", err);
    return jsonNoStore({ error: "Unable to login" }, { status: 500 });
  }
}
