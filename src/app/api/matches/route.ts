import { cookies } from "next/headers";
import {
  createMatchForUser,
  listMatchesForUser,
} from "@/lib/matchRepository";
import { readSessionToken, SESSION_COOKIE } from "@/lib/auth";
import { validateMatchPayload } from "@/lib/validation";
import { jsonNoStore, readJsonBody, tooManyRequests } from "@/lib/http";
import { clientIp, rateLimit } from "@/lib/rateLimit";

async function requireSession() {
  const cookieStore = await cookies();
  const sessionCookie = cookieStore.get(SESSION_COOKIE)?.value;
  const session = sessionCookie ? readSessionToken(sessionCookie) : null;
  return session;
}

export async function GET() {
  const session = await requireSession();
  if (!session) {
    return jsonNoStore({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const records = await listMatchesForUser(session.email);
    return jsonNoStore({
      matches: records.map((record) => ({
        matchId: record.matchId,
        match: record.match,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
      })),
    });
  } catch (err) {
    console.error("GET /api/matches failed", err);
    return jsonNoStore({ error: "Unable to load matches" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const session = await requireSession();
  if (!session) {
    return jsonNoStore({ error: "Unauthorized" }, { status: 401 });
  }

  // Throttle writes per client to limit storage/cost abuse.
  const limit = rateLimit(`matches:${clientIp(req)}`, 60, 60 * 1000);
  if (!limit.allowed) {
    return tooManyRequests(limit.retryAfterSeconds);
  }

  const parsed = await readJsonBody(req);
  if (!parsed.ok) {
    return jsonNoStore({ error: parsed.error }, { status: parsed.status });
  }

  const validation = validateMatchPayload(parsed.data);
  if (!validation.ok) {
    return jsonNoStore({ error: validation.error }, { status: 400 });
  }

  try {
    const record = await createMatchForUser(session.email, validation.match);
    return jsonNoStore(
      {
        matchId: record.matchId,
        match: record.match,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
      },
      { status: 201 }
    );
  } catch (err) {
    console.error("POST /api/matches failed", err);
    return jsonNoStore({ error: "Unable to save match" }, { status: 500 });
  }
}
