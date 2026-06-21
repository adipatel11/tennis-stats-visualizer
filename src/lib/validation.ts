import { MatchRow } from "./types";

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

export const EMAIL_MAX_LENGTH = 254; // RFC 5321 practical maximum
export const PASSWORD_MIN_LENGTH = 8;
// bcrypt only considers the first 72 bytes of input. Rejecting longer secrets
// avoids silent truncation (where two different long passwords would collide).
export const PASSWORD_MAX_BYTES = 72;

// Pragmatic email shape check. Not full RFC 5322, but rejects obvious junk
// before it ever reaches the data store.
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isValidEmail(email: unknown): email is string {
  if (typeof email !== "string") return false;
  const trimmed = email.trim();
  if (trimmed.length === 0 || trimmed.length > EMAIL_MAX_LENGTH) return false;
  return EMAIL_REGEX.test(trimmed);
}

export type CredentialsResult =
  | { ok: true; email: string; password: string }
  | { ok: false; error: string };

/**
 * Validates a login/registration payload. The same rules apply to both: every
 * legitimately registered account already satisfies them, so reusing the
 * validator on login also bounds the work spent on hostile input.
 */
export function validateCredentials(
  email: unknown,
  password: unknown
): CredentialsResult {
  if (typeof email !== "string" || typeof password !== "string") {
    return { ok: false, error: "Email and password are required" };
  }
  if (!isValidEmail(email)) {
    return { ok: false, error: "Enter a valid email address" };
  }
  if (password.length < PASSWORD_MIN_LENGTH) {
    return {
      ok: false,
      error: `Password must be at least ${PASSWORD_MIN_LENGTH} characters`,
    };
  }
  if (Buffer.byteLength(password, "utf8") > PASSWORD_MAX_BYTES) {
    return {
      ok: false,
      error: `Password must be at most ${PASSWORD_MAX_BYTES} characters`,
    };
  }
  return { ok: true, email, password };
}

// ---------------------------------------------------------------------------
// Match payload
// ---------------------------------------------------------------------------

export const STRING_FIELD_MAX = 200;
export const NOTES_MAX = 2000;
export const DATE_MAX = 32;
// Generous upper bound for any single stat. Real tennis stats are far smaller;
// this only exists to reject absurd / abusive values.
export const NUMERIC_MAX = 100_000;

export type MatchValidationResult =
  | { ok: true; match: MatchRow }
  | { ok: false; error: string };

type FieldResult<T> = { ok: true; value: T } | { ok: false; error: string };

function optionalString(
  value: unknown,
  label: string,
  max: number
): FieldResult<string | undefined> {
  if (value === undefined || value === null || value === "") {
    return { ok: true, value: undefined };
  }
  if (typeof value !== "string") {
    return { ok: false, error: `${label} must be text` };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) return { ok: true, value: undefined };
  if (trimmed.length > max) {
    return { ok: false, error: `${label} must be ${max} characters or fewer` };
  }
  return { ok: true, value: trimmed };
}

function boundedNumber(value: unknown, label: string): FieldResult<number> {
  // Treat missing/blank as 0 to match the form's behavior for required counts.
  if (value === undefined || value === null || value === "") {
    return { ok: true, value: 0 };
  }
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(num)) {
    return { ok: false, error: `${label} must be a number` };
  }
  if (num < 0) {
    return { ok: false, error: `${label} cannot be negative` };
  }
  if (num > NUMERIC_MAX) {
    return { ok: false, error: `${label} is out of range` };
  }
  return { ok: true, value: num };
}

function optionalNumber(
  value: unknown,
  label: string
): FieldResult<number | undefined> {
  if (value === undefined || value === null || value === "") {
    return { ok: true, value: undefined };
  }
  const result = boundedNumber(value, label);
  return result.ok ? { ok: true, value: result.value } : result;
}

/**
 * Validates a match payload coming from an untrusted client. Enforces types,
 * non-negativity, sane upper bounds, string lengths, a parseable date, and the
 * logical `won <= total` invariants. Never trusts client-side checks.
 */
export function validateMatchPayload(body: unknown): MatchValidationResult {
  if (typeof body !== "object" || body === null) {
    return { ok: false, error: "Invalid match payload" };
  }
  const p = body as Record<string, unknown>;

  // Date — required and must be parseable.
  if (typeof p.date !== "string" || !p.date.trim()) {
    return { ok: false, error: "Match date is required" };
  }
  const date = p.date.trim();
  if (date.length > DATE_MAX || Number.isNaN(Date.parse(date))) {
    return { ok: false, error: "Match date is invalid" };
  }

  const strings: Array<[keyof MatchRow, unknown, number]> = [
    ["opponent", p.opponent, STRING_FIELD_MAX],
    ["location", p.location, STRING_FIELD_MAX],
    ["surface", p.surface, STRING_FIELD_MAX],
    ["match_format", p.match_format, STRING_FIELD_MAX],
    ["outcome", p.outcome, STRING_FIELD_MAX],
    ["notes", p.notes, NOTES_MAX],
  ];

  const stringValues: Partial<Record<keyof MatchRow, string | undefined>> = {};
  for (const [key, raw, max] of strings) {
    const result = optionalString(raw, String(key), max);
    if (!result.ok) return result;
    stringValues[key] = result.value;
  }

  const requiredNumberKeys: Array<keyof MatchRow> = [
    "first_serves_made",
    "first_serves_attempted",
    "first_serve_points_won",
    "first_serve_points_total",
    "second_serve_points_won",
    "second_serve_points_total",
  ];
  const optionalNumberKeys: Array<keyof MatchRow> = [
    "sets_played",
    "sets_won",
    "games_won",
    "games_lost",
    "aces",
    "double_faults",
    "break_points_won",
    "break_points_total",
    "return_points_won",
    "return_points_total",
    "winners",
    "unforced_errors",
    "net_points_won",
    "net_points_total",
    "avg_rally_length",
  ];

  const numbers: Partial<Record<keyof MatchRow, number | undefined>> = {};
  for (const key of requiredNumberKeys) {
    const result = boundedNumber(p[key as string], String(key));
    if (!result.ok) return result;
    numbers[key] = result.value;
  }
  for (const key of optionalNumberKeys) {
    const result = optionalNumber(p[key as string], String(key));
    if (!result.ok) return result;
    numbers[key] = result.value;
  }

  // Logical invariants: a "won" count can never exceed its "total".
  const invariants: Array<[keyof MatchRow, keyof MatchRow, string]> = [
    ["first_serves_made", "first_serves_attempted", "First serves made cannot exceed attempts"],
    ["first_serve_points_won", "first_serve_points_total", "1st serve points won cannot exceed total"],
    ["second_serve_points_won", "second_serve_points_total", "2nd serve points won cannot exceed total"],
    ["break_points_won", "break_points_total", "Break points won cannot exceed total"],
    ["return_points_won", "return_points_total", "Return points won cannot exceed total"],
    ["net_points_won", "net_points_total", "Net points won cannot exceed total"],
    ["sets_won", "sets_played", "Sets won cannot exceed sets played"],
  ];
  for (const [wonKey, totalKey, message] of invariants) {
    const won = numbers[wonKey];
    const total = numbers[totalKey];
    if (won !== undefined && total !== undefined && won > total) {
      return { ok: false, error: message };
    }
  }

  const match: MatchRow = {
    date,
    opponent: stringValues.opponent,
    location: stringValues.location,
    surface: stringValues.surface,
    match_format: stringValues.match_format,
    outcome: stringValues.outcome,
    notes: stringValues.notes,
    sets_played: numbers.sets_played,
    sets_won: numbers.sets_won,
    games_won: numbers.games_won,
    games_lost: numbers.games_lost,
    first_serves_made: numbers.first_serves_made ?? 0,
    first_serves_attempted: numbers.first_serves_attempted ?? 0,
    aces: numbers.aces,
    double_faults: numbers.double_faults,
    first_serve_points_won: numbers.first_serve_points_won ?? 0,
    first_serve_points_total: numbers.first_serve_points_total ?? 0,
    second_serve_points_won: numbers.second_serve_points_won ?? 0,
    second_serve_points_total: numbers.second_serve_points_total ?? 0,
    break_points_won: numbers.break_points_won,
    break_points_total: numbers.break_points_total,
    return_points_won: numbers.return_points_won,
    return_points_total: numbers.return_points_total,
    winners: numbers.winners,
    unforced_errors: numbers.unforced_errors,
    net_points_won: numbers.net_points_won,
    net_points_total: numbers.net_points_total,
    avg_rally_length: numbers.avg_rally_length,
  };

  return { ok: true, match };
}
