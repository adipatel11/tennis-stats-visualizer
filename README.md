## CourtMetrics

Secure player authentication and stat charting built with Next.js 15, React 19, and Tailwind.

### Features
- Landing page with login/sign-up toggle and security callouts.
- Password hashing with `bcryptjs`; never stores plaintext credentials.
- AWS DynamoDB persistence via the AWS SDK v3 document client.
- Signed, HTTP-only cookie sessions with a 7-day TTL.
- Authenticated dashboard with guided match entry and Recharts visualizations.

### Prerequisites
- Node.js 18+ and npm (ships with the project scaffold).
- AWS account with IAM permissions for DynamoDB.

### Environment Variables
Copy `.env.local.example` to `.env.local` and paste your actual secrets in place of the placeholders:

```
cp .env.local.example .env.local
```

| Variable | Description |
| --- | --- |
| `AWS_REGION` | AWS region where your DynamoDB table lives (e.g. `us-east-1`). |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | Programmatic IAM credentials with DynamoDB permissions. |
| `AWS_DYNAMO_USERS_TABLE` | DynamoDB table for auth users (default `cm-users`). |
| `AWS_DYNAMO_MATCHES_TABLE` | DynamoDB table for match records (default `cm-matches`). |
| `SESSION_SECRET` | 64+ char random string for signing session cookies. |

### DynamoDB Tables
Provision two tables that match the expected schemas:
- **Users table** (`AWS_DYNAMO_USERS_TABLE`)
  - Partition key: `email` (String)
- **Matches table** (`AWS_DYNAMO_MATCHES_TABLE`)
  - Partition key: `userEmail` (String)
  - Sort key: `matchId` (String)

Grant the IAM identity `dynamodb:GetItem`, `dynamodb:PutItem`, and `dynamodb:Query` on both tables (the matches list uses `Query`). Scope the policy to exactly these two table ARNs — do not attach `AmazonDynamoDBFullAccess`.

### Install Dependencies
Install the new runtime dependencies (AWS SDK + bcryptjs):

```bash
npm install
```

### Local Development
```bash
npm run dev
```

Visit `http://localhost:3000` for the landing page and `http://localhost:3000/dashboard` after signing in.

### Testing Authentication
1. Register with an email + password (hashed before storage).
2. DynamoDB will contain records shaped as:
   ```json
   { "email": "player@example.com", "hashedPassword": "...", "createdAt": "ISO8601" }
   ```
3. Subsequent logins verify the hash and set the `cm_session` HTTP-only cookie.
4. Logout from the dashboard to clear the cookie.

### Project Scripts
- `npm run dev` – Next dev server with Turbopack.
- `npm run build` – Production build.
- `npm run lint` – ESLint across the project.

### Notes
- The session token uses HMAC-SHA256 (verified in constant time) and expires after 7 days.
- Match stats are stored per-user in DynamoDB and rehydrated on login.
- Update Tailwind tokens and copy variants in `globals.css` or component-level classes.

### Security
- **Headers:** A strict baseline (CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`) is applied to every response in `next.config.ts`.
- **Auth:** Passwords are bcrypt-hashed (cost 12). Login does a constant-time hash comparison and a dummy hash for unknown accounts to avoid user-enumeration via timing. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
- **Input validation:** All API inputs are validated server-side (email shape, password length, match numeric bounds/invariants, string length caps, body size limit). Client-side checks are convenience only.
- **Rate limiting:** Auth and write endpoints are rate-limited per client IP.

### Production hardening (requires shared infrastructure)
The following are intentionally **not** fully implemented because they require a shared/durable store beyond a single instance:
- **Distributed rate limiting:** `src/lib/rateLimit.ts` is in-process (per instance). For multi-instance or serverless (e.g. Vercel) deployments, back it with Redis/Upstash or DynamoDB-with-TTL for a hard global guarantee.
- **Server-side session revocation:** Sessions are stateless signed tokens, so logout clears the cookie but a captured token stays valid until expiry. To support instant revocation, add a per-user `tokenVersion` (or a session table) and check it in `readSessionToken`.

### AWS Setup Reference
Detailed walkthrough: [`docs/aws-setup.md`](docs/aws-setup.md)
