import { randomUUID } from "crypto";
import { PutCommand, QueryCommand } from "@aws-sdk/lib-dynamodb";
import { getDynamoClient } from "./aws/dynamo";
import { MatchRow } from "./types";
import { sanitize } from "./transform";
import { normalizeEmail } from "./userRepository";

export type MatchRecord = {
  userEmail: string;
  matchId: string;
  match: MatchRow;
  createdAt: string;
  updatedAt: string;
};

function getTableName() {
  const tableName = process.env.AWS_DYNAMO_MATCHES_TABLE;
  if (!tableName) {
    throw new Error("AWS_DYNAMO_MATCHES_TABLE env var is required");
  }
  return tableName;
}

// Hard upper bound on how many matches a single request will load, so a user
// with a very large history cannot cause unbounded reads/memory use.
const MAX_MATCHES = 1000;

export async function listMatchesForUser(email: string, max = MAX_MATCHES) {
  const client = getDynamoClient();
  const tableName = getTableName();
  const normalizedEmail = normalizeEmail(email);

  const items: MatchRecord[] = [];
  let exclusiveStartKey: Record<string, unknown> | undefined;

  // A single Query returns at most 1 MB; page through results so histories
  // larger than one page are not silently truncated.
  do {
    const response = await client.send(
      new QueryCommand({
        TableName: tableName,
        KeyConditionExpression: "userEmail = :userEmail",
        ExpressionAttributeValues: {
          ":userEmail": normalizedEmail,
        },
        ScanIndexForward: true,
        ExclusiveStartKey: exclusiveStartKey,
      })
    );

    if (response.Items) {
      items.push(...(response.Items as MatchRecord[]));
    }
    exclusiveStartKey = response.LastEvaluatedKey as
      | Record<string, unknown>
      | undefined;
  } while (exclusiveStartKey && items.length < max);

  return items.slice(0, max);
}

export async function createMatchForUser(email: string, match: MatchRow) {
  const client = getDynamoClient();
  const tableName = getTableName();
  const normalizedEmail = normalizeEmail(email);

  const sanitized = sanitize([match])[0];
  if (!sanitized) {
    throw new Error("Match payload failed validation");
  }
  const now = new Date().toISOString();
  const record: MatchRecord = {
    userEmail: normalizedEmail,
    matchId: randomUUID(),
    match: sanitized,
    createdAt: now,
    updatedAt: now,
  };

  await client.send(
    new PutCommand({
      TableName: tableName,
      Item: record,
    })
  );

  return record;
}
