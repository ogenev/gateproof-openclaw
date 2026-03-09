import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

import { validateReceiptInvalidationV2, validateReceiptV2 } from "./local-receipt.js";

const require = createRequire(import.meta.url);

const VALID_DECISIONS = new Set(["allow", "ask", "deny"]);
const VALID_UPLOAD_KINDS = new Set(["receipt", "aggregate", "invalidation"]);
const VALID_TRUST_CACHE_KINDS = new Set(["authorize", "rank", "why"]);
const VALID_TRUST_CIRCLES = new Set(["myContacts", "openclawVerified", "custom"]);
const DEFAULT_LIST_LIMIT = 20;

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function normalizeTimestamp(value, fieldName = "timestamp") {
  if (value === undefined || value === null) {
    return Date.now();
  }
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`${fieldName} must be a non-negative integer when set`);
  }
  return value;
}

function normalizePositiveInteger(value, fieldName, fallback) {
  if (value === undefined || value === null) {
    return fallback;
  }
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive integer when set`);
  }
  return value;
}

function normalizeNonNegativeInteger(value, fieldName, fallback) {
  if (value === undefined || value === null) {
    return fallback;
  }
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`${fieldName} must be a non-negative integer when set`);
  }
  return value;
}

function normalizeBoundedInteger(value, fieldName, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${fieldName} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function normalizeOptionalReal(value, fieldName) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(`${fieldName} must be a non-negative number when set`);
  }
  return value;
}

function encodeJson(value) {
  return value === undefined ? null : JSON.stringify(value);
}

function decodeJson(value, fieldName) {
  if (value === undefined || value === null) {
    return null;
  }
  try {
    return JSON.parse(value);
  } catch {
    throw new Error(`${fieldName} contains invalid JSON`);
  }
}

function loadDatabaseSync() {
  try {
    const sqlite = require("node:sqlite");
    if (typeof sqlite.DatabaseSync !== "function") {
      throw new Error("node:sqlite.DatabaseSync is unavailable");
    }
    return sqlite.DatabaseSync;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`node:sqlite is required for local trust store support (${reason})`, {
      cause: error,
    });
  }
}

function initializeSchema(db) {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS receipts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      receipt_id TEXT NOT NULL UNIQUE,
      call_key TEXT NOT NULL,
      session_key TEXT,
      decider TEXT NOT NULL,
      target_key TEXT NOT NULL,
      target_id TEXT,
      target_ref TEXT,
      emitter_id TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      context_tag TEXT NOT NULL,
      capability TEXT,
      task_type TEXT,
      risk_tier TEXT,
      decision TEXT NOT NULL CHECK (decision IN ('allow', 'ask', 'deny')),
      outcome_status TEXT NOT NULL,
      quality_score_i16 INTEGER,
      confidence_i16 INTEGER,
      latency_ms INTEGER,
      cost_usd REAL,
      retries INTEGER,
      content_hash TEXT NOT NULL UNIQUE,
      supersedes_receipt_id TEXT,
      sharing_mode TEXT NOT NULL,
      created_at_u64 INTEGER NOT NULL,
      receipt_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_receipts_target_context_created
    ON receipts(target_key, context_tag, created_at_u64 DESC);

    CREATE INDEX IF NOT EXISTS idx_receipts_supersedes_receipt
    ON receipts(supersedes_receipt_id);

    CREATE TABLE IF NOT EXISTS receipt_invalidations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      invalidation_id TEXT NOT NULL UNIQUE,
      invalidates_receipt_id TEXT NOT NULL UNIQUE,
      emitter_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      content_hash TEXT NOT NULL UNIQUE,
      created_at_u64 INTEGER NOT NULL,
      invalidation_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_receipt_invalidations_receipt
    ON receipt_invalidations(invalidates_receipt_id);

    CREATE TABLE IF NOT EXISTS normalized_signals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      signal_id TEXT NOT NULL UNIQUE,
      receipt_id TEXT NOT NULL,
      signal_kind TEXT NOT NULL,
      emitter_id TEXT,
      target_key TEXT NOT NULL,
      target_id TEXT,
      target_ref TEXT,
      tool_name TEXT NOT NULL,
      context_tag TEXT NOT NULL,
      capability TEXT,
      task_type TEXT,
      risk_tier TEXT,
      decision TEXT NOT NULL CHECK (decision IN ('allow', 'ask', 'deny')),
      outcome_status TEXT NOT NULL,
      signal_score_i16 INTEGER NOT NULL CHECK (signal_score_i16 >= 0 AND signal_score_i16 <= 100),
      confidence_i16 INTEGER NOT NULL CHECK (confidence_i16 >= 0 AND confidence_i16 <= 100),
      polarity_i8 INTEGER NOT NULL CHECK (polarity_i8 >= -1 AND polarity_i8 <= 1),
      observed_at_u64 INTEGER NOT NULL,
      signal_json TEXT NOT NULL,
      UNIQUE(receipt_id, signal_kind)
    );

    CREATE INDEX IF NOT EXISTS idx_normalized_signals_target_context_observed
    ON normalized_signals(target_key, context_tag, observed_at_u64 DESC);

    CREATE TABLE IF NOT EXISTS policy_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id TEXT NOT NULL UNIQUE,
      event_type TEXT NOT NULL,
      emitter_id TEXT NOT NULL,
      target_key TEXT NOT NULL,
      target_id TEXT,
      target_ref TEXT,
      context_tag TEXT NOT NULL,
      capability TEXT,
      task_type TEXT,
      risk_tier TEXT,
      decision TEXT NOT NULL CHECK (decision IN ('allow', 'ask', 'deny')),
      expires_at_u64 INTEGER,
      created_at_u64 INTEGER NOT NULL,
      event_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_policy_events_target_context_created
    ON policy_events(target_key, context_tag, created_at_u64 DESC);

    CREATE TABLE IF NOT EXISTS target_aliases (
      alias_key TEXT PRIMARY KEY,
      canonical_target_key TEXT NOT NULL,
      target_id TEXT,
      target_ref TEXT,
      identity_type TEXT NOT NULL,
      verification_state TEXT,
      display_name TEXT,
      source TEXT NOT NULL,
      link_proof_json TEXT,
      linked_at_u64 INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_target_aliases_canonical
    ON target_aliases(canonical_target_key);

    CREATE TABLE IF NOT EXISTS trusted_emitters (
      principal_id TEXT PRIMARY KEY,
      trust_circle TEXT NOT NULL,
      display_name TEXT,
      metadata_json TEXT,
      source TEXT NOT NULL,
      created_at_u64 INTEGER NOT NULL,
      updated_at_u64 INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_trusted_emitters_circle
    ON trusted_emitters(trust_circle, updated_at_u64 DESC);

    CREATE TABLE IF NOT EXISTS upload_queue (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      queue_id TEXT NOT NULL UNIQUE,
      payload_kind TEXT NOT NULL CHECK (payload_kind IN ('receipt', 'aggregate', 'invalidation')),
      endpoint_path TEXT NOT NULL,
      target_key TEXT,
      context_tag TEXT,
      workspace_id TEXT,
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'in_flight', 'sent', 'failed')),
      attempts INTEGER NOT NULL,
      next_attempt_at_u64 INTEGER NOT NULL,
      last_error TEXT,
      created_at_u64 INTEGER NOT NULL,
      updated_at_u64 INTEGER NOT NULL,
      sent_at_u64 INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_upload_queue_status_next_attempt
    ON upload_queue(status, next_attempt_at_u64 ASC, created_at_u64 ASC);

    CREATE TABLE IF NOT EXISTS trust_cache (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      cache_id TEXT NOT NULL,
      cache_kind TEXT NOT NULL CHECK (cache_kind IN ('authorize', 'rank', 'why')),
      view TEXT NOT NULL,
      target_key TEXT,
      context_tag TEXT,
      decision_id TEXT,
      score_i16 INTEGER,
      confidence_i16 INTEGER,
      sample_size INTEGER,
      unique_emitters INTEGER,
      authorize_decision TEXT,
      created_at_u64 INTEGER NOT NULL,
      cache_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_trust_cache_target_context_kind
    ON trust_cache(cache_kind, target_key, context_tag, created_at_u64 DESC);

    CREATE TABLE IF NOT EXISTS agents (
      principal_id TEXT PRIMARY KEY,
      display_name TEXT,
      agent_card_json TEXT,
      metadata_json TEXT,
      source TEXT NOT NULL,
      first_seen_at_u64 INTEGER NOT NULL,
      last_seen_at_u64 INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_agents_last_seen
    ON agents(last_seen_at_u64 DESC);

    CREATE TABLE IF NOT EXISTS workflow_tickets (
      ticket TEXT PRIMARY KEY,
      ticket_type TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      source TEXT NOT NULL,
      created_at_u64 INTEGER NOT NULL,
      expires_at_u64 INTEGER NOT NULL,
      consumed_at_u64 INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_workflow_tickets_expiry
    ON workflow_tickets(expires_at_u64);

    CREATE INDEX IF NOT EXISTS idx_workflow_tickets_consumed
    ON workflow_tickets(consumed_at_u64);
  `);
}

function ensureUploadQueueSupportsInvalidations(db) {
  const row = db
    .prepare(
      `
        SELECT sql
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'upload_queue'
        LIMIT 1
      `,
    )
    .get();
  if (!row?.sql || String(row.sql).includes("'invalidation'")) {
    return;
  }

  db.exec("ALTER TABLE upload_queue RENAME TO upload_queue_legacy_v2");
  initializeSchema(db);
  db.exec(`
    INSERT INTO upload_queue (
      queue_id,
      payload_kind,
      endpoint_path,
      target_key,
      context_tag,
      workspace_id,
      payload_json,
      status,
      attempts,
      next_attempt_at_u64,
      last_error,
      created_at_u64,
      updated_at_u64,
      sent_at_u64
    )
    SELECT
      queue_id,
      payload_kind,
      endpoint_path,
      target_key,
      context_tag,
      workspace_id,
      payload_json,
      status,
      attempts,
      next_attempt_at_u64,
      last_error,
      created_at_u64,
      updated_at_u64,
      sent_at_u64
    FROM upload_queue_legacy_v2;

    DROP TABLE upload_queue_legacy_v2;
  `);
}

function ensureColumn(db, tableName, columnName, ddlSql) {
  const rows = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (rows.some((row) => row?.name === columnName)) {
    return;
  }
  db.exec(ddlSql);
}

function mapAgentRow(row) {
  if (!row) {
    return undefined;
  }
  return {
    principalId: row.principal_id,
    displayName: row.display_name ?? null,
    agentCard: decodeJson(row.agent_card_json, "agents.agent_card_json"),
    metadata: decodeJson(row.metadata_json, "agents.metadata_json"),
    source: row.source,
    firstSeenAt: Number(row.first_seen_at_u64),
    lastSeenAt: Number(row.last_seen_at_u64),
  };
}

export function openTrustStore(trustStorePath) {
  const resolvedPath = path.resolve(ensureNonEmptyString(trustStorePath, "trustStorePath"));
  fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });

  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(resolvedPath);
  initializeSchema(db);
  ensureUploadQueueSupportsInvalidations(db);
  ensureColumn(db, "receipts", "supersedes_receipt_id", "ALTER TABLE receipts ADD COLUMN supersedes_receipt_id TEXT");

  const upsertAgentStatement = db.prepare(`
    INSERT INTO agents (
      principal_id,
      display_name,
      agent_card_json,
      metadata_json,
      source,
      first_seen_at_u64,
      last_seen_at_u64
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(principal_id) DO UPDATE SET
      display_name = COALESCE(excluded.display_name, agents.display_name),
      agent_card_json = COALESCE(excluded.agent_card_json, agents.agent_card_json),
      metadata_json = COALESCE(excluded.metadata_json, agents.metadata_json),
      source = excluded.source,
      last_seen_at_u64 = excluded.last_seen_at_u64
  `);

  const upsertTargetAliasStatement = db.prepare(`
    INSERT INTO target_aliases (
      alias_key,
      canonical_target_key,
      target_id,
      target_ref,
      identity_type,
      verification_state,
      display_name,
      source,
      link_proof_json,
      linked_at_u64
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(alias_key) DO UPDATE SET
      canonical_target_key = excluded.canonical_target_key,
      target_id = COALESCE(excluded.target_id, target_aliases.target_id),
      target_ref = COALESCE(excluded.target_ref, target_aliases.target_ref),
      identity_type = excluded.identity_type,
      verification_state = COALESCE(excluded.verification_state, target_aliases.verification_state),
      display_name = COALESCE(excluded.display_name, target_aliases.display_name),
      source = excluded.source,
      link_proof_json = COALESCE(excluded.link_proof_json, target_aliases.link_proof_json),
      linked_at_u64 = excluded.linked_at_u64
  `);

  const resolveTargetAliasStatement = db.prepare(`
    SELECT
      alias_key,
      canonical_target_key,
      target_id,
      target_ref,
      identity_type,
      verification_state,
      display_name,
      source,
      link_proof_json,
      linked_at_u64
    FROM target_aliases
    WHERE alias_key = ?
    LIMIT 1
  `);

  const insertReceiptStatement = db.prepare(`
    INSERT OR IGNORE INTO receipts (
      receipt_id,
      call_key,
      session_key,
      decider,
      target_key,
      target_id,
      target_ref,
      emitter_id,
      tool_name,
      context_tag,
      capability,
      task_type,
      risk_tier,
      decision,
      outcome_status,
      quality_score_i16,
      confidence_i16,
      latency_ms,
      cost_usd,
      retries,
      content_hash,
      supersedes_receipt_id,
      sharing_mode,
      created_at_u64,
      receipt_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertReceiptInvalidationStatement = db.prepare(`
    INSERT OR IGNORE INTO receipt_invalidations (
      invalidation_id,
      invalidates_receipt_id,
      emitter_id,
      reason,
      content_hash,
      created_at_u64,
      invalidation_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  const insertNormalizedSignalStatement = db.prepare(`
    INSERT OR IGNORE INTO normalized_signals (
      signal_id,
      receipt_id,
      signal_kind,
      emitter_id,
      target_key,
      target_id,
      target_ref,
      tool_name,
      context_tag,
      capability,
      task_type,
      risk_tier,
      decision,
      outcome_status,
      signal_score_i16,
      confidence_i16,
      polarity_i8,
      observed_at_u64,
      signal_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertPolicyEventStatement = db.prepare(`
    INSERT OR IGNORE INTO policy_events (
      event_id,
      event_type,
      emitter_id,
      target_key,
      target_id,
      target_ref,
      context_tag,
      capability,
      task_type,
      risk_tier,
      decision,
      expires_at_u64,
      created_at_u64,
      event_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const selectReceiptByIdStatement = db.prepare(`
    SELECT
      receipt_id,
      call_key,
      session_key,
      decider,
      target_key,
      target_id,
      target_ref,
      emitter_id,
      tool_name,
      context_tag,
      capability,
      task_type,
      risk_tier,
      decision,
      outcome_status,
      quality_score_i16,
      confidence_i16,
      latency_ms,
      cost_usd,
      retries,
      content_hash,
      supersedes_receipt_id,
      sharing_mode,
      created_at_u64,
      receipt_json
    FROM receipts
    WHERE receipt_id = ?
    LIMIT 1
  `);

  const selectLatestReceiptStatement = db.prepare(`
    SELECT
      receipts.receipt_id,
      receipts.call_key,
      receipts.session_key,
      receipts.decider,
      receipts.target_key,
      receipts.target_id,
      receipts.target_ref,
      receipts.emitter_id,
      receipts.tool_name,
      receipts.context_tag,
      receipts.capability,
      receipts.task_type,
      receipts.risk_tier,
      receipts.decision,
      receipts.outcome_status,
      receipts.quality_score_i16,
      receipts.confidence_i16,
      receipts.latency_ms,
      receipts.cost_usd,
      receipts.retries,
      receipts.content_hash,
      receipts.supersedes_receipt_id,
      receipts.sharing_mode,
      receipts.created_at_u64,
      receipts.receipt_json
    FROM receipts
    LEFT JOIN receipt_invalidations invalidations
      ON invalidations.invalidates_receipt_id = receipts.receipt_id
    LEFT JOIN receipts superseders
      ON superseders.supersedes_receipt_id = receipts.receipt_id
    WHERE receipts.target_key = ?
      AND receipts.context_tag = ?
      AND invalidations.invalidates_receipt_id IS NULL
      AND superseders.receipt_id IS NULL
    ORDER BY receipts.created_at_u64 DESC
    LIMIT 1
  `);

  const selectReceiptInvalidationByReceiptIdStatement = db.prepare(`
    SELECT
      invalidation_id,
      invalidates_receipt_id,
      emitter_id,
      reason,
      content_hash,
      created_at_u64,
      invalidation_json
    FROM receipt_invalidations
    WHERE invalidates_receipt_id = ?
    LIMIT 1
  `);

  const selectReceiptSupersederByReceiptIdStatement = db.prepare(`
    SELECT
      receipt_id,
      call_key,
      session_key,
      decider,
      target_key,
      target_id,
      target_ref,
      emitter_id,
      tool_name,
      context_tag,
      capability,
      task_type,
      risk_tier,
      decision,
      outcome_status,
      quality_score_i16,
      confidence_i16,
      latency_ms,
      cost_usd,
      retries,
      content_hash,
      supersedes_receipt_id,
      sharing_mode,
      created_at_u64,
      receipt_json
    FROM receipts
    WHERE supersedes_receipt_id = ?
    ORDER BY created_at_u64 DESC
    LIMIT 1
  `);

  const selectTargetAliasesByCanonicalStatement = db.prepare(`
    SELECT
      alias_key,
      canonical_target_key,
      target_id,
      target_ref,
      identity_type,
      verification_state,
      display_name,
      source,
      link_proof_json,
      linked_at_u64
    FROM target_aliases
    WHERE canonical_target_key = ?
    ORDER BY linked_at_u64 DESC, alias_key ASC
    LIMIT ?
  `);

  const selectNormalizedSignalsByTargetContextStatement = db.prepare(`
    SELECT
      normalized_signals.signal_id,
      normalized_signals.receipt_id,
      normalized_signals.signal_kind,
      normalized_signals.emitter_id,
      normalized_signals.target_key,
      normalized_signals.target_id,
      normalized_signals.target_ref,
      normalized_signals.tool_name,
      normalized_signals.context_tag,
      normalized_signals.capability,
      normalized_signals.task_type,
      normalized_signals.risk_tier,
      normalized_signals.decision,
      normalized_signals.outcome_status,
      normalized_signals.signal_score_i16,
      normalized_signals.confidence_i16,
      normalized_signals.polarity_i8,
      normalized_signals.observed_at_u64,
      normalized_signals.signal_json
    FROM normalized_signals
    LEFT JOIN receipts source_receipts
      ON source_receipts.receipt_id = normalized_signals.receipt_id
    LEFT JOIN receipt_invalidations invalidations
      ON invalidations.invalidates_receipt_id = normalized_signals.receipt_id
    LEFT JOIN receipts superseders
      ON superseders.supersedes_receipt_id = normalized_signals.receipt_id
    WHERE normalized_signals.target_key = ?
      AND normalized_signals.context_tag = ?
      AND (
        normalized_signals.signal_kind != 'execution_outcome'
        OR (
          source_receipts.receipt_id IS NOT NULL
          AND invalidations.invalidates_receipt_id IS NULL
          AND superseders.receipt_id IS NULL
        )
      )
    ORDER BY normalized_signals.observed_at_u64 DESC, normalized_signals.signal_id ASC
    LIMIT ?
  `);

  const selectNormalizedSignalsByTargetStatement = db.prepare(`
    SELECT
      normalized_signals.signal_id,
      normalized_signals.receipt_id,
      normalized_signals.signal_kind,
      normalized_signals.emitter_id,
      normalized_signals.target_key,
      normalized_signals.target_id,
      normalized_signals.target_ref,
      normalized_signals.tool_name,
      normalized_signals.context_tag,
      normalized_signals.capability,
      normalized_signals.task_type,
      normalized_signals.risk_tier,
      normalized_signals.decision,
      normalized_signals.outcome_status,
      normalized_signals.signal_score_i16,
      normalized_signals.confidence_i16,
      normalized_signals.polarity_i8,
      normalized_signals.observed_at_u64,
      normalized_signals.signal_json
    FROM normalized_signals
    LEFT JOIN receipts source_receipts
      ON source_receipts.receipt_id = normalized_signals.receipt_id
    LEFT JOIN receipt_invalidations invalidations
      ON invalidations.invalidates_receipt_id = normalized_signals.receipt_id
    LEFT JOIN receipts superseders
      ON superseders.supersedes_receipt_id = normalized_signals.receipt_id
    WHERE normalized_signals.target_key = ?
      AND (
        normalized_signals.signal_kind != 'execution_outcome'
        OR (
          source_receipts.receipt_id IS NOT NULL
          AND invalidations.invalidates_receipt_id IS NULL
          AND superseders.receipt_id IS NULL
        )
      )
    ORDER BY normalized_signals.observed_at_u64 DESC, normalized_signals.signal_id ASC
    LIMIT ?
  `);

  const upsertTrustedEmitterStatement = db.prepare(`
    INSERT INTO trusted_emitters (
      principal_id,
      trust_circle,
      display_name,
      metadata_json,
      source,
      created_at_u64,
      updated_at_u64
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(principal_id) DO UPDATE SET
      trust_circle = excluded.trust_circle,
      display_name = COALESCE(excluded.display_name, trusted_emitters.display_name),
      metadata_json = COALESCE(excluded.metadata_json, trusted_emitters.metadata_json),
      source = excluded.source,
      updated_at_u64 = excluded.updated_at_u64
  `);

  const deleteTrustedEmitterStatement = db.prepare(`
    DELETE FROM trusted_emitters
    WHERE principal_id = ?
  `);

  const listTrustedEmittersByCircleStatement = db.prepare(`
    SELECT
      principal_id,
      trust_circle,
      display_name,
      metadata_json,
      source,
      created_at_u64,
      updated_at_u64
    FROM trusted_emitters
    WHERE trust_circle = ?
    ORDER BY updated_at_u64 DESC, principal_id ASC
    LIMIT ?
  `);

  const insertWorkflowTicketStatement = db.prepare(`
    INSERT INTO workflow_tickets (
      ticket,
      ticket_type,
      payload_json,
      source,
      created_at_u64,
      expires_at_u64,
      consumed_at_u64
    ) VALUES (?, ?, ?, ?, ?, ?, NULL)
  `);

  const selectWorkflowTicketStatement = db.prepare(`
    SELECT
      ticket,
      ticket_type,
      payload_json,
      source,
      created_at_u64,
      expires_at_u64,
      consumed_at_u64
    FROM workflow_tickets
    WHERE ticket = ?
    LIMIT 1
  `);

  const consumeWorkflowTicketStatement = db.prepare(`
    UPDATE workflow_tickets
    SET consumed_at_u64 = ?
    WHERE ticket = ?
      AND consumed_at_u64 IS NULL
  `);

  const deleteExpiredWorkflowTicketsStatement = db.prepare(`
    DELETE FROM workflow_tickets
    WHERE expires_at_u64 <= ?
      AND consumed_at_u64 IS NULL
  `);

  const insertUploadQueueStatement = db.prepare(`
    INSERT INTO upload_queue (
      queue_id,
      payload_kind,
      endpoint_path,
      target_key,
      context_tag,
      workspace_id,
      payload_json,
      status,
      attempts,
      next_attempt_at_u64,
      last_error,
      created_at_u64,
      updated_at_u64,
      sent_at_u64
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const selectPendingUploadsStatement = db.prepare(`
    SELECT
      queue_id,
      payload_kind,
      endpoint_path,
      target_key,
      context_tag,
      workspace_id,
      payload_json,
      status,
      attempts,
      next_attempt_at_u64,
      last_error,
      created_at_u64,
      updated_at_u64,
      sent_at_u64
    FROM upload_queue
    WHERE status IN ('pending', 'failed')
      AND next_attempt_at_u64 <= ?
    ORDER BY created_at_u64 ASC
    LIMIT ?
  `);

  const updateUploadInFlightStatement = db.prepare(`
    UPDATE upload_queue
    SET status = 'in_flight',
        attempts = attempts + 1,
        updated_at_u64 = ?
    WHERE queue_id = ?
      AND status IN ('pending', 'failed')
  `);

  const updateUploadSentStatement = db.prepare(`
    UPDATE upload_queue
    SET status = 'sent',
        last_error = NULL,
        updated_at_u64 = ?,
        sent_at_u64 = ?
    WHERE queue_id = ?
  `);

  const updateUploadFailedStatement = db.prepare(`
    UPDATE upload_queue
    SET status = 'failed',
        last_error = ?,
        next_attempt_at_u64 = ?,
        updated_at_u64 = ?
    WHERE queue_id = ?
  `);

  const selectUploadsStatement = db.prepare(`
    SELECT
      queue_id,
      payload_kind,
      endpoint_path,
      target_key,
      context_tag,
      workspace_id,
      payload_json,
      status,
      attempts,
      next_attempt_at_u64,
      last_error,
      created_at_u64,
      updated_at_u64,
      sent_at_u64
    FROM upload_queue
    ORDER BY created_at_u64 DESC
    LIMIT ?
  `);

  const deletePendingReceiptUploadsByReceiptIdStatement = db.prepare(`
    DELETE FROM upload_queue
    WHERE payload_kind = 'receipt'
      AND status IN ('pending', 'failed')
      AND payload_json LIKE ?
  `);

  const deletePendingInvalidationUploadsByReceiptIdStatement = db.prepare(`
    DELETE FROM upload_queue
    WHERE payload_kind = 'invalidation'
      AND status IN ('pending', 'failed')
      AND payload_json LIKE ?
  `);

  const deletePendingAggregateUploadsByTargetContextStatement = db.prepare(`
    DELETE FROM upload_queue
    WHERE payload_kind = 'aggregate'
      AND status IN ('pending', 'failed')
      AND target_key = ?
      AND context_tag = ?
  `);

  const updateReceiptsTargetKeyStatement = db.prepare(`
    UPDATE receipts
    SET target_key = ?,
        target_id = COALESCE(?, target_id),
        target_ref = COALESCE(?, target_ref)
    WHERE target_key = ?
  `);

  const updateSignalsTargetKeyStatement = db.prepare(`
    UPDATE normalized_signals
    SET target_key = ?,
        target_id = COALESCE(?, target_id),
        target_ref = COALESCE(?, target_ref)
    WHERE target_key = ?
  `);

  const updatePolicyEventsTargetKeyStatement = db.prepare(`
    UPDATE policy_events
    SET target_key = ?,
        target_id = COALESCE(?, target_id),
        target_ref = COALESCE(?, target_ref)
    WHERE target_key = ?
  `);

  const updateUploadsTargetKeyStatement = db.prepare(`
    UPDATE upload_queue
    SET target_key = ?
    WHERE target_key = ?
  `);

  const updateTrustCacheTargetKeyStatement = db.prepare(`
    UPDATE trust_cache
    SET target_key = ?
    WHERE target_key = ?
  `);

  const insertTrustCacheStatement = db.prepare(`
    INSERT INTO trust_cache (
      cache_id,
      cache_kind,
      view,
      target_key,
      context_tag,
      decision_id,
      score_i16,
      confidence_i16,
      sample_size,
      unique_emitters,
      authorize_decision,
      created_at_u64,
      cache_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const selectLatestTrustCacheStatement = db.prepare(`
    SELECT
      cache_id,
      cache_kind,
      view,
      target_key,
      context_tag,
      decision_id,
      score_i16,
      confidence_i16,
      sample_size,
      unique_emitters,
      authorize_decision,
      created_at_u64,
      cache_json
    FROM trust_cache
    WHERE cache_kind = ?
      AND view = ?
      AND target_key = ?
      AND context_tag = ?
    ORDER BY created_at_u64 DESC
    LIMIT 1
  `);

  const selectAgentsStatement = db.prepare(`
    SELECT
      principal_id,
      display_name,
      agent_card_json,
      metadata_json,
      source,
      first_seen_at_u64,
      last_seen_at_u64
    FROM agents
    WHERE agent_card_json IS NOT NULL
    ORDER BY last_seen_at_u64 DESC, principal_id ASC
    LIMIT ?
  `);

  const selectAgentByPrincipalStatement = db.prepare(`
    SELECT
      principal_id,
      display_name,
      agent_card_json,
      metadata_json,
      source,
      first_seen_at_u64,
      last_seen_at_u64
    FROM agents
    WHERE principal_id = ?
    LIMIT 1
  `);

  const deleteSignalsBeforeStatement = db.prepare(`
    DELETE FROM normalized_signals
    WHERE observed_at_u64 <= ?
  `);

  const deletePolicyEventsBeforeStatement = db.prepare(`
    DELETE FROM policy_events
    WHERE created_at_u64 <= ?
  `);

  const deleteReceiptInvalidationsBeforeStatement = db.prepare(`
    DELETE FROM receipt_invalidations
    WHERE created_at_u64 <= ?
  `);

  const deleteReceiptsBeforeStatement = db.prepare(`
    DELETE FROM receipts
    WHERE created_at_u64 <= ?
  `);

  const deleteUploadsBeforeStatement = db.prepare(`
    DELETE FROM upload_queue
    WHERE updated_at_u64 <= ?
  `);

  const deleteTrustCacheBeforeStatement = db.prepare(`
    DELETE FROM trust_cache
    WHERE created_at_u64 <= ?
  `);

  function mapReceiptRow(row) {
    if (!row) {
      return undefined;
    }
    return {
      receiptId: row.receipt_id,
      callKey: row.call_key,
      sessionKey: row.session_key ?? null,
      decider: row.decider,
      targetKey: row.target_key,
      targetId: row.target_id ?? null,
      targetRef: row.target_ref ?? null,
      emitterId: row.emitter_id,
      toolName: row.tool_name,
      contextTag: row.context_tag,
      capability: row.capability ?? null,
      taskType: row.task_type ?? null,
      riskTier: row.risk_tier ?? null,
      decision: row.decision,
      outcomeStatus: row.outcome_status,
      qualityScore:
        row.quality_score_i16 === null || row.quality_score_i16 === undefined
          ? null
          : Number(row.quality_score_i16),
      confidence:
        row.confidence_i16 === null || row.confidence_i16 === undefined
          ? null
          : Number(row.confidence_i16),
      latencyMs:
        row.latency_ms === null || row.latency_ms === undefined ? null : Number(row.latency_ms),
      costUsd:
        row.cost_usd === null || row.cost_usd === undefined ? null : Number(row.cost_usd),
      retries: row.retries === null || row.retries === undefined ? null : Number(row.retries),
      contentHash: row.content_hash,
      supersedesReceiptId: row.supersedes_receipt_id ?? null,
      sharingMode: row.sharing_mode,
      createdAt: Number(row.created_at_u64),
      receipt: decodeJson(row.receipt_json, "receipts.receipt_json"),
    };
  }

  function mapReceiptInvalidationRow(row) {
    if (!row) {
      return undefined;
    }
    return {
      invalidationId: row.invalidation_id,
      invalidatesReceiptId: row.invalidates_receipt_id,
      emitterId: row.emitter_id,
      reason: row.reason,
      contentHash: row.content_hash,
      createdAt: Number(row.created_at_u64),
      invalidation: decodeJson(row.invalidation_json, "receipt_invalidations.invalidation_json"),
    };
  }

  return {
    path: resolvedPath,
    upsertAgent(agent) {
      const row = agent ?? {};
      const timestamp = normalizeTimestamp(row.seenAt);
      upsertAgentStatement.run(
        ensureNonEmptyString(row.principalId, "agent.principalId"),
        typeof row.displayName === "string" && row.displayName.trim().length > 0
          ? row.displayName.trim()
          : null,
        encodeJson(row.agentCard),
        encodeJson(row.metadata),
        ensureNonEmptyString(row.source ?? "runtime", "agent.source"),
        timestamp,
        timestamp,
      );
    },
    getAgent(query) {
      const input = query ?? {};
      const row = selectAgentByPrincipalStatement.get(
        ensureNonEmptyString(input.principalId, "query.principalId"),
      );
      return mapAgentRow(row);
    },
    listAgents(query) {
      const input = query ?? {};
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      return selectAgentsStatement.all(limit).map((row) => mapAgentRow(row));
    },
    upsertTargetAlias(alias) {
      const row = alias ?? {};
      upsertTargetAliasStatement.run(
        ensureNonEmptyString(row.aliasKey, "alias.aliasKey"),
        ensureNonEmptyString(row.canonicalTargetKey, "alias.canonicalTargetKey"),
        typeof row.targetId === "string" && row.targetId.trim().length > 0 ? row.targetId.trim() : null,
        typeof row.targetRef === "string" && row.targetRef.trim().length > 0 ? row.targetRef.trim() : null,
        ensureNonEmptyString(row.identityType, "alias.identityType"),
        typeof row.verificationState === "string" && row.verificationState.trim().length > 0
          ? row.verificationState.trim()
          : null,
        typeof row.displayName === "string" && row.displayName.trim().length > 0
          ? row.displayName.trim()
          : null,
        ensureNonEmptyString(row.source ?? "runtime", "alias.source"),
        encodeJson(row.linkProof),
        normalizeTimestamp(row.linkedAt, "alias.linkedAt"),
      );
    },
    resolveTargetAlias(query) {
      const input = query ?? {};
      const row = resolveTargetAliasStatement.get(
        ensureNonEmptyString(input.aliasKey, "query.aliasKey"),
      );
      if (!row) {
        return undefined;
      }
      return {
        aliasKey: row.alias_key,
        canonicalTargetKey: row.canonical_target_key,
        targetId: row.target_id ?? null,
        targetRef: row.target_ref ?? null,
        identityType: row.identity_type,
        verificationState: row.verification_state ?? null,
        displayName: row.display_name ?? null,
        source: row.source,
        linkProof: decodeJson(row.link_proof_json, "target_aliases.link_proof_json"),
        linkedAt: Number(row.linked_at_u64),
      };
    },
    listTargetAliases(query) {
      const input = query ?? {};
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      return selectTargetAliasesByCanonicalStatement
        .all(ensureNonEmptyString(input.canonicalTargetKey, "query.canonicalTargetKey"), limit)
        .map((row) => ({
          aliasKey: row.alias_key,
          canonicalTargetKey: row.canonical_target_key,
          targetId: row.target_id ?? null,
          targetRef: row.target_ref ?? null,
          identityType: row.identity_type,
          verificationState: row.verification_state ?? null,
          displayName: row.display_name ?? null,
          source: row.source,
          linkProof: decodeJson(row.link_proof_json, "target_aliases.link_proof_json"),
          linkedAt: Number(row.linked_at_u64),
        }));
    },
    insertReceipt(receipt) {
      const row = receipt ?? {};
      const decision = ensureNonEmptyString(row.decision, "receipt.decision").toLowerCase();
      if (!VALID_DECISIONS.has(decision)) {
        throw new Error("receipt.decision must be one of: allow, ask, deny");
      }
      const signal = row.signal ?? null;
      const receiptJson = row.receipt ?? null;
      if (receiptJson !== null) {
        validateReceiptV2(receiptJson);
      }

      insertReceiptStatement.run(
        ensureNonEmptyString(row.receiptId ?? receiptJson?.receiptId, "receipt.receiptId"),
        ensureNonEmptyString(row.callKey, "receipt.callKey"),
        typeof row.sessionKey === "string" && row.sessionKey.trim().length > 0 ? row.sessionKey.trim() : null,
        ensureNonEmptyString(row.decider, "receipt.decider"),
        ensureNonEmptyString(row.targetKey, "receipt.targetKey"),
        typeof row.targetId === "string" && row.targetId.trim().length > 0 ? row.targetId.trim() : null,
        typeof row.targetRef === "string" && row.targetRef.trim().length > 0 ? row.targetRef.trim() : null,
        ensureNonEmptyString(row.emitterId ?? receiptJson?.emitter?.emitterId, "receipt.emitterId"),
        ensureNonEmptyString(row.toolName, "receipt.toolName"),
        ensureNonEmptyString(row.contextTag, "receipt.contextTag"),
        typeof row.capability === "string" && row.capability.trim().length > 0 ? row.capability.trim() : null,
        typeof row.taskType === "string" && row.taskType.trim().length > 0 ? row.taskType.trim() : null,
        typeof row.riskTier === "string" && row.riskTier.trim().length > 0 ? row.riskTier.trim() : null,
        decision,
        ensureNonEmptyString(row.outcomeStatus ?? receiptJson?.outcome?.status, "receipt.outcomeStatus"),
        row.qualityScore === undefined || row.qualityScore === null
          ? null
          : normalizeBoundedInteger(row.qualityScore, "receipt.qualityScore", 0, 100),
        row.confidence === undefined || row.confidence === null
          ? null
          : normalizeBoundedInteger(row.confidence, "receipt.confidence", 0, 100),
        row.latencyMs === undefined || row.latencyMs === null
          ? null
          : normalizeNonNegativeInteger(row.latencyMs, "receipt.latencyMs", undefined),
        normalizeOptionalReal(row.costUsd, "receipt.costUsd"),
        row.retries === undefined || row.retries === null
          ? null
          : normalizeNonNegativeInteger(row.retries, "receipt.retries", undefined),
        ensureNonEmptyString(row.contentHash, "receipt.contentHash"),
        typeof row.supersedesReceiptId === "string" && row.supersedesReceiptId.trim().length > 0
          ? row.supersedesReceiptId.trim()
          : typeof receiptJson?.supersedesReceiptId === "string" && receiptJson.supersedesReceiptId.trim().length > 0
            ? receiptJson.supersedesReceiptId.trim()
            : null,
        ensureNonEmptyString(row.sharingMode ?? receiptJson?.sharing?.mode ?? "local_only", "receipt.sharingMode"),
        normalizeTimestamp(row.createdAt, "receipt.createdAt"),
        JSON.stringify(receiptJson),
      );

      if (!signal) {
        return;
      }

      insertNormalizedSignalStatement.run(
        ensureNonEmptyString(signal.signalId, "signal.signalId"),
        ensureNonEmptyString(row.receiptId ?? receiptJson?.receiptId, "signal.receiptId"),
        ensureNonEmptyString(signal.signalKind, "signal.signalKind"),
        typeof signal.emitterId === "string" && signal.emitterId.trim().length > 0 ? signal.emitterId.trim() : null,
        ensureNonEmptyString(signal.targetKey, "signal.targetKey"),
        typeof signal.targetId === "string" && signal.targetId.trim().length > 0 ? signal.targetId.trim() : null,
        typeof signal.targetRef === "string" && signal.targetRef.trim().length > 0 ? signal.targetRef.trim() : null,
        ensureNonEmptyString(signal.toolName, "signal.toolName"),
        ensureNonEmptyString(signal.contextTag, "signal.contextTag"),
        typeof signal.capability === "string" && signal.capability.trim().length > 0 ? signal.capability.trim() : null,
        typeof signal.taskType === "string" && signal.taskType.trim().length > 0 ? signal.taskType.trim() : null,
        typeof signal.riskTier === "string" && signal.riskTier.trim().length > 0 ? signal.riskTier.trim() : null,
        ensureNonEmptyString(signal.decision, "signal.decision"),
        ensureNonEmptyString(signal.outcomeStatus, "signal.outcomeStatus"),
        normalizeBoundedInteger(signal.signalScore, "signal.signalScore", 0, 100),
        normalizeBoundedInteger(signal.confidence, "signal.confidence", 0, 100),
        normalizeBoundedInteger(signal.polarity, "signal.polarity", -1, 1),
        normalizeTimestamp(Date.parse(ensureNonEmptyString(signal.observedAt, "signal.observedAt")), "signal.observedAt"),
        JSON.stringify(signal),
      );
    },
    insertSignal(entry) {
      const row = entry ?? {};
      const signal = row.signal ?? null;
      if (!signal) {
        throw new Error("insertSignal requires entry.signal");
      }
      insertNormalizedSignalStatement.run(
        ensureNonEmptyString(signal.signalId, "signal.signalId"),
        ensureNonEmptyString(row.receiptId ?? row.sourceId ?? signal.sourceReceiptId ?? signal.signalId, "signal.receiptId"),
        ensureNonEmptyString(signal.signalKind, "signal.signalKind"),
        typeof signal.emitterId === "string" && signal.emitterId.trim().length > 0 ? signal.emitterId.trim() : null,
        ensureNonEmptyString(signal.targetKey, "signal.targetKey"),
        typeof signal.targetId === "string" && signal.targetId.trim().length > 0 ? signal.targetId.trim() : null,
        typeof signal.targetRef === "string" && signal.targetRef.trim().length > 0 ? signal.targetRef.trim() : null,
        ensureNonEmptyString(signal.toolName ?? "gateproof", "signal.toolName"),
        ensureNonEmptyString(signal.contextTag, "signal.contextTag"),
        typeof signal.capability === "string" && signal.capability.trim().length > 0 ? signal.capability.trim() : null,
        typeof signal.taskType === "string" && signal.taskType.trim().length > 0 ? signal.taskType.trim() : null,
        typeof signal.riskTier === "string" && signal.riskTier.trim().length > 0 ? signal.riskTier.trim() : null,
        ensureNonEmptyString(signal.decision, "signal.decision"),
        ensureNonEmptyString(signal.outcomeStatus, "signal.outcomeStatus"),
        normalizeBoundedInteger(signal.signalScore, "signal.signalScore", 0, 100),
        normalizeBoundedInteger(signal.confidence, "signal.confidence", 0, 100),
        normalizeBoundedInteger(signal.polarity, "signal.polarity", -1, 1),
        normalizeTimestamp(Date.parse(ensureNonEmptyString(signal.observedAt, "signal.observedAt")), "signal.observedAt"),
        JSON.stringify(signal),
      );
    },
    getReceipt(query) {
      const input = query ?? {};
      const row = selectReceiptByIdStatement.get(
        ensureNonEmptyString(input.receiptId, "query.receiptId"),
      );
      return mapReceiptRow(row);
    },
    insertReceiptInvalidation(entry) {
      const row = entry ?? {};
      const invalidationJson = row.invalidation ?? null;
      if (invalidationJson !== null) {
        validateReceiptInvalidationV2(invalidationJson);
      }
      insertReceiptInvalidationStatement.run(
        ensureNonEmptyString(row.invalidationId ?? invalidationJson?.invalidationId, "invalidation.invalidationId"),
        ensureNonEmptyString(
          row.invalidatesReceiptId ?? invalidationJson?.invalidatesReceiptId,
          "invalidation.invalidatesReceiptId",
        ),
        ensureNonEmptyString(row.emitterId ?? invalidationJson?.emitter?.emitterId, "invalidation.emitterId"),
        ensureNonEmptyString(row.reason ?? invalidationJson?.reason, "invalidation.reason"),
        ensureNonEmptyString(row.contentHash, "invalidation.contentHash"),
        normalizeTimestamp(row.createdAt, "invalidation.createdAt"),
        JSON.stringify(invalidationJson),
      );
    },
    getReceiptInvalidation(query) {
      const input = query ?? {};
      const row = selectReceiptInvalidationByReceiptIdStatement.get(
        ensureNonEmptyString(input.receiptId, "query.receiptId"),
      );
      return mapReceiptInvalidationRow(row);
    },
    getReceiptSuperseder(query) {
      const input = query ?? {};
      const row = selectReceiptSupersederByReceiptIdStatement.get(
        ensureNonEmptyString(input.receiptId, "query.receiptId"),
      );
      return mapReceiptRow(row);
    },
    getLatestReceipt(query) {
      const input = query ?? {};
      const row = selectLatestReceiptStatement.get(
        ensureNonEmptyString(input.targetKey, "query.targetKey"),
        ensureNonEmptyString(input.contextTag, "query.contextTag"),
      );
      return mapReceiptRow(row);
    },
    listNormalizedSignals(query) {
      const input = query ?? {};
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      const targetKey = ensureNonEmptyString(input.targetKey, "query.targetKey");
      const rows =
        input.contextTag === undefined || input.contextTag === null
          ? selectNormalizedSignalsByTargetStatement.all(targetKey, limit)
          : selectNormalizedSignalsByTargetContextStatement.all(
              targetKey,
              ensureNonEmptyString(input.contextTag, "query.contextTag"),
              limit,
            );
      return rows.map((row) => ({
        signalId: row.signal_id,
        receiptId: row.receipt_id,
        signalKind: row.signal_kind,
        emitterId: row.emitter_id ?? null,
        targetKey: row.target_key,
        targetId: row.target_id ?? null,
        targetRef: row.target_ref ?? null,
        toolName: row.tool_name,
        contextTag: row.context_tag,
        capability: row.capability ?? null,
        taskType: row.task_type ?? null,
        riskTier: row.risk_tier ?? null,
        decision: row.decision,
        outcomeStatus: row.outcome_status,
        signalScore: Number(row.signal_score_i16),
        confidence: Number(row.confidence_i16),
        polarity: Number(row.polarity_i8),
        observedAt: Number(row.observed_at_u64),
        signal: decodeJson(row.signal_json, "normalized_signals.signal_json"),
      }));
    },
    insertPolicyEvent(entry) {
      const row = entry ?? {};
      insertPolicyEventStatement.run(
        ensureNonEmptyString(row.eventId, "event.eventId"),
        ensureNonEmptyString(row.eventType, "event.eventType"),
        ensureNonEmptyString(row.emitterId, "event.emitterId"),
        ensureNonEmptyString(row.targetKey, "event.targetKey"),
        typeof row.targetId === "string" && row.targetId.trim().length > 0 ? row.targetId.trim() : null,
        typeof row.targetRef === "string" && row.targetRef.trim().length > 0 ? row.targetRef.trim() : null,
        ensureNonEmptyString(row.contextTag, "event.contextTag"),
        typeof row.capability === "string" && row.capability.trim().length > 0 ? row.capability.trim() : null,
        typeof row.taskType === "string" && row.taskType.trim().length > 0 ? row.taskType.trim() : null,
        typeof row.riskTier === "string" && row.riskTier.trim().length > 0 ? row.riskTier.trim() : null,
        ensureNonEmptyString(row.decision, "event.decision"),
        row.expiresAt === undefined || row.expiresAt === null
          ? null
          : normalizeTimestamp(row.expiresAt, "event.expiresAt"),
        normalizeTimestamp(row.createdAt, "event.createdAt"),
        JSON.stringify(row.event ?? null),
      );
    },
    upsertTrustedEmitter(entry) {
      const row = entry ?? {};
      const trustCircle = ensureNonEmptyString(row.trustCircle, "entry.trustCircle");
      if (!VALID_TRUST_CIRCLES.has(trustCircle)) {
        throw new Error(
          `entry.trustCircle must be one of: ${Array.from(VALID_TRUST_CIRCLES.values()).join(", ")}`,
        );
      }
      const updatedAt = normalizeTimestamp(row.updatedAt, "entry.updatedAt");
      upsertTrustedEmitterStatement.run(
        ensureNonEmptyString(row.principalId, "entry.principalId"),
        trustCircle,
        typeof row.displayName === "string" && row.displayName.trim().length > 0
          ? row.displayName.trim()
          : null,
        encodeJson(row.metadata),
        ensureNonEmptyString(row.source ?? "workflow", "entry.source"),
        normalizeTimestamp(row.createdAt ?? updatedAt, "entry.createdAt"),
        updatedAt,
      );
    },
    deleteTrustedEmitter(entry) {
      const row = entry ?? {};
      deleteTrustedEmitterStatement.run(
        ensureNonEmptyString(row.principalId, "entry.principalId"),
      );
    },
    listTrustedEmitters(query) {
      const input = query ?? {};
      const trustCircle = ensureNonEmptyString(input.trustCircle, "query.trustCircle");
      if (!VALID_TRUST_CIRCLES.has(trustCircle)) {
        throw new Error(
          `query.trustCircle must be one of: ${Array.from(VALID_TRUST_CIRCLES.values()).join(", ")}`,
        );
      }
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      return listTrustedEmittersByCircleStatement.all(trustCircle, limit).map((row) => ({
        principalId: row.principal_id,
        trustCircle: row.trust_circle,
        displayName: row.display_name ?? null,
        metadata: decodeJson(row.metadata_json, "trusted_emitters.metadata_json"),
        source: row.source,
        createdAt: Number(row.created_at_u64),
        updatedAt: Number(row.updated_at_u64),
      }));
    },
    insertWorkflowTicket(ticketRecord) {
      const row = ticketRecord ?? {};
      const createdAt = normalizeTimestamp(row.createdAt, "ticket.createdAt");
      const expiresAt = normalizeTimestamp(row.expiresAt, "ticket.expiresAt");
      if (expiresAt <= createdAt) {
        throw new Error("ticket.expiresAt must be greater than ticket.createdAt");
      }
      insertWorkflowTicketStatement.run(
        ensureNonEmptyString(row.ticket, "ticket.ticket"),
        ensureNonEmptyString(row.ticketType, "ticket.ticketType"),
        JSON.stringify(row.payload ?? null),
        ensureNonEmptyString(row.source ?? "workflow", "ticket.source"),
        createdAt,
        expiresAt,
      );
    },
    consumeWorkflowTicket(ticketRef) {
      const input = ticketRef ?? {};
      const ticket = ensureNonEmptyString(input.ticket, "ticketRef.ticket");
      const nowMs = normalizeTimestamp(input.nowMs, "ticketRef.nowMs");
      const row = selectWorkflowTicketStatement.get(ticket);
      if (!row || row.consumed_at_u64 !== null || Number(row.expires_at_u64) <= nowMs) {
        return undefined;
      }
      const result = consumeWorkflowTicketStatement.run(nowMs, ticket);
      if (!result || result.changes !== 1) {
        return undefined;
      }
      return {
        ticket: row.ticket,
        ticketType: row.ticket_type,
        payload: decodeJson(row.payload_json, "workflow_tickets.payload_json"),
        source: row.source,
        createdAt: Number(row.created_at_u64),
        expiresAt: Number(row.expires_at_u64),
        consumedAt: nowMs,
      };
    },
    pruneExpiredWorkflowTickets(query) {
      const input = query ?? {};
      const nowMs = normalizeTimestamp(input.nowMs, "query.nowMs");
      const result = deleteExpiredWorkflowTicketsStatement.run(nowMs);
      return Number(result?.changes ?? 0);
    },
    pruneReceiptsAndSignals(query) {
      const input = query ?? {};
      const beforeMs = normalizeTimestamp(input.beforeMs, "query.beforeMs");
      deleteSignalsBeforeStatement.run(beforeMs);
      deletePolicyEventsBeforeStatement.run(beforeMs);
      deleteReceiptInvalidationsBeforeStatement.run(beforeMs);
      const result = deleteReceiptsBeforeStatement.run(beforeMs);
      return Number(result?.changes ?? 0);
    },
    pruneUploads(query) {
      const input = query ?? {};
      const beforeMs = normalizeTimestamp(input.beforeMs, "query.beforeMs");
      const result = deleteUploadsBeforeStatement.run(beforeMs);
      return Number(result?.changes ?? 0);
    },
    pruneTrustCache(query) {
      const input = query ?? {};
      const beforeMs = normalizeTimestamp(input.beforeMs, "query.beforeMs");
      const result = deleteTrustCacheBeforeStatement.run(beforeMs);
      return Number(result?.changes ?? 0);
    },
    enqueueUpload(entry) {
      const row = entry ?? {};
      const payloadKind = ensureNonEmptyString(row.payloadKind, "upload.payloadKind");
      if (!VALID_UPLOAD_KINDS.has(payloadKind)) {
        throw new Error(
          `upload.payloadKind must be one of: ${Array.from(VALID_UPLOAD_KINDS.values()).join(", ")}`,
        );
      }
      const nowMs = normalizeTimestamp(row.createdAt, "upload.createdAt");
      const queueId =
        typeof row.queueId === "string" && row.queueId.trim().length > 0
          ? row.queueId.trim()
          : crypto.randomUUID();
      insertUploadQueueStatement.run(
        queueId,
        payloadKind,
        ensureNonEmptyString(row.endpointPath, "upload.endpointPath"),
        typeof row.targetKey === "string" && row.targetKey.trim().length > 0 ? row.targetKey.trim() : null,
        typeof row.contextTag === "string" && row.contextTag.trim().length > 0 ? row.contextTag.trim() : null,
        typeof row.workspaceId === "string" && row.workspaceId.trim().length > 0 ? row.workspaceId.trim() : null,
        JSON.stringify(row.payload ?? null),
        "pending",
        0,
        nowMs,
        null,
        nowMs,
        nowMs,
        null,
      );
      return queueId;
    },
    listPendingUploads(query) {
      const input = query ?? {};
      const nowMs = normalizeTimestamp(input.nowMs, "query.nowMs");
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      return selectPendingUploadsStatement.all(nowMs, limit).map((row) => ({
        queueId: row.queue_id,
        payloadKind: row.payload_kind,
        endpointPath: row.endpoint_path,
        targetKey: row.target_key ?? null,
        contextTag: row.context_tag ?? null,
        workspaceId: row.workspace_id ?? null,
        payload: decodeJson(row.payload_json, "upload_queue.payload_json"),
        status: row.status,
        attempts: Number(row.attempts),
        nextAttemptAt: Number(row.next_attempt_at_u64),
        lastError: row.last_error ?? null,
        createdAt: Number(row.created_at_u64),
        updatedAt: Number(row.updated_at_u64),
        sentAt:
          row.sent_at_u64 === null || row.sent_at_u64 === undefined ? null : Number(row.sent_at_u64),
      }));
    },
    listUploads(query) {
      const input = query ?? {};
      const limit = normalizePositiveInteger(input.limit, "query.limit", DEFAULT_LIST_LIMIT);
      return selectUploadsStatement.all(limit).map((row) => ({
        queueId: row.queue_id,
        payloadKind: row.payload_kind,
        endpointPath: row.endpoint_path,
        targetKey: row.target_key ?? null,
        contextTag: row.context_tag ?? null,
        workspaceId: row.workspace_id ?? null,
        payload: decodeJson(row.payload_json, "upload_queue.payload_json"),
        status: row.status,
        attempts: Number(row.attempts),
        nextAttemptAt: Number(row.next_attempt_at_u64),
        lastError: row.last_error ?? null,
        createdAt: Number(row.created_at_u64),
        updatedAt: Number(row.updated_at_u64),
        sentAt:
          row.sent_at_u64 === null || row.sent_at_u64 === undefined ? null : Number(row.sent_at_u64),
      }));
    },
    deletePendingReceiptUploads(query) {
      const input = query ?? {};
      const receiptId = ensureNonEmptyString(input.receiptId, "query.receiptId");
      const result = deletePendingReceiptUploadsByReceiptIdStatement.run(`%"receiptId":"${receiptId}"%`);
      return Number(result?.changes ?? 0);
    },
    deletePendingInvalidationUploads(query) {
      const input = query ?? {};
      const receiptId = ensureNonEmptyString(input.receiptId, "query.receiptId");
      const result = deletePendingInvalidationUploadsByReceiptIdStatement.run(
        `%"invalidatesReceiptId":"${receiptId}"%`,
      );
      return Number(result?.changes ?? 0);
    },
    deletePendingAggregateUploads(query) {
      const input = query ?? {};
      const result = deletePendingAggregateUploadsByTargetContextStatement.run(
        ensureNonEmptyString(input.targetKey, "query.targetKey"),
        ensureNonEmptyString(input.contextTag, "query.contextTag"),
      );
      return Number(result?.changes ?? 0);
    },
    rekeyTargetEvidence(entry) {
      const row = entry ?? {};
      const toTargetKey = ensureNonEmptyString(row.toTargetKey, "entry.toTargetKey");
      const fromTargetKey = ensureNonEmptyString(row.fromTargetKey, "entry.fromTargetKey");
      if (toTargetKey === fromTargetKey) {
        return {
          receipts: 0,
          signals: 0,
          policyEvents: 0,
          uploads: 0,
          trustCache: 0,
        };
      }

      const targetId =
        typeof row.targetId === "string" && row.targetId.trim().length > 0 ? row.targetId.trim() : null;
      const targetRef =
        typeof row.targetRef === "string" && row.targetRef.trim().length > 0 ? row.targetRef.trim() : null;

      const receipts = Number(
        updateReceiptsTargetKeyStatement.run(toTargetKey, targetId, targetRef, fromTargetKey)?.changes ?? 0,
      );
      const signals = Number(
        updateSignalsTargetKeyStatement.run(toTargetKey, targetId, targetRef, fromTargetKey)?.changes ?? 0,
      );
      const policyEvents = Number(
        updatePolicyEventsTargetKeyStatement.run(toTargetKey, targetId, targetRef, fromTargetKey)?.changes ?? 0,
      );
      const uploads = Number(updateUploadsTargetKeyStatement.run(toTargetKey, fromTargetKey)?.changes ?? 0);
      const trustCache = Number(updateTrustCacheTargetKeyStatement.run(toTargetKey, fromTargetKey)?.changes ?? 0);

      return {
        receipts,
        signals,
        policyEvents,
        uploads,
        trustCache,
      };
    },
    markUploadInFlight(entry) {
      const row = entry ?? {};
      const updatedAt = normalizeTimestamp(row.updatedAt, "upload.updatedAt");
      const result = updateUploadInFlightStatement.run(
        updatedAt,
        ensureNonEmptyString(row.queueId, "upload.queueId"),
      );
      return Number(result?.changes ?? 0) === 1;
    },
    markUploadSent(entry) {
      const row = entry ?? {};
      const updatedAt = normalizeTimestamp(row.updatedAt, "upload.updatedAt");
      updateUploadSentStatement.run(
        updatedAt,
        updatedAt,
        ensureNonEmptyString(row.queueId, "upload.queueId"),
      );
    },
    markUploadFailed(entry) {
      const row = entry ?? {};
      const updatedAt = normalizeTimestamp(row.updatedAt, "upload.updatedAt");
      const nextAttemptAt = normalizeTimestamp(row.nextAttemptAt, "upload.nextAttemptAt");
      updateUploadFailedStatement.run(
        ensureNonEmptyString(row.lastError ?? "upload failed", "upload.lastError"),
        nextAttemptAt,
        updatedAt,
        ensureNonEmptyString(row.queueId, "upload.queueId"),
      );
    },
    insertTrustCache(entry) {
      const row = entry ?? {};
      const cacheKind = ensureNonEmptyString(row.cacheKind, "cache.cacheKind");
      if (!VALID_TRUST_CACHE_KINDS.has(cacheKind)) {
        throw new Error(
          `cache.cacheKind must be one of: ${Array.from(VALID_TRUST_CACHE_KINDS.values()).join(", ")}`,
        );
      }
      insertTrustCacheStatement.run(
        ensureNonEmptyString(row.cacheId, "cache.cacheId"),
        cacheKind,
        ensureNonEmptyString(row.view ?? "local", "cache.view"),
        typeof row.targetKey === "string" && row.targetKey.trim().length > 0 ? row.targetKey.trim() : null,
        typeof row.contextTag === "string" && row.contextTag.trim().length > 0 ? row.contextTag.trim() : null,
        typeof row.decisionId === "string" && row.decisionId.trim().length > 0 ? row.decisionId.trim() : null,
        row.score === undefined || row.score === null ? null : normalizeBoundedInteger(row.score, "cache.score", 0, 100),
        row.confidence === undefined || row.confidence === null
          ? null
          : normalizeBoundedInteger(row.confidence, "cache.confidence", 0, 100),
        row.sampleSize === undefined || row.sampleSize === null
          ? null
          : normalizeNonNegativeInteger(row.sampleSize, "cache.sampleSize", undefined),
        row.uniqueEmitters === undefined || row.uniqueEmitters === null
          ? null
          : normalizeNonNegativeInteger(row.uniqueEmitters, "cache.uniqueEmitters", undefined),
        typeof row.authorizeDecision === "string" && row.authorizeDecision.trim().length > 0
          ? row.authorizeDecision.trim()
          : null,
        normalizeTimestamp(row.createdAt, "cache.createdAt"),
        JSON.stringify(row.cache ?? null),
      );
    },
    getLatestTrustCache(query) {
      const input = query ?? {};
      const row = selectLatestTrustCacheStatement.get(
        ensureNonEmptyString(input.cacheKind, "query.cacheKind"),
        ensureNonEmptyString(input.view ?? "local", "query.view"),
        ensureNonEmptyString(input.targetKey, "query.targetKey"),
        ensureNonEmptyString(input.contextTag, "query.contextTag"),
      );
      if (!row) {
        return undefined;
      }
      return {
        cacheId: row.cache_id,
        cacheKind: row.cache_kind,
        view: row.view,
        targetKey: row.target_key ?? null,
        contextTag: row.context_tag ?? null,
        decisionId: row.decision_id ?? null,
        score:
          row.score_i16 === null || row.score_i16 === undefined ? null : Number(row.score_i16),
        confidence:
          row.confidence_i16 === null || row.confidence_i16 === undefined
            ? null
            : Number(row.confidence_i16),
        sampleSize:
          row.sample_size === null || row.sample_size === undefined ? null : Number(row.sample_size),
        uniqueEmitters:
          row.unique_emitters === null || row.unique_emitters === undefined
            ? null
            : Number(row.unique_emitters),
        authorizeDecision: row.authorize_decision ?? null,
        createdAt: Number(row.created_at_u64),
        cache: decodeJson(row.cache_json, "trust_cache.cache_json"),
      };
    },
    close() {
      db.close();
    },
  };
}
