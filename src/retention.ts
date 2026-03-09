function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureRecord(value, fieldName) {
  if (!isRecord(value)) {
    throw new Error(`${fieldName} must be an object`);
  }
  return value;
}

function normalizeOptionalDays(value, fieldName) {
  if (value === undefined || value === null) {
    return null;
  }
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive integer when set`);
  }
  return value;
}

export function parseRetentionPolicy(pluginConfigRaw) {
  const pluginConfig = ensureRecord(pluginConfigRaw ?? {}, "pluginConfig");
  const rawRetention = pluginConfig.retention;
  if (rawRetention === undefined || rawRetention === null) {
    return {
      receiptsDays: null,
      uploadsDays: null,
      trustCacheDays: null,
    };
  }
  const retention = ensureRecord(rawRetention, "pluginConfig.retention");
  return {
    receiptsDays: normalizeOptionalDays(retention.receiptsDays, "pluginConfig.retention.receiptsDays"),
    uploadsDays: normalizeOptionalDays(retention.uploadsDays, "pluginConfig.retention.uploadsDays"),
    trustCacheDays: normalizeOptionalDays(
      retention.trustCacheDays,
      "pluginConfig.retention.trustCacheDays",
    ),
  };
}

export function applyRetentionPolicy(trustStore, retentionPolicy, nowMs = Date.now()) {
  if (!trustStore || typeof trustStore.pruneExpiredWorkflowTickets !== "function") {
    return {
      receipts: 0,
      uploads: 0,
      trustCache: 0,
      workflowTickets: 0,
    };
  }
  const result = {
    receipts: 0,
    uploads: 0,
    trustCache: 0,
    workflowTickets: trustStore.pruneExpiredWorkflowTickets({ nowMs }),
  };
  if (Number.isInteger(retentionPolicy?.receiptsDays) && retentionPolicy.receiptsDays > 0) {
    result.receipts = trustStore.pruneReceiptsAndSignals({
      beforeMs: nowMs - retentionPolicy.receiptsDays * 24 * 60 * 60 * 1000,
    });
  }
  if (Number.isInteger(retentionPolicy?.uploadsDays) && retentionPolicy.uploadsDays > 0) {
    result.uploads = trustStore.pruneUploads({
      beforeMs: nowMs - retentionPolicy.uploadsDays * 24 * 60 * 60 * 1000,
    });
  }
  if (Number.isInteger(retentionPolicy?.trustCacheDays) && retentionPolicy.trustCacheDays > 0) {
    result.trustCache = trustStore.pruneTrustCache({
      beforeMs: nowMs - retentionPolicy.trustCacheDays * 24 * 60 * 60 * 1000,
    });
  }
  return result;
}
