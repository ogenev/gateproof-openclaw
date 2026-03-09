import crypto from "node:crypto";

import {
  ASK_MODE_BLOCK,
  DECISION_ASK,
  DECISION_DENY,
  addReceiptMetadataToMessage,
  buildCallKey,
  buildDecisionBlockReason,
  loadToolMap,
  normalizeDecision,
  parseConfig,
  persistReceipt,
  queuePush,
  queueShift,
} from "./src/internal.js";
import {
  ASK_ACTION_ALLOW_ALWAYS,
  ASK_ACTION_ALLOW_ONCE,
  ASK_ACTION_ALLOW_TTL,
  ASK_ACTION_BLOCK,
  buildAskPromptPayload,
  consumeAskTicket,
  defaultAskTtlSecondsForMapping,
  issueAskTicket,
  normalizeAskAction,
} from "./src/ask-actions.js";
import { authorizeLocalSignals, rankLocalTargets } from "./src/decision-engine.js";
import {
  buildLocalInteractionReceipt,
  buildReceiptInvalidation,
  computeReceiptContentHash,
  computeReceiptInvalidationContentHash,
  deriveNormalizedSignalFromReceipt,
} from "./src/local-receipt.js";
import { persistAskActionOverride } from "./src/local-overrides.js";
import { normalizeIdentityAction, readIdentityActionInput } from "./src/identity-actions.js";
import {
  buildQueryCacheId,
  normalizeAuthorizeAction,
  normalizeRankAction,
  normalizeWhyAction,
  readAuthorizeActionInput,
  readRankActionInput,
  readWhyActionInput,
  resolveToolMappingForEvent,
} from "./src/query-actions.js";
import {
  normalizeReceiptAction,
  readReceiptActionInput,
  RECEIPT_ACTION_GET,
} from "./src/receipt-actions.js";
import {
  buildAggregatePayload,
  buildQueuedInvalidationUpload,
  buildQueuedUploads,
  buildSharedInvalidationPreview,
  buildSharedReceiptPreview,
  buildUnavailableUploadPreview,
  describeSharingEligibility,
  parseSharingPolicy,
} from "./src/sharing.js";
import {
  appendViewFallbackWhy,
  buildAuthorizeGrant,
  buildUnsupportedViewEvaluation,
  resolveLocalQueryView,
} from "./src/query-view.js";
import { applyRetentionPolicy, parseRetentionPolicy } from "./src/retention.js";
import { openTrustStore } from "./src/store.js";
import { filterSignalsByTrustCircle, parseTrustCirclePolicy } from "./src/trust-circles.js";
import {
  linkTargetIdentity,
  resolveCanonicalTargetIdentity,
  registerTargetIdentity,
  resolveTargetIdentity,
} from "./src/target-identity.js";
import { normalizeUploadAction, readUploadActionInput } from "./src/upload-actions.js";
import {
  AGENT_CARD_ACTION_IMPORT,
  AGENT_CARD_ACTION_STATUS,
  normalizeAgentCardAction,
  parseAgentCardPolicy,
  readAgentCardActionInput,
  verifyAgentCard,
} from "./src/agent-cards.js";
import {
  handleTrustWorkflowAction,
  parseTrustWorkflowPolicy,
  readTrustWorkflowActionInput,
} from "./src/trust-workflows.js";
import { deriveRequestedActionFromRuntimeCall } from "./src/runtime-action.js";

function deriveSignalPolicyForMapping(mapping) {
  const policy = mapping?.policy && typeof mapping.policy === "object" ? mapping.policy : {};
  const constraints = {
    ...(mapping?.constraints && typeof mapping.constraints === "object" ? mapping.constraints : {}),
    ...(policy.constraints && typeof policy.constraints === "object" ? policy.constraints : {}),
  };
  return {
    ...policy,
    riskTier: mapping?.riskTier ?? policy.riskTier ?? "high",
    constraints,
    ...(Number.isInteger(policy.requiredEvidenceFreshnessMs) &&
    !Number.isInteger(policy.maxSignalAgeMs)
      ? { maxSignalAgeMs: policy.requiredEvidenceFreshnessMs }
      : {}),
  };
}

function readAskActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofAskAction) {
    return event.gateproofAskAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofAskAction) {
    return ctx.gateproofAskAction;
  }
  return undefined;
}

function summarizeImportedAgent(agent, includeCard) {
  if (!agent || typeof agent !== "object") {
    return null;
  }
  const agentCard = agent.agentCard && typeof agent.agentCard === "object" ? agent.agentCard : null;
  if (!agentCard) {
    return null;
  }
  const metadata = agent.metadata && typeof agent.metadata === "object" ? agent.metadata : null;
  const cardMetadata =
    metadata &&
    metadata.agentCard &&
    typeof metadata.agentCard === "object" &&
    !Array.isArray(metadata.agentCard)
      ? metadata.agentCard
      : null;
  const status =
    cardMetadata && typeof cardMetadata.verificationStatus === "string"
      ? cardMetadata.verificationStatus
      : "unknown";
  const ownerTrusted = cardMetadata ? cardMetadata.ownerTrusted === true : false;

  const summary = {
    principalId: agent.principalId,
    displayName: agent.displayName ?? null,
    status,
    ownerTrusted,
    source: agent.source,
    firstSeenAtU64: agent.firstSeenAt,
    lastSeenAtU64: agent.lastSeenAt,
    issuedAt: typeof agentCard?.issuedAt === "string" ? agentCard.issuedAt : null,
    ownerPubKey: typeof agentCard?.ownerPubKey === "string" ? agentCard.ownerPubKey : null,
  };
  if (includeCard && agentCard) {
    summary.agentCard = agentCard;
  }
  return summary;
}

function createDecisionId() {
  return `why_${crypto.randomUUID()}`;
}

function buildQueryTarget(targetIdentity) {
  return {
    targetKey: targetIdentity.targetKey,
    targetId: targetIdentity.targetId ?? null,
    targetRef: targetIdentity.targetRef ?? null,
    displayName: targetIdentity.displayName ?? null,
  };
}

function buildQueryContext(mapping) {
  return {
    contextTag: mapping.contextTag,
    capability: mapping.capability ?? null,
    taskType: mapping.taskType ?? null,
    riskTier: mapping.riskTier ?? null,
    constraints: mapping.constraints ?? null,
  };
}

function cacheEvaluation(trustStore, cacheKind, targetIdentity, mapping, evaluation, decisionId, view = "local") {
  trustStore.insertTrustCache({
    cacheId: buildQueryCacheId(cacheKind, targetIdentity.targetKey, mapping.contextTag),
    cacheKind,
    view,
    targetKey: targetIdentity.targetKey,
    contextTag: mapping.contextTag,
    decisionId: decisionId ?? null,
    score: evaluation.score ?? null,
    confidence: evaluation.confidence ?? null,
    sampleSize: evaluation.sampleSize ?? null,
    uniqueEmitters: evaluation.uniqueEmitters ?? null,
    authorizeDecision: evaluation.authorizeDecision ?? null,
    createdAt: Date.now(),
    cache: evaluation,
  });
}

function buildQueryResponse(type, targetIdentity, mapping, decisionId, evaluation, sharingMode, viewState) {
  const response = {
    type,
    view: viewState?.effectiveView ?? "local",
    requestedView: viewState?.requestedView ?? evaluation?.policy?.view ?? "local",
    source: viewState?.source ?? "local_only",
    fallbackBehavior: viewState?.fallbackBehavior ?? evaluation?.policy?.fallbackBehavior ?? null,
    fallbackUsed: viewState?.fallbackUsed === true,
    decisionId: decisionId ?? null,
    target: buildQueryTarget(targetIdentity),
    context: buildQueryContext(mapping),
    sharingMode,
    ...evaluation,
  };
  const grant = buildAuthorizeGrant(evaluation?.policy, evaluation?.authorizeDecision);
  if (type === "gateproof.authorizeResult.v2" && grant) {
    response.grant = grant;
  }
  if (type === "gateproof.authorizeResult.v2" && evaluation?.requestedAction) {
    response.action = evaluation.requestedAction;
  }
  return response;
}

function buildUnavailableRankResult(mapping, sharingMode, viewState) {
  return {
    type: "gateproof.rankResult.v2",
    view: viewState.effectiveView,
    requestedView: viewState.requestedView,
    source: viewState.source,
    fallbackBehavior: viewState.fallbackBehavior,
    fallbackUsed: false,
    context: buildQueryContext(mapping),
    sharingMode,
    objective: mapping?.policy?.objective ?? "safest_choice",
    why: buildUnsupportedViewEvaluation(viewState).why,
    candidates: [],
  };
}

function applyAskAction({
  askAction,
  mapping,
  targetIdentity,
  config,
  trustStore,
  callKey,
  sessionKey,
  toolName,
  sharingPolicy,
}) {
  const nowMs = Date.now();
  if (askAction.action === ASK_ACTION_ALLOW_ONCE) {
    return {
      allow: true,
      action: askAction.action,
      userApproved: true,
      persistedOverride: false,
    };
  }

  if (askAction.action === ASK_ACTION_ALLOW_ALWAYS || askAction.action === ASK_ACTION_ALLOW_TTL || askAction.action === ASK_ACTION_BLOCK) {
    const allow = askAction.action !== ASK_ACTION_BLOCK;
    const ttlSeconds =
      askAction.action === ASK_ACTION_ALLOW_TTL
        ? askAction.ttlSeconds ?? defaultAskTtlSecondsForMapping(mapping)
        : undefined;
    const expiresAtMs =
      typeof ttlSeconds === "number" ? nowMs + ttlSeconds * 1000 : undefined;
    persistAskActionOverride({
      config,
      trustStore,
      sharingPolicy,
      mapping,
      targetIdentity,
      toolName,
      callKey,
      sessionKey,
      createdAtMs: nowMs,
      askResolution: {
        allow,
        action: askAction.action,
        ttlSeconds,
        expiresAtMs,
        userApproved: allow,
        persistedOverride: true,
      },
    });
    return {
      allow,
      action: askAction.action,
      ttlSeconds,
      expiresAtMs,
      userApproved: allow,
      persistedOverride: true,
    };
  }

  throw new Error(`unsupported GateProof ASK action: ${askAction.action}`);
}

function evaluateTarget({
  trustStore,
  trustCirclePolicy,
  config,
  targetIdentity,
  mapping,
  requestedAction,
}) {
  const canonicalTargetIdentity = resolveCanonicalTargetIdentity(trustStore, targetIdentity);
  const allSignals = trustStore.listNormalizedSignals({
    targetKey: canonicalTargetIdentity.targetKey,
    contextTag: mapping.contextTag,
    limit: 128,
  });
  const trustedSignals = filterSignalsByTrustCircle(
    trustCirclePolicy,
    config.decider,
    trustStore,
    allSignals,
  );
  const evaluation = authorizeLocalSignals({
    policy: deriveSignalPolicyForMapping(mapping),
    signals: trustedSignals,
    ignoredSignalCount: Math.max(allSignals.length - trustedSignals.length, 0),
    requestedAction,
  });
  return {
    targetIdentity: canonicalTargetIdentity,
    evaluation,
    allSignals,
    trustedSignals,
  };
}

function buildRankResult({
  trustStore,
  trustCirclePolicy,
  config,
  targets,
  mapping,
}) {
  const targetEntries = targets.map((target) => {
    const targetIdentity = resolveTargetIdentity(config, {}, target);
    registerTargetIdentity(trustStore, targetIdentity, "rank-action");
    const canonicalTargetIdentity = resolveCanonicalTargetIdentity(trustStore, targetIdentity);
    const allSignals = trustStore.listNormalizedSignals({
      targetKey: canonicalTargetIdentity.targetKey,
      contextTag: mapping.contextTag,
      limit: 128,
    });
    const trustedSignals = filterSignalsByTrustCircle(
      trustCirclePolicy,
      config.decider,
      trustStore,
      allSignals,
    );
    return {
      targetKey: canonicalTargetIdentity.targetKey,
      targetId: canonicalTargetIdentity.targetId ?? null,
      targetRef: canonicalTargetIdentity.targetRef ?? null,
      displayName: canonicalTargetIdentity.displayName ?? null,
      signals: trustedSignals,
      ignoredSignalCount: Math.max(allSignals.length - trustedSignals.length, 0),
    };
  });

  return rankLocalTargets({
    policy: deriveSignalPolicyForMapping(mapping),
    targets: targetEntries,
  });
}

function groupQueuedUploads(entries) {
  const groups = new Map();
  for (const entry of entries) {
    const key = `${entry.payloadKind}:${entry.endpointPath}:${entry.workspaceId ?? ""}`;
    const bucket = groups.get(key);
    if (bucket) {
      bucket.push(entry);
      continue;
    }
    groups.set(key, [entry]);
  }
  return Array.from(groups.values());
}

function isReceiptActive(trustStore, receiptId) {
  return !trustStore.getReceiptInvalidation({ receiptId }) && !trustStore.getReceiptSuperseder({ receiptId });
}

function buildUploadBatchPayload(group, trustStore) {
  if (group.length === 0) {
    return null;
  }
  const first = group[0];
  if (first.payloadKind === "receipt") {
    const receipts = [];
    for (const entry of group) {
      const payloadReceipts = Array.isArray(entry.payload?.receipts) ? entry.payload.receipts : [];
      for (const receipt of payloadReceipts) {
        if (
          typeof receipt?.receiptId === "string" &&
          receipt.receiptId.trim().length > 0 &&
          !isReceiptActive(trustStore, receipt.receiptId.trim())
        ) {
          continue;
        }
        receipts.push(receipt);
      }
    }
    if (receipts.length === 0) {
      return null;
    }
    return {
      workspaceId: first.workspaceId ?? null,
      receipts,
    };
  }
  if (first.payloadKind === "invalidation") {
    const invalidations = [];
    for (const entry of group) {
      const payloadInvalidations = Array.isArray(entry.payload?.invalidations) ? entry.payload.invalidations : [];
      invalidations.push(...payloadInvalidations);
    }
    if (invalidations.length === 0) {
      return null;
    }
    return {
      workspaceId: first.workspaceId ?? null,
      invalidations,
    };
  }

  const aggregates = [];
  for (const entry of group) {
    const payloadAggregates = Array.isArray(entry.payload?.aggregates) ? entry.payload.aggregates : [];
    aggregates.push(...payloadAggregates);
  }
  if (aggregates.length === 0) {
    return null;
  }
  return {
    workspaceId: first.workspaceId ?? null,
    aggregates,
  };
}

function applyCandidateRankHints({ event, ctx, trustStore, trustCirclePolicy, config, mapping }) {
  const rawCandidates =
    Array.isArray(event?.candidates) ? event.candidates : Array.isArray(ctx?.candidates) ? ctx.candidates : [];
  if (rawCandidates.length === 0) {
    return;
  }

  const targets = [];
  for (const candidate of rawCandidates) {
    if (!candidate || typeof candidate !== "object") {
      continue;
    }
    const target = {
      targetId:
        typeof candidate.targetId === "string" && candidate.targetId.trim().length > 0
          ? candidate.targetId.trim()
          : typeof candidate.targetPrincipalId === "string" && candidate.targetPrincipalId.trim().length > 0
            ? candidate.targetPrincipalId.trim()
            : undefined,
      targetRef:
        typeof candidate.targetRef === "string" && candidate.targetRef.trim().length > 0
          ? candidate.targetRef.trim()
          : undefined,
      displayName:
        typeof candidate.displayName === "string" && candidate.displayName.trim().length > 0
          ? candidate.displayName.trim()
          : undefined,
    };
    if (target.targetId || target.targetRef) {
      targets.push(target);
    }
  }

  if (targets.length === 0) {
    return;
  }

  const result = buildRankResult({
    trustStore,
    trustCirclePolicy,
    config,
    targets,
    mapping,
  });
  const hints = {
    type: "gateproof.rankHints.v2",
    view: "local",
    objective: result.objective,
    context: {
      contextTag: mapping.contextTag,
      capability: mapping.capability ?? null,
      taskType: mapping.taskType ?? null,
      riskTier: mapping.riskTier ?? null,
      constraints: mapping.constraints ?? null,
    },
    candidates: result.rankedTargets,
  };
  if (event && typeof event === "object") {
    event.gateproofRankHints = hints;
  }
  if (ctx && typeof ctx === "object") {
    ctx.gateproofRankHints = hints;
  }
}

async function flushUploadQueue({ config, trustStore, logger, limit = 25 }) {
  if (!config.apiBaseUrl) {
    return {
      sent: 0,
      skipped: trustStore.listPendingUploads({ nowMs: Date.now(), limit }).length,
      failed: 0,
      reason: "apiBaseUrl is not configured",
    };
  }

  const pending = trustStore.listPendingUploads({ nowMs: Date.now(), limit });
  let sent = 0;
  let failed = 0;
  for (const group of groupQueuedUploads(pending)) {
    const marked = [];
    for (const entry of group) {
      if (trustStore.markUploadInFlight({ queueId: entry.queueId, updatedAt: Date.now() })) {
        marked.push(entry);
      }
    }
    if (marked.length === 0) {
      continue;
    }
    try {
      const url = new URL(marked[0].endpointPath, config.apiBaseUrl);
      const payload = buildUploadBatchPayload(marked, trustStore);
      if (payload === null) {
        for (const entry of marked) {
          trustStore.markUploadSent({ queueId: entry.queueId, updatedAt: Date.now() });
          sent += 1;
        }
        continue;
      }
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), config.requestTimeoutMs);
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      }).finally(() => {
        clearTimeout(timeout);
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} for ${url}`);
      }
      for (const entry of marked) {
        trustStore.markUploadSent({ queueId: entry.queueId, updatedAt: Date.now() });
        sent += 1;
      }
    } catch (error) {
      failed += marked.length;
      const reason = error instanceof Error ? error.message : String(error);
      for (const entry of marked) {
        const backoffMs = Math.min(300_000, 1_000 * 2 ** Math.min(entry.attempts, 8));
        trustStore.markUploadFailed({
          queueId: entry.queueId,
          lastError: reason,
          nextAttemptAt: Date.now() + backoffMs,
          updatedAt: Date.now(),
        });
      }
      logger.warn?.(`gateproof-openclaw: upload queue batch failed (${reason})`);
    }
  }
  return {
    sent,
    skipped: Math.max(pending.length - sent - failed, 0),
    failed,
  };
}

export default function registerGateProofOpenClawPlugin(api) {
  let config;
  let toolMapEntries;
  let trustStore;
  let trustCirclePolicy;
  let sharingPolicy;
  let retentionPolicy;
  let agentCardPolicy;
  let trustWorkflowPolicy;
  try {
    config = parseConfig(api);
    trustCirclePolicy = parseTrustCirclePolicy(api.pluginConfig);
    sharingPolicy = parseSharingPolicy(api.pluginConfig);
    retentionPolicy = parseRetentionPolicy(api.pluginConfig);
    agentCardPolicy = parseAgentCardPolicy(api.pluginConfig);
    trustWorkflowPolicy = parseTrustWorkflowPolicy(api.pluginConfig);
    toolMapEntries = loadToolMap(config.toolMapPath);
    trustStore = openTrustStore(config.trustStorePath);
    applyRetentionPolicy(trustStore, retentionPolicy);
    trustStore.upsertAgent({
      principalId: config.decider,
      source: "plugin-config",
      metadata: { role: "decider" },
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    api.logger.warn?.(
      `gateproof-openclaw: plugin is inactive until valid config is provided (${reason})`,
    );
    return;
  }

  const pendingByCallKey = new Map();
  const pendingAskByTicket = new Map();
  const receiptSummariesBySessionTool = new Map();
  let uploadFlushPromise = null;

  const scheduleUploadFlush = () => {
    if (sharingPolicy.mode === "local_only" || uploadFlushPromise) {
      return;
    }
    uploadFlushPromise = Promise.resolve()
      .then(() => flushUploadQueue({ config, trustStore, logger: api.logger, limit: sharingPolicy.batchSize }))
      .catch((error) => {
        const reason = error instanceof Error ? error.message : String(error);
        api.logger.warn?.(`gateproof-openclaw: upload flush failed (${reason})`);
      })
      .finally(() => {
        uploadFlushPromise = null;
      });
  };

  api.logger.debug?.(
    `gateproof-openclaw: loaded ${toolMapEntries.length} v2 tool mapping entries from ${config.toolMapPath}`,
  );
  api.logger.debug?.(`gateproof-openclaw: local trust store ready at ${config.trustStorePath}`);
  api.logger.debug?.(
    `gateproof-openclaw: trust circle preset=${trustCirclePolicy.default} active for local decisions`,
  );
  api.logger.debug?.(`gateproof-openclaw: sharing mode=${sharingPolicy.mode}`);

  api.on("before_tool_call", async (event, ctx) => {
    try {
      const mappedTool = resolveToolMappingForEvent(toolMapEntries, event);

      const uploadActionInput = readUploadActionInput(event, ctx);
      if (uploadActionInput !== undefined) {
        const action = normalizeUploadAction(uploadActionInput);
        if (action.action === "status") {
          return {
            block: true,
            blockReason: "GateProof upload status handled",
            gateproofUpload: {
              type: "gateproof.uploadStatus.v2",
              sharingMode: sharingPolicy.mode,
              queue: trustStore.listUploads({ limit: action.limit }),
            },
          };
        }
        if (action.action === "flush") {
          const result = await flushUploadQueue({
            config,
            trustStore,
            logger: api.logger,
            limit: action.limit,
          });
          return {
            block: true,
            blockReason: "GateProof upload flush handled",
            gateproofUpload: {
              type: "gateproof.uploadFlushResult.v2",
              sharingMode: sharingPolicy.mode,
              ...result,
            },
          };
        }
        const targetIdentity =
          action.receiptId === undefined
            ? resolveTargetIdentity(config, {}, { targetId: action.targetId, targetRef: action.targetRef })
            : null;
        const canonicalTargetIdentity =
          targetIdentity === null ? null : resolveCanonicalTargetIdentity(trustStore, targetIdentity);
        const receipt =
          action.receiptId !== undefined
            ? trustStore.getReceipt({ receiptId: action.receiptId })
            : canonicalTargetIdentity?.targetKey && action.contextTag
              ? trustStore.getLatestReceipt({
                  targetKey: canonicalTargetIdentity.targetKey,
                  contextTag: action.contextTag,
                })
              : undefined;
        if (!receipt) {
          throw new Error("no matching local receipt found for upload preview");
        }
        const invalidation =
          action.receiptId !== undefined ? trustStore.getReceiptInvalidation({ receiptId: action.receiptId }) : null;
        const latestSignal =
          sharingPolicy.mode === "aggregate"
            ? trustStore.listNormalizedSignals({
                targetKey: receipt.targetKey,
                contextTag: receipt.contextTag,
                limit: 1,
              })[0]
            : null;
        const previewPayloadKind =
          sharingPolicy.mode === "aggregate" ? "aggregate" : invalidation ? "invalidation" : "receipt";
        const sharingEligibility = describeSharingEligibility(sharingPolicy, receipt.contextTag);
        return {
          block: true,
          blockReason: "GateProof upload preview handled",
          gateproofUpload: {
            type: "gateproof.uploadPreview.v2",
            sharingMode: sharingPolicy.mode,
            preview: !sharingEligibility.shareable
              ? buildUnavailableUploadPreview(sharingPolicy, previewPayloadKind, sharingEligibility.reason)
              : sharingPolicy.mode === "aggregate"
                ? latestSignal
                  ? buildAggregatePayload({
                      receipt: receipt.receipt,
                      signal: latestSignal,
                      trustStore,
                      sharingPolicy,
                    })
                  : null
                : invalidation
                  ? buildSharedInvalidationPreview(invalidation.invalidation, sharingPolicy)
                  : buildSharedReceiptPreview(receipt.receipt, sharingPolicy),
          },
        };
      }

      const identityActionInput = readIdentityActionInput(event, ctx);
      if (identityActionInput !== undefined) {
        const action = normalizeIdentityAction(identityActionInput);
        if (action.action === "link") {
          const linkedIdentity = linkTargetIdentity(
            trustStore,
            {
              ...action.target,
              linkProof: action.linkProof,
            },
            "identity-action",
          );
          return {
            block: true,
            blockReason: "GateProof identity link handled",
            gateproofIdentity: {
              type: "gateproof.identityLinkResult.v2",
              canonicalTargetKey: linkedIdentity.targetKey,
              target: {
                targetId: linkedIdentity.targetId ?? null,
                targetRef: linkedIdentity.targetRef ?? null,
                verificationState: linkedIdentity.verificationState ?? null,
              },
              aliases: trustStore.listTargetAliases({
                canonicalTargetKey: linkedIdentity.targetKey,
                limit: 20,
              }),
            },
          };
        }

        const targetIdentity = resolveTargetIdentity(config, {}, action.target);
        const canonicalTargetIdentity = resolveCanonicalTargetIdentity(trustStore, targetIdentity);
        return {
          block: true,
          blockReason: "GateProof identity status handled",
          gateproofIdentity: {
            type: "gateproof.identityStatus.v2",
            canonicalTargetKey: canonicalTargetIdentity.targetKey,
            target: {
              targetId: canonicalTargetIdentity.targetId ?? null,
              targetRef: canonicalTargetIdentity.targetRef ?? null,
              verificationState: canonicalTargetIdentity.verificationState ?? null,
            },
            aliases: trustStore.listTargetAliases({
              canonicalTargetKey: canonicalTargetIdentity.targetKey,
              limit: 20,
            }),
          },
        };
      }

      const receiptActionInput = readReceiptActionInput(event, ctx);
      if (receiptActionInput !== undefined) {
        const action = normalizeReceiptAction(receiptActionInput);
        const storedReceipt = trustStore.getReceipt({ receiptId: action.receiptId });
        if (!storedReceipt) {
          throw new Error("no matching local receipt found");
        }

        if (action.action === RECEIPT_ACTION_GET) {
          const invalidation = trustStore.getReceiptInvalidation({ receiptId: action.receiptId });
          const superseder = trustStore.getReceiptSuperseder({ receiptId: action.receiptId });
          return {
            block: true,
            blockReason: "GateProof receipt status handled",
            gateproofReceipt: {
              type: "gateproof.receiptStatus.v2",
              receipt: storedReceipt.receipt,
              active: !invalidation && !superseder,
              invalidation: invalidation?.invalidation ?? null,
              supersededByReceiptId: superseder?.receiptId ?? null,
            },
          };
        }

        const existingInvalidation = trustStore.getReceiptInvalidation({ receiptId: action.receiptId });
        if (existingInvalidation) {
          return {
            block: true,
            blockReason: "GateProof receipt invalidation already exists",
            gateproofReceipt: {
              type: "gateproof.receiptInvalidationResult.v2",
              invalidation: existingInvalidation.invalidation,
              receiptId: action.receiptId,
              alreadyInvalidated: true,
            },
          };
        }
        const invalidation = buildReceiptInvalidation({
          config,
          invalidatesReceiptId: action.receiptId,
          reason: action.reason,
          issuedAtMs: Date.now(),
          sharingPolicy,
        });
        const invalidationPath = persistReceipt(config, {
          kind: "invalidation",
          artifact: invalidation,
        });
        trustStore.insertReceiptInvalidation({
          invalidationId: invalidation.invalidationId,
          invalidatesReceiptId: invalidation.invalidatesReceiptId,
          emitterId: invalidation.emitter.emitterId,
          reason: invalidation.reason,
          contentHash: computeReceiptInvalidationContentHash(invalidation),
          createdAt: Date.now(),
          invalidation,
        });
        trustStore.deletePendingReceiptUploads({ receiptId: action.receiptId });
        trustStore.deletePendingInvalidationUploads({ receiptId: action.receiptId });
        trustStore.deletePendingAggregateUploads({
          targetKey: storedReceipt.targetKey,
          contextTag: storedReceipt.contextTag,
        });
        for (const upload of buildQueuedInvalidationUpload({ sharingPolicy, invalidation, storedReceipt })) {
          trustStore.enqueueUpload(upload);
        }
        applyRetentionPolicy(trustStore, retentionPolicy);
        scheduleUploadFlush();
        return {
          block: true,
          blockReason: "GateProof receipt invalidation handled",
          gateproofReceipt: {
            type: "gateproof.receiptInvalidationResult.v2",
            receiptId: action.receiptId,
            invalidation,
            invalidationPath,
            alreadyInvalidated: false,
          },
        };
      }

      const trustWorkflowActionInput = readTrustWorkflowActionInput(event, ctx);
      const trustWorkflowResult = handleTrustWorkflowAction({
        actionInput: trustWorkflowActionInput,
        trustStore,
        config,
        sharingPolicy,
        trustWorkflowPolicy,
        trustCirclePolicy,
      });
      if (trustWorkflowResult !== undefined) {
        applyRetentionPolicy(trustStore, retentionPolicy);
        scheduleUploadFlush();
        return trustWorkflowResult;
      }

      const agentCardActionInput = readAgentCardActionInput(event, ctx);
      if (agentCardActionInput !== undefined) {
        const action = normalizeAgentCardAction(agentCardActionInput);
        if (action.action === AGENT_CARD_ACTION_IMPORT) {
          const verification = verifyAgentCard(action.card, agentCardPolicy);
          const importedAtMs = Date.now();
          trustStore.upsertAgent({
            principalId: verification.principalId,
            displayName: verification.card.displayName,
            agentCard: verification.card,
            metadata: {
              agentCard: {
                source: action.source,
                importedAt: new Date(importedAtMs).toISOString(),
                verificationStatus: verification.status,
                ownerTrusted: verification.ownerTrusted,
                ownerPubKey: verification.card.ownerPubKey,
                unsignedPayloadHash: verification.unsignedPayloadHash,
              },
            },
            source: `agent-card:${action.source}`,
            seenAt: importedAtMs,
          });
          return {
            block: true,
            blockReason: "GateProof AGENT CARD import handled",
            gateproofAgentCard: {
              type: "gateproof.agentCard.importResult.v2",
              action: AGENT_CARD_ACTION_IMPORT,
              principalId: verification.principalId,
              displayName: verification.card.displayName,
              status: verification.status,
              ownerTrusted: verification.ownerTrusted,
            },
          };
        }

        if (action.action === AGENT_CARD_ACTION_STATUS) {
          if (action.principalId) {
            const agent = trustStore.getAgent({ principalId: action.principalId });
            const summary = summarizeImportedAgent(agent, action.includeCard);
            return {
              block: true,
              blockReason: "GateProof AGENT CARD status handled",
              gateproofAgentCard: {
                type: "gateproof.agentCard.statusResult.v2",
                action: AGENT_CARD_ACTION_STATUS,
                principalId: action.principalId,
                found: Boolean(summary),
                agent: summary,
              },
            };
          }

          const agents = trustStore
            .listAgents({ limit: action.limit })
            .map((agent) => summarizeImportedAgent(agent, action.includeCard))
            .filter(Boolean);
          return {
            block: true,
              blockReason: "GateProof AGENT CARD status handled",
              gateproofAgentCard: {
                type: "gateproof.agentCard.statusResult.v2",
                action: AGENT_CARD_ACTION_STATUS,
                found: agents.length > 0,
                count: agents.length,
              agents,
            },
          };
        }
      }

      const authorizeActionInput = readAuthorizeActionInput(event, ctx);
      if (authorizeActionInput !== undefined) {
        const action = normalizeAuthorizeAction(authorizeActionInput, mappedTool);
        const viewState = resolveLocalQueryView(action.mapping.policy);
        if (!viewState.supported) {
          return {
            block: true,
            blockReason: "GateProof authorize handled",
            gateproofAuthorize: buildQueryResponse(
              "gateproof.authorizeResult.v2",
              {
                targetKey: action.target.targetId ?? action.target.targetRef ?? "unknown",
                targetId: action.target.targetId ?? null,
                targetRef: action.target.targetRef ?? null,
                displayName: action.target.displayName ?? null,
              },
              action.mapping,
              null,
              buildUnsupportedViewEvaluation(viewState),
              sharingPolicy.mode,
              viewState,
            ),
          };
        }
        const targetIdentity = resolveTargetIdentity(config, {}, action.target);
        registerTargetIdentity(trustStore, targetIdentity, "authorize-action");
        const { targetIdentity: canonicalTargetIdentity, evaluation: baseEvaluation } = evaluateTarget({
          trustStore,
          trustCirclePolicy,
          config,
          targetIdentity,
          mapping: action.mapping,
          requestedAction: action.requestedAction,
        });
        const evaluation = appendViewFallbackWhy(baseEvaluation, viewState);
        const decisionId = createDecisionId();
        cacheEvaluation(
          trustStore,
          "authorize",
          canonicalTargetIdentity,
          action.mapping,
          evaluation,
          decisionId,
          viewState.effectiveView,
        );
        return {
          block: true,
          blockReason: "GateProof authorize handled",
          gateproofAuthorize: buildQueryResponse(
            "gateproof.authorizeResult.v2",
            canonicalTargetIdentity,
            action.mapping,
            decisionId,
            evaluation,
            sharingPolicy.mode,
            viewState,
          ),
        };
      }

      const whyActionInput = readWhyActionInput(event, ctx);
      if (whyActionInput !== undefined) {
        const action = normalizeWhyAction(whyActionInput, mappedTool);
        const viewState = resolveLocalQueryView(action.mapping.policy);
        if (!viewState.supported) {
          return {
            block: true,
            blockReason: "GateProof why handled",
            gateproofWhy: buildQueryResponse(
              "gateproof.whyResult.v2",
              {
                targetKey: action.target.targetId ?? action.target.targetRef ?? "unknown",
                targetId: action.target.targetId ?? null,
                targetRef: action.target.targetRef ?? null,
                displayName: action.target.displayName ?? null,
              },
              action.mapping,
              null,
              buildUnsupportedViewEvaluation(viewState),
              sharingPolicy.mode,
              viewState,
            ),
          };
        }
        const targetIdentity = resolveTargetIdentity(config, {}, action.target);
        registerTargetIdentity(trustStore, targetIdentity, "why-action");
        const { targetIdentity: canonicalTargetIdentity, evaluation: baseEvaluation } = evaluateTarget({
          trustStore,
          trustCirclePolicy,
          config,
          targetIdentity,
          mapping: action.mapping,
        });
        const evaluation = appendViewFallbackWhy(baseEvaluation, viewState);
        cacheEvaluation(
          trustStore,
          "why",
          canonicalTargetIdentity,
          action.mapping,
          evaluation,
          null,
          viewState.effectiveView,
        );
        return {
          block: true,
          blockReason: "GateProof why handled",
          gateproofWhy: buildQueryResponse(
            "gateproof.whyResult.v2",
            canonicalTargetIdentity,
            action.mapping,
            null,
            evaluation,
            sharingPolicy.mode,
            viewState,
          ),
        };
      }

      const rankActionInput = readRankActionInput(event, ctx);
      if (rankActionInput !== undefined) {
        const action = normalizeRankAction(rankActionInput, mappedTool);
        const viewState = resolveLocalQueryView(action.mapping.policy);
        if (!viewState.supported) {
          return {
            block: true,
            blockReason: "GateProof rank handled",
            gateproofRank: buildUnavailableRankResult(action.mapping, sharingPolicy.mode, viewState),
          };
        }
        const result = buildRankResult({
          trustStore,
          trustCirclePolicy,
          config,
          targets: action.targets,
          mapping: action.mapping,
        });
        for (const candidate of result.rankedTargets) {
          trustStore.insertTrustCache({
            cacheId: buildQueryCacheId("rank", candidate.targetKey, action.mapping.contextTag),
            cacheKind: "rank",
            view: viewState.effectiveView,
            targetKey: candidate.targetKey,
            contextTag: action.mapping.contextTag,
            score: candidate.score,
            confidence: candidate.confidence,
            sampleSize: candidate.sampleSize,
            uniqueEmitters: candidate.uniqueEmitters,
            authorizeDecision: candidate.authorizeDecision,
            createdAt: Date.now(),
            cache: candidate,
          });
        }
        return {
          block: true,
          blockReason: "GateProof rank handled",
          gateproofRank: {
            type: "gateproof.rankResult.v2",
            view: viewState.effectiveView,
            requestedView: viewState.requestedView,
            source: viewState.source,
            fallbackBehavior: viewState.fallbackBehavior,
            fallbackUsed: viewState.fallbackUsed,
            context: buildQueryContext(action.mapping),
            sharingMode: sharingPolicy.mode,
            objective: result.objective,
            ...(viewState.fallbackUsed
              ? {
                  why: [
                    `Requested view ${viewState.requestedView}; fell back to local view under ${viewState.fallbackBehavior}.`,
                  ],
                }
              : {}),
            candidates: result.rankedTargets.slice(0, action.limit),
          },
        };
      }

      if (!mappedTool) {
        if (config.unmappedDecision === DECISION_DENY) {
          return {
            block: true,
            blockReason: `GateProof DENY: no tool mapping for '${event.toolName}'`,
          };
        }
        return {
          block: true,
          blockReason: `GateProof ESCALATE: no tool mapping for '${event.toolName}'`,
        };
      }

      const mapping = mappedTool;
      const requestedAction = deriveRequestedActionFromRuntimeCall(event);
      applyCandidateRankHints({
        event,
        ctx,
        trustStore,
        trustCirclePolicy,
        config,
        mapping,
      });
      const targetIdentity = resolveTargetIdentity(config, ctx);
      registerTargetIdentity(trustStore, targetIdentity, "runtime-call");
      const callKey = buildCallKey(ctx.sessionKey, event.toolName, event.params);
      const { targetIdentity: canonicalTargetIdentity, evaluation } = evaluateTarget({
        trustStore,
        trustCirclePolicy,
        config,
        targetIdentity,
        mapping,
        requestedAction,
      });
      trustStore.upsertAgent({
        principalId: canonicalTargetIdentity.targetId ?? canonicalTargetIdentity.targetKey,
        displayName: canonicalTargetIdentity.displayName,
        source: "runtime-session",
      });
      const decision = normalizeDecision(evaluation.decision);
      const decisionId = createDecisionId();
      cacheEvaluation(trustStore, "authorize", canonicalTargetIdentity, mapping, evaluation, decisionId);
      let askResolution;

      if (decision === DECISION_DENY) {
        return { block: true, blockReason: buildDecisionBlockReason(decision, mapping) };
      }
      if (decision === DECISION_ASK) {
        const askActionInput = readAskActionInput(event, ctx);
        if (askActionInput !== undefined) {
          const askAction = normalizeAskAction(askActionInput);
          const askTicket = consumeAskTicket(pendingAskByTicket, askAction.ticket);
          if (!askTicket) {
            throw new Error("invalid or expired GateProof ASK ticket");
          }
          if (
            askTicket.callKey !== callKey ||
            askTicket.contextTag !== mapping.contextTag ||
            askTicket.targetKey !== canonicalTargetIdentity.targetKey
          ) {
            throw new Error("GateProof ASK ticket does not match current tool call");
          }
          askResolution = applyAskAction({
            askAction,
            mapping,
            targetIdentity: canonicalTargetIdentity,
            config,
            trustStore,
            callKey,
            sessionKey: ctx.sessionKey,
            toolName: event.toolName,
            sharingPolicy,
          });
          scheduleUploadFlush();
          if (!askResolution.allow) {
            return { block: true, blockReason: buildDecisionBlockReason(DECISION_DENY, mapping) };
          }
        } else if (config.askMode === ASK_MODE_BLOCK) {
          const askTicket = issueAskTicket(pendingAskByTicket, {
            callKey,
            contextTag: mapping.contextTag,
            targetKey: canonicalTargetIdentity.targetKey,
          });
          return {
            block: true,
            blockReason: buildDecisionBlockReason(decision, mapping),
            gateproofAsk: buildAskPromptPayload({
              ticket: askTicket,
              mapping,
              targetPrincipalId: canonicalTargetIdentity.targetId ?? canonicalTargetIdentity.targetKey,
            }),
          };
        }
      }

      queuePush(pendingByCallKey, callKey, {
        decisionId,
        decision,
        mapping,
        localDecision: evaluation,
        askResolution,
        targetIdentity: canonicalTargetIdentity,
      });
      return undefined;
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      api.logger.error?.(`gateproof-openclaw before_tool_call failed: ${reason}`);
      if (config.failOpen) {
        api.logger.warn?.("gateproof-openclaw failOpen=true, allowing tool execution");
        return undefined;
      }
      return {
        block: true,
        blockReason: `GateProof enforcement error: ${reason}`,
      };
    }
  });

  api.on("after_tool_call", async (event, ctx) => {
    const callKey = buildCallKey(ctx.sessionKey, event.toolName, event.params);
    const pending = queueShift(pendingByCallKey, callKey);
    if (!pending) {
      return;
    }

    try {
      const createdAtMs = Date.now();
      const receipt = buildLocalInteractionReceipt({
        config,
        decision: pending.decision,
        mapping: pending.mapping,
        targetIdentity: pending.targetIdentity,
        toolName: event.toolName,
        params: event.params,
        result: event.result,
        error: event.error,
        createdAtMs,
        sharingPolicy,
      });
      const contentHash = computeReceiptContentHash(receipt);
      const signal = deriveNormalizedSignalFromReceipt({
        receipt,
        targetKey: pending.targetIdentity.targetKey,
        contentHash,
        decision: pending.decision,
        toolName: event.toolName,
        localDecision: pending.localDecision,
        askResolution: pending.askResolution,
      });

      const receiptPath = persistReceipt(config, {
        kind: "receipt",
        toolName: event.toolName,
        artifact: receipt,
      });
      trustStore.insertReceipt({
        callKey,
        sessionKey: ctx.sessionKey,
        decider: config.decider,
        targetKey: pending.targetIdentity.targetKey,
        targetId: receipt.target.targetId ?? null,
        targetRef: receipt.target.targetRef ?? null,
        toolName: event.toolName,
        contextTag: receipt.context.contextTag,
        capability: receipt.context.capability ?? null,
        taskType: receipt.context.taskType ?? null,
        riskTier: receipt.context.riskTier ?? null,
        decision: pending.decision,
        outcomeStatus: receipt.outcome.status,
        qualityScore: receipt.outcome.qualityScore,
        confidence: signal.confidence,
        latencyMs: receipt.observation?.latencyMs ?? null,
        costUsd:
          typeof receipt.observation?.costMicrousd === "number"
            ? receipt.observation.costMicrousd / 1_000_000
            : null,
        retries: receipt.observation?.retries ?? null,
        createdAt: createdAtMs,
        emitterId: receipt.emitter.emitterId,
        contentHash,
        sharingMode: receipt.sharing.mode,
        receiptId: receipt.receiptId,
        receipt,
        signal,
      });
      for (const upload of buildQueuedUploads({ sharingPolicy, receipt, signal, trustStore })) {
        trustStore.enqueueUpload(upload);
      }
      applyRetentionPolicy(trustStore, retentionPolicy, createdAtMs);
      scheduleUploadFlush();

      const key = `${ctx.sessionKey ?? "no-session"}:${event.toolName}`;
      receiptSummariesBySessionTool.set(key, {
        decisionId: pending.decisionId,
        decision: pending.decision,
        authorizeDecision: pending.localDecision.authorizeDecision ?? null,
        score: pending.localDecision.score ?? null,
        confidence: pending.localDecision.confidence ?? null,
        sampleSize: pending.localDecision.sampleSize ?? null,
        uniqueEmitters: pending.localDecision.uniqueEmitters ?? null,
        contextTag: receipt.context.contextTag,
        targetKey: pending.targetIdentity.targetKey,
        sharingMode: receipt.sharing.mode,
        receiptPath,
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      api.logger.error?.(`gateproof-openclaw after_tool_call failed: ${reason}`);
    }
  });

  api.on("tool_result_persist", (event, ctx) => {
    const key = `${ctx.sessionKey ?? "no-session"}:${event.toolName}`;
    const summary = receiptSummariesBySessionTool.get(key);
    if (!summary) {
      return undefined;
    }
    return {
      ...event,
      message: addReceiptMetadataToMessage(event.message, summary),
    };
  });
}
