import crypto from "node:crypto";

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function looksLikeUrl(value) {
  if (typeof value !== "string" || value.trim().length === 0) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

const NON_SEMANTIC_QUERY_PARAMS = new Set([
  "fbclid",
  "gclid",
  "mc_cid",
  "mc_eid",
  "ref",
  "ref_src",
  "source",
  "source_id",
  "utm_campaign",
  "utm_content",
  "utm_id",
  "utm_medium",
  "utm_source",
  "utm_term",
]);

function shouldStripQueryParam(name) {
  const normalized = ensureNonEmptyString(name, "query parameter name").toLowerCase();
  return NON_SEMANTIC_QUERY_PARAMS.has(normalized) || normalized.startsWith("utm_");
}

function canonicalizeUrlTargetRef(value) {
  const parsed = new URL(ensureNonEmptyString(value, "targetRef"));
  parsed.hostname = parsed.hostname.toLowerCase();
  parsed.hash = "";
  if ((parsed.protocol === "https:" && parsed.port === "443") || (parsed.protocol === "http:" && parsed.port === "80")) {
    parsed.port = "";
  }
  parsed.pathname = parsed.pathname.replace(/\/{2,}/g, "/");
  if (parsed.pathname.length > 1 && parsed.pathname.endsWith("/")) {
    parsed.pathname = parsed.pathname.slice(0, -1);
  }
  const semanticParams = new URLSearchParams();
  for (const [name, rawValue] of parsed.searchParams.entries()) {
    if (shouldStripQueryParam(name)) {
      continue;
    }
    semanticParams.append(name, rawValue);
  }
  semanticParams.sort();
  parsed.search = semanticParams.toString();
  return parsed.toString();
}

export function computeTargetKey(target) {
  if (typeof target?.targetId === "string" && target.targetId.trim().length > 0) {
    return target.targetId.trim();
  }
  if (typeof target?.targetRef === "string" && target.targetRef.trim().length > 0) {
    const canonicalTargetRef = looksLikeUrl(target.targetRef) ? canonicalizeUrlTargetRef(target.targetRef) : target.targetRef.trim();
    return `sha256:${crypto.createHash("sha256").update(canonicalTargetRef).digest("hex")}`;
  }
  throw new Error("target identity must include targetId or targetRef");
}

function normalizeDisplayName(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeOptionalString(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function verificationStateRank(value) {
  const normalized = normalizeOptionalString(value)?.toLowerCase();
  if (!normalized) {
    return 0;
  }
  if (normalized.includes("attested")) {
    return 4;
  }
  if (normalized.includes("verified")) {
    return 3;
  }
  if (normalized.includes("linked")) {
    return 2;
  }
  if (normalized.includes("self_asserted")) {
    return 1;
  }
  return 0;
}

function hasExplicitLinkProof(value) {
  return isRecord(value) && Object.keys(value).length > 0;
}

function pickPreferredAlias(left, right) {
  const leftTargetId = typeof left?.targetId === "string" && left.targetId.trim().length > 0;
  const rightTargetId = typeof right?.targetId === "string" && right.targetId.trim().length > 0;
  if (leftTargetId !== rightTargetId) {
    return leftTargetId ? left : right;
  }
  const leftProof = isRecord(left?.linkProof);
  const rightProof = isRecord(right?.linkProof);
  if (leftProof !== rightProof) {
    return leftProof ? left : right;
  }
  const leftRank = verificationStateRank(left?.verificationState);
  const rightRank = verificationStateRank(right?.verificationState);
  if (leftRank !== rightRank) {
    return leftRank > rightRank ? left : right;
  }
  return left ?? right;
}

function buildTargetIdentity(input) {
  const target = isRecord(input) ? input : {};
  const rawTargetId =
    typeof target.targetId === "string" && target.targetId.trim().length > 0
      ? target.targetId.trim()
      : typeof target.targetPrincipalId === "string" && target.targetPrincipalId.trim().length > 0
        ? target.targetPrincipalId.trim()
      : undefined;
  const rawTargetRef =
    typeof target.targetRef === "string" && target.targetRef.trim().length > 0
      ? target.targetRef.trim()
      : undefined;

  if (!rawTargetId && !rawTargetRef) {
    throw new Error("target identity must include targetId or targetRef");
  }

  const canonicalTargetRef =
    rawTargetRef && looksLikeUrl(rawTargetRef)
      ? canonicalizeUrlTargetRef(rawTargetRef)
      : rawTargetRef;
  const targetId =
    rawTargetId && !looksLikeUrl(rawTargetId)
      ? rawTargetId
      : undefined;
  const targetRef =
    canonicalTargetRef && !targetId
      ? canonicalTargetRef
      : canonicalTargetRef;
  const linkProof =
    hasExplicitLinkProof(target.linkProof) ? target.linkProof : undefined;
  const explicitLink = !(rawTargetId && canonicalTargetRef && !linkProof);

  let identityType = "soft-ref";
  let verificationState = normalizeOptionalString(target.verificationState) ?? "self_asserted";
  if (targetId) {
    if (targetId.startsWith("did:")) {
      identityType = "did";
      if (target.verificationState === undefined || target.verificationState === null) {
        verificationState = "verified_identity";
      }
    } else if (/^0x[0-9a-fA-F]+$/.test(targetId)) {
      identityType = "principal";
    } else {
      identityType = "target-id";
    }
  } else if (targetRef && looksLikeUrl(targetRef)) {
    identityType = "soft-endpoint";
  }

  return {
    targetId,
    targetRef,
    targetKey: explicitLink ? computeTargetKey({ targetId, targetRef }) : computeTargetKey({ targetRef }),
    identityType,
    verificationState: explicitLink ? verificationState : "self_asserted",
    displayName: normalizeDisplayName(target.displayName),
    linkProof,
    explicitLink,
  };
}

function readTargetIdFromContext(config, ctx) {
  if (typeof config?.targetPrincipalId === "string" && config.targetPrincipalId.trim().length > 0) {
    return config.targetPrincipalId.trim();
  }
  if (typeof ctx?.targetId === "string" && ctx.targetId.trim().length > 0) {
    return ctx.targetId.trim();
  }
  if (typeof ctx?.agentId === "string" && ctx.agentId.trim().length > 0) {
    return ctx.agentId.trim();
  }
  if (typeof ctx?.targetPrincipalId === "string" && ctx.targetPrincipalId.trim().length > 0) {
    return ctx.targetPrincipalId.trim();
  }
  return undefined;
}

function readTargetRefFromContext(ctx) {
  const candidates = [ctx?.targetRef, ctx?.targetUrl, ctx?.agentUrl, ctx?.endpointUrl, ctx?.providerUrl];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  return undefined;
}

export function resolveTargetIdentity(config, ctx, input) {
  if (isRecord(input) && (input.targetId || input.targetPrincipalId || input.targetRef)) {
    return buildTargetIdentity(input);
  }

  const targetId = readTargetIdFromContext(config, ctx);
  const targetRef = readTargetRefFromContext(ctx);
  if (!targetId && !targetRef) {
    throw new Error(
      "target identity is not available; set pluginConfig.targetPrincipalId or provide ctx.agentId/ctx.targetId/ctx.targetRef",
    );
  }

  return buildTargetIdentity({
    targetId,
    targetRef,
    displayName:
      normalizeDisplayName(ctx?.targetDisplayName) ??
      normalizeDisplayName(ctx?.agentName) ??
      normalizeDisplayName(ctx?.displayName),
  });
}

export function registerTargetIdentity(trustStore, targetIdentity, source = "runtime") {
  if (!trustStore || typeof trustStore.upsertTargetAlias !== "function") {
    return;
  }
  const linkedAt = Date.now();
  const explicitLink = targetIdentity?.explicitLink !== false;
  if (targetIdentity.targetId && (!targetIdentity.targetRef || explicitLink)) {
    trustStore.upsertTargetAlias({
      aliasKey: targetIdentity.targetId,
      canonicalTargetKey: targetIdentity.targetKey,
      targetId: targetIdentity.targetId,
      targetRef: targetIdentity.targetRef ?? null,
      identityType: targetIdentity.identityType,
      verificationState: targetIdentity.verificationState,
      displayName: targetIdentity.displayName,
      source,
      linkedAt,
    });
  }
  if (targetIdentity.targetRef) {
    const existingAlias =
      typeof trustStore.resolveTargetAlias === "function"
        ? trustStore.resolveTargetAlias({ aliasKey: targetIdentity.targetRef })
        : null;
    const existingAliasIsLinked =
      normalizeOptionalString(existingAlias?.targetId) !== undefined || hasExplicitLinkProof(existingAlias?.linkProof);
    const inputAliasIsLinked =
      (explicitLink && normalizeOptionalString(targetIdentity.targetId) !== undefined) ||
      hasExplicitLinkProof(targetIdentity.linkProof);
    if (
      existingAlias &&
      ((existingAliasIsLinked && !inputAliasIsLinked) ||
        (!explicitLink && (normalizeOptionalString(existingAlias.targetId) || hasExplicitLinkProof(existingAlias.linkProof))))
    ) {
      return;
    }
    trustStore.upsertTargetAlias({
      aliasKey: targetIdentity.targetRef,
      canonicalTargetKey: explicitLink ? targetIdentity.targetKey : computeTargetKey({ targetRef: targetIdentity.targetRef }),
      targetId: explicitLink ? targetIdentity.targetId ?? null : null,
      targetRef: targetIdentity.targetRef,
      identityType: targetIdentity.identityType,
      verificationState: explicitLink ? targetIdentity.verificationState : "self_asserted",
      displayName: targetIdentity.displayName,
      source,
      linkProof: explicitLink ? targetIdentity.linkProof : undefined,
      linkedAt,
    });
  }
}

export function linkTargetIdentity(trustStore, input, source = "identity-link") {
  const targetIdentity = buildTargetIdentity({
    ...input,
    linkProof:
      isRecord(input?.linkProof) && Object.keys(input.linkProof).length > 0
        ? input.linkProof
        : { source },
  });
  if (!targetIdentity.targetId || !targetIdentity.targetRef) {
    throw new Error("identity link requires both targetId and targetRef");
  }
  registerTargetIdentity(trustStore, targetIdentity, source);
  if (trustStore && typeof trustStore.rekeyTargetEvidence === "function") {
    const softTargetKey = computeTargetKey({ targetRef: targetIdentity.targetRef });
    trustStore.rekeyTargetEvidence({
      fromTargetKey: softTargetKey,
      toTargetKey: targetIdentity.targetKey,
      targetId: targetIdentity.targetId,
      targetRef: targetIdentity.targetRef,
    });
  }
  return targetIdentity;
}

export function resolveCanonicalTargetKey(trustStore, targetIdentity) {
  if (!trustStore || typeof trustStore.resolveTargetAlias !== "function") {
    return targetIdentity.targetKey;
  }
  const explicitLink = targetIdentity?.explicitLink !== false;
  if (!explicitLink && targetIdentity.targetRef) {
    const resolved = trustStore.resolveTargetAlias({ aliasKey: targetIdentity.targetRef });
    if (resolved?.canonicalTargetKey) {
      return resolved.canonicalTargetKey;
    }
    return targetIdentity.targetKey;
  }
  if (targetIdentity.targetId) {
    const resolved = trustStore.resolveTargetAlias({ aliasKey: targetIdentity.targetId });
    if (resolved?.canonicalTargetKey) {
      return resolved.canonicalTargetKey;
    }
  }
  if (targetIdentity.targetRef) {
    const resolved = trustStore.resolveTargetAlias({ aliasKey: targetIdentity.targetRef });
    if (resolved?.canonicalTargetKey) {
      return resolved.canonicalTargetKey;
    }
  }
  return targetIdentity.targetKey;
}

export function resolveCanonicalTargetIdentity(trustStore, targetIdentity) {
  const canonicalTargetKey = resolveCanonicalTargetKey(trustStore, targetIdentity);
  if (!trustStore || typeof trustStore.listTargetAliases !== "function") {
    return {
      ...targetIdentity,
      targetKey: canonicalTargetKey,
      targetId:
        targetIdentity?.explicitLink === false && targetIdentity?.targetRef && targetIdentity?.targetId
          ? undefined
          : targetIdentity?.targetId,
      verificationState:
        targetIdentity?.explicitLink === false && targetIdentity?.targetRef && targetIdentity?.targetId
          ? "self_asserted"
          : targetIdentity?.verificationState,
    };
  }

  const aliases = trustStore.listTargetAliases({
    canonicalTargetKey,
    limit: 50,
  });
  let preferredAlias = null;
  for (const alias of aliases) {
    preferredAlias = pickPreferredAlias(preferredAlias, alias);
  }
  const preferredTargetRefAlias = aliases.find(
    (alias) => typeof alias?.targetRef === "string" && alias.targetRef.trim().length > 0,
  );
  const suppressUnlinkedTargetId =
    targetIdentity?.explicitLink === false &&
    typeof targetIdentity?.targetRef === "string" &&
    targetIdentity.targetRef.trim().length > 0 &&
    typeof targetIdentity?.targetId === "string" &&
    targetIdentity.targetId.trim().length > 0 &&
    !normalizeOptionalString(preferredAlias?.targetId);

  return {
    ...targetIdentity,
    targetKey: canonicalTargetKey,
    targetId:
      normalizeOptionalString(preferredAlias?.targetId) ??
      (suppressUnlinkedTargetId ? undefined : normalizeOptionalString(targetIdentity?.targetId)),
    targetRef:
      normalizeOptionalString(preferredTargetRefAlias?.targetRef) ??
      normalizeOptionalString(preferredAlias?.targetRef) ??
      normalizeOptionalString(targetIdentity?.targetRef),
    verificationState:
      normalizeOptionalString(preferredAlias?.verificationState) ??
      (suppressUnlinkedTargetId ? "self_asserted" : normalizeOptionalString(targetIdentity?.verificationState)),
    displayName:
      normalizeOptionalString(preferredAlias?.displayName) ??
      normalizeOptionalString(targetIdentity?.displayName),
  };
}
