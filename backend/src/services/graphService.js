import mongoose from 'mongoose';
import { Investigation } from '../models/Investigation.js';
import { ExtractedEntity } from '../models/ExtractedEntity.js';
import { ScamIncident } from '../models/ScamIncident.js';
import { getDatabaseStatus } from '../config/db.js';
import { ApiError } from '../utils/ApiError.js';

const OVERVIEW_INVESTIGATION_CAP = 25;
const OVERVIEW_ENTITY_CAP = 50;
const SINGLE_RELATED_INV_CAP = 15;

const NODE_TYPE_MAP = {
  INDIAN_MOBILE: 'phone',
  PHONE: 'phone',
  PHONE_NUMBER: 'phone',
  EMAIL: 'email',
  UPI_ID: 'upi_id',
  PAYMENT_HANDLE: 'upi_id',
  BANK_ACCOUNT: 'bank_account',
  IFSC_CODE: 'bank_account',
  CARD_NUMBER: 'bank_account',
  DOMAIN: 'domain',
  URL: 'url',
  SHORTENED_URL: 'url',
  IP_ADDRESS: 'ip_address',
  IMPERSONATED_ENTITY: 'impersonated_organization',
  BRAND: 'impersonated_organization',
  CRYPTO_WALLET: 'crypto_wallet',
};

const SENSITIVE_RAW_TYPES = new Set([
  'INDIAN_MOBILE',
  'PHONE',
  'PHONE_NUMBER',
  'EMAIL',
  'UPI_ID',
  'PAYMENT_HANDLE',
  'BANK_ACCOUNT',
  'CARD_NUMBER',
]);

function assertDatabaseConnected() {
  if (getDatabaseStatus() !== 'connected') {
    throw new ApiError(
      503,
      'Database is currently unavailable. Please verify MongoDB connectivity.'
    );
  }
}

function buildIdLookupQuery(id) {
  if (mongoose.Types.ObjectId.isValid(id)) {
    return { $or: [{ _id: id }, { investigationId: id }] };
  }
  return { investigationId: id };
}

export function mapEntityTypeToNodeType(rawType) {
  return NODE_TYPE_MAP[String(rawType || '').toUpperCase()] || 'domain';
}

export function maskSensitiveValue(rawType, rawValue) {
  const value = String(rawValue || '').trim();
  if (!value) return '';

  const type = String(rawType || '').toUpperCase();
  if (!SENSITIVE_RAW_TYPES.has(type)) {
    return value;
  }

  if (type === 'CARD_NUMBER') {
    if (value.includes('*')) return value;
    const digits = value.replace(/\D/g, '');
    return digits.length >= 4 ? `****-****-****-${digits.slice(-4)}` : '****';
  }

  if (type === 'BANK_ACCOUNT') {
    const digits = value.replace(/\D/g, '');
    if (digits.length <= 4) return '****';
    return `${'*'.repeat(Math.max(4, digits.length - 4))}${digits.slice(-4)}`;
  }

  if (type === 'INDIAN_MOBILE' || type === 'PHONE' || type === 'PHONE_NUMBER') {
    const digits = value.replace(/\D/g, '');
    if (digits.length <= 4) return '****';
    const prefix = value.startsWith('+') ? `+${digits.slice(0, Math.min(2, digits.length - 4))}` : '';
    const last4 = digits.slice(-4);
    const hiddenCount = Math.max(3, digits.length - (prefix ? prefix.length - 1 : 0) - 4);
    return `${prefix}${'*'.repeat(hiddenCount)}${last4}`;
  }

  if (type === 'EMAIL' || type === 'UPI_ID' || type === 'PAYMENT_HANDLE') {
    const atIndex = value.indexOf('@');
    if (atIndex > 0) {
      const local = value.slice(0, atIndex);
      const domain = value.slice(atIndex + 1);
      const maskedLocal =
        local.length <= 2
          ? `${local.charAt(0)}*`
          : `${local.slice(0, 2)}${'*'.repeat(Math.min(5, Math.max(2, local.length - 2)))}`;
      return `${maskedLocal}@${domain}`;
    }
    if (value.length > 4) {
      return `${value.slice(0, 2)}***${value.slice(-1)}`;
    }
    return '***';
  }

  return value;
}

function truncateLabel(text, max = 30) {
  const str = String(text || '');
  return str.length > max ? `${str.slice(0, max - 1)}…` : str;
}

function normalizeKey(rawType, rawValue) {
  const nodeType = mapEntityTypeToNodeType(rawType);
  let val = String(rawValue || '').trim().toLowerCase();
  if (nodeType === 'phone') {
    val = val.replace(/\D/g, '');
  }
  return `${nodeType}::${val}`;
}

function buildInvestigationNode(inv, { isCurrent = false } = {}) {
  return {
    id: `inv:${inv.investigationId}`,
    type: isCurrent ? 'investigation' : 'related_investigation',
    label: inv.investigationId,
    value: inv.investigationId,
    metadata: {
      investigationId: inv.investigationId,
      objectId: String(inv._id),
      communicationSource: inv.communicationSource,
      threatScore: inv.threatScore,
      threatSeverity: inv.threatSeverity,
      riskCategory: inv.riskCategory,
      createdAt: inv.createdAt,
      isCurrent,
      entityCount: Array.isArray(inv.extractedEntities) ? inv.extractedEntities.length : 0,
      matchCount: Array.isArray(inv.historicalMatches) ? inv.historicalMatches.length : 0,
    },
  };
}

function buildIncidentNode(incident) {
  const incidentId = incident.incidentId;
  return {
    id: `inc:${incidentId}`,
    type: 'historical_incident',
    label: incidentId,
    value: incidentId,
    metadata: {
      incidentId,
      incidentTitle: incident.incidentTitle,
      scamCategory: incident.scamCategory,
      severity: incident.severity || 'HIGH',
      isDemoData: Boolean(incident.isDemoData),
      demoLabel:
        incident.demoLabel ||
        (incident.isDemoData ? 'DEMONSTRATION DATA - FICTIONAL SCAM INCIDENT' : ''),
      timestamp: incident.timestamp || incident.createdAt || null,
    },
  };
}

function addOrMergeEdge(edgeMap, edge) {
  const key = `${edge.source}-->${edge.target}::${edge.relation}`;
  const existing = edgeMap.get(key);
  if (existing) {
    existing.sharedCount = Math.max(existing.sharedCount || 1, edge.sharedCount || 1);
    existing.isHighlighted = Boolean(existing.isHighlighted || edge.isHighlighted);
    if (edge.sharedEntities?.length) {
      const merged = new Set([
        ...(existing.sharedEntities || []),
        ...edge.sharedEntities,
      ]);
      existing.sharedEntities = Array.from(merged);
      if (existing.relation === 'SHARES_ENTITY' && existing.sharedEntities.length > 1) {
        existing.label = `Shares ${existing.sharedEntities.length} entities`;
        existing.sharedCount = existing.sharedEntities.length;
      }
    }
    return;
  }
  edgeMap.set(key, { ...edge });
}

export async function getInvestigationGraph(id) {
  assertDatabaseConnected();

  const investigation = await Investigation.findOne(buildIdLookupQuery(id)).lean();
  if (!investigation) {
    throw new ApiError(404, `Investigation not found: ${id}`);
  }

  const nodeMap = new Map();
  const edgeMap = new Map();

  const rootNode = buildInvestigationNode(investigation, { isCurrent: true });
  nodeMap.set(rootNode.id, rootNode);

  // Pull linked ExtractedEntity records from MongoDB
  const linkedEntities = await ExtractedEntity.find({
    linkedInvestigations: investigation._id,
  })
    .populate(
      'linkedInvestigations',
      'investigationId communicationSource threatScore threatSeverity riskCategory createdAt extractedEntities historicalMatches'
    )
    .populate(
      'linkedIncidents',
      'incidentId incidentTitle scamCategory severity isDemoData demoLabel timestamp'
    )
    .lean();

  const entityDocByKey = new Map();
  for (const entDoc of linkedEntities) {
    const key = normalizeKey(entDoc.type, entDoc.value || entDoc.displayValue);
    entityDocByKey.set(key, entDoc);
  }

  // Also ensure any historicalMatch incidentRefs are resolved for full metadata
  const historicalMatches = Array.isArray(investigation.historicalMatches)
    ? investigation.historicalMatches
    : [];
  const incidentIdsFromMatches = historicalMatches.map((m) => m.incidentId).filter(Boolean);
  const incidentDocs = incidentIdsFromMatches.length
    ? await ScamIncident.find({ incidentId: { $in: incidentIdsFromMatches } })
        .select('incidentId incidentTitle scamCategory severity isDemoData demoLabel timestamp')
        .lean()
    : [];
  const incidentDocById = new Map(incidentDocs.map((doc) => [doc.incidentId, doc]));

  // Build entity nodes from the investigation's extractedEntities + ExtractedEntity docs
  const entityNodeByKey = new Map();
  const rawEntities = Array.isArray(investigation.extractedEntities)
    ? investigation.extractedEntities
    : [];

  let relatedInvestigationCount = 0;

  for (const rawEntity of rawEntities) {
    const key = normalizeKey(
      rawEntity.entityType,
      rawEntity.normalizedValue || rawEntity.originalValue
    );
    const entDoc = entityDocByKey.get(key);
    const nodeType = mapEntityTypeToNodeType(rawEntity.entityType);
    const rawValue = entDoc?.displayValue || rawEntity.normalizedValue || rawEntity.originalValue;
    const maskedValue = maskSensitiveValue(rawEntity.entityType, rawValue);
    const isSensitive = SENSITIVE_RAW_TYPES.has(String(rawEntity.entityType || '').toUpperCase());

    const relatedInvs = (entDoc?.linkedInvestigations || []).filter(
      (rel) => rel && String(rel._id) !== String(investigation._id) && rel.investigationId
    );
    const linkedIncs = entDoc?.linkedIncidents || [];
    const totalOccurrences = Math.max(
      1,
      Number(entDoc?.occurrenceCount) || 1,
      relatedInvs.length + 1
    );

    const nodeId = `ent:${entDoc?.entityId || key}`;
    const entityNode = {
      id: nodeId,
      type: nodeType,
      label: truncateLabel(maskedValue),
      value: maskedValue,
      metadata: {
        entityId: entDoc?.entityId || null,
        rawType: rawEntity.entityType,
        masked: isSensitive,
        detectionMethod: rawEntity.detectionMethod || entDoc?.detectionMethod || '',
        confidence: rawEntity.confidence ?? entDoc?.confidence ?? 85,
        occurrenceCount: totalOccurrences,
        extractedFrom: [investigation.investigationId],
        linkedInvestigations: [
          investigation.investigationId,
          ...relatedInvs.map((r) => r.investigationId),
        ],
        linkedIncidents: linkedIncs.map((inc) => inc.incidentId).filter(Boolean),
        isShared: relatedInvs.length > 0 || linkedIncs.length > 0,
      },
    };

    nodeMap.set(nodeId, entityNode);
    entityNodeByKey.set(key, entityNode);

    addOrMergeEdge(edgeMap, {
      id: `edge:${rootNode.id}->${nodeId}`,
      source: rootNode.id,
      target: nodeId,
      relation: rawEntity.entityType === 'IMPERSONATED_ENTITY' ? 'IMPERSONATES' : 'EXTRACTED',
      label: rawEntity.entityType === 'IMPERSONATED_ENTITY' ? 'Impersonates' : 'Extracted',
      isHighlighted: relatedInvs.length > 0,
      sharedCount: relatedInvs.length > 0 ? relatedInvs.length + 1 : 1,
    });

    // Investigation -> related investigations sharing this normalized entity
    for (const relInv of relatedInvs) {
      const relNodeId = `inv:${relInv.investigationId}`;
      if (!nodeMap.has(relNodeId)) {
        if (relatedInvestigationCount >= SINGLE_RELATED_INV_CAP) continue;
        nodeMap.set(relNodeId, buildInvestigationNode(relInv, { isCurrent: false }));
        relatedInvestigationCount += 1;
      }
      addOrMergeEdge(edgeMap, {
        id: `edge:${rootNode.id}->${relNodeId}`,
        source: rootNode.id,
        target: relNodeId,
        relation: 'SHARES_ENTITY',
        label: `Shares ${maskedValue}`,
        sharedEntities: [maskedValue],
        isHighlighted: true,
        sharedCount: 2,
      });
    }

    // Entity -> historical incidents linked directly on ExtractedEntity
    for (const inc of linkedIncs) {
      if (!inc?.incidentId) continue;
      const incNode = buildIncidentNode(inc);
      if (!nodeMap.has(incNode.id)) {
        nodeMap.set(incNode.id, incNode);
      }
      addOrMergeEdge(edgeMap, {
        id: `edge:${nodeId}->${incNode.id}`,
        source: nodeId,
        target: incNode.id,
        relation: 'MATCHED_INCIDENT',
        label: 'Matches incident',
        isHighlighted: true,
        sharedCount: 2,
      });
    }
  }

  // Also link entities to historicalMatches recorded on the investigation
  for (const match of historicalMatches) {
    if (!match?.incidentId) continue;
    const fullInc = incidentDocById.get(match.incidentId) || match;
    const incNode = buildIncidentNode(fullInc);
    if (!nodeMap.has(incNode.id)) {
      nodeMap.set(incNode.id, incNode);
    }

    const matchedEntries =
      Array.isArray(match.matchedEntities) && match.matchedEntities.length > 0
        ? match.matchedEntities
        : (match.matchedIdentifiers || []).map((value) => ({ value, entityType: '' }));

    for (const entry of matchedEntries) {
      let targetEntityNode = null;
      if (entry.entityType) {
        targetEntityNode = entityNodeByKey.get(normalizeKey(entry.entityType, entry.value));
      }
      if (!targetEntityNode) {
        const entryNorm = String(entry.value || '').trim().toLowerCase();
        const entryDigits = entryNorm.replace(/\D/g, '');
        for (const [k, candidateNode] of entityNodeByKey.entries()) {
          const [, keyVal] = k.split('::');
          if (keyVal === entryNorm || (entryDigits.length >= 7 && keyVal === entryDigits)) {
            targetEntityNode = candidateNode;
            break;
          }
        }
      }

      if (targetEntityNode) {
        targetEntityNode.metadata.isShared = true;
        if (!targetEntityNode.metadata.linkedIncidents.includes(match.incidentId)) {
          targetEntityNode.metadata.linkedIncidents.push(match.incidentId);
        }
        addOrMergeEdge(edgeMap, {
          id: `edge:${targetEntityNode.id}->${incNode.id}`,
          source: targetEntityNode.id,
          target: incNode.id,
          relation: 'MATCHED_INCIDENT',
          label: `Matches (${match.similarityScore || 70}%)`,
          isHighlighted: true,
          sharedCount: Math.max(2, Number(entry.sharedIncidentCount) || 2),
        });
      }
    }
  }

  const nodes = Array.from(nodeMap.values());
  const edges = Array.from(edgeMap.values());

  return {
    mode: 'investigation',
    investigationId: investigation.investigationId,
    nodes,
    edges,
    stats: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      entityCount: rawEntities.length,
      historicalMatchCount: nodes.filter((n) => n.type === 'historical_incident').length,
      relatedInvestigationCount: nodes.filter((n) => n.type === 'related_investigation').length,
    },
  };
}

export async function getGraphOverview({ limit = OVERVIEW_INVESTIGATION_CAP } = {}) {
  assertDatabaseConnected();

  const cappedLimit = Math.min(OVERVIEW_INVESTIGATION_CAP, Math.max(1, Number(limit) || 25));
  const investigations = await Investigation.find()
    .sort({ createdAt: -1 })
    .limit(cappedLimit)
    .lean();

  if (investigations.length === 0) {
    return {
      mode: 'overview',
      nodes: [],
      edges: [],
      stats: {
        nodeCount: 0,
        edgeCount: 0,
        investigationCount: 0,
        entityCount: 0,
        historicalMatchCount: 0,
        sharedEntityCount: 0,
        cappedAt: cappedLimit,
      },
    };
  }

  const invObjectIds = investigations.map((inv) => inv._id);
  const invIdSet = new Set(invObjectIds.map((oid) => String(oid)));
  const invByObjectId = new Map(investigations.map((inv) => [String(inv._id), inv]));

  // Pull entities linked to the latest 25 investigations; prioritize entities shared by >= 2 records
  const rawEntities = await ExtractedEntity.find({
    linkedInvestigations: { $in: invObjectIds },
  })
    .populate(
      'linkedIncidents',
      'incidentId incidentTitle scamCategory severity isDemoData demoLabel timestamp'
    )
    .sort({ occurrenceCount: -1, riskScore: -1 })
    .limit(120)
    .lean();

  const scoredEntities = rawEntities
    .map((ent) => {
      const inWindowInvs = (ent.linkedInvestigations || []).filter((oid) =>
        invIdSet.has(String(oid))
      );
      return {
        ent,
        inWindowInvs,
        score: inWindowInvs.length * 10 + (ent.linkedIncidents?.length || 0) * 8 + (ent.riskScore || 0) / 100,
      };
    })
    .sort((a, b) => b.score - a.score)
    .slice(0, OVERVIEW_ENTITY_CAP);

  const nodeMap = new Map();
  const edgeMap = new Map();

  for (const inv of investigations) {
    const node = buildInvestigationNode(inv, { isCurrent: false });
    node.type = 'investigation';
    nodeMap.set(node.id, node);
  }

  const entityNodeByKey = new Map();
  let sharedEntityCount = 0;

  for (const { ent, inWindowInvs } of scoredEntities) {
    const nodeType = mapEntityTypeToNodeType(ent.type);
    const maskedValue = maskSensitiveValue(ent.type, ent.displayValue || ent.value);
    const isSensitive = SENSITIVE_RAW_TYPES.has(String(ent.type || '').toUpperCase());
    const linkedIncs = ent.linkedIncidents || [];
    const isShared = inWindowInvs.length > 1 || linkedIncs.length > 0;
    if (isShared) sharedEntityCount += 1;

    const nodeId = `ent:${ent.entityId}`;
    const invLabels = inWindowInvs
      .map((oid) => invByObjectId.get(String(oid))?.investigationId)
      .filter(Boolean);

    const entityNode = {
      id: nodeId,
      type: nodeType,
      label: truncateLabel(maskedValue),
      value: maskedValue,
      metadata: {
        entityId: ent.entityId,
        rawType: ent.type,
        masked: isSensitive,
        detectionMethod: ent.detectionMethod || '',
        confidence: ent.confidence ?? 85,
        occurrenceCount: ent.occurrenceCount || inWindowInvs.length || 1,
        extractedFrom: invLabels,
        linkedInvestigations: invLabels,
        linkedIncidents: linkedIncs.map((inc) => inc.incidentId).filter(Boolean),
        isShared,
      },
    };

    nodeMap.set(nodeId, entityNode);
    entityNodeByKey.set(normalizeKey(ent.type, ent.value || ent.displayValue), entityNode);

    for (const invLabel of invLabels) {
      addOrMergeEdge(edgeMap, {
        id: `edge:inv:${invLabel}->${nodeId}`,
        source: `inv:${invLabel}`,
        target: nodeId,
        relation: ent.type === 'IMPERSONATED_ENTITY' ? 'IMPERSONATES' : 'EXTRACTED',
        label: ent.type === 'IMPERSONATED_ENTITY' ? 'Impersonates' : 'Extracted',
        isHighlighted: isShared,
        sharedCount: inWindowInvs.length,
      });
    }

    // Connect pairs of investigations sharing this entity (capped per entity to avoid O(n^2) clutter)
    for (let i = 0; i < Math.min(invLabels.length, 6); i += 1) {
      for (let j = i + 1; j < Math.min(invLabels.length, 6); j += 1) {
        addOrMergeEdge(edgeMap, {
          id: `edge:inv:${invLabels[i]}->inv:${invLabels[j]}`,
          source: `inv:${invLabels[i]}`,
          target: `inv:${invLabels[j]}`,
          relation: 'SHARES_ENTITY',
          label: `Shares ${maskedValue}`,
          sharedEntities: [maskedValue],
          isHighlighted: true,
          sharedCount: 2,
        });
      }
    }

    for (const inc of linkedIncs) {
      if (!inc?.incidentId) continue;
      const incNode = buildIncidentNode(inc);
      if (!nodeMap.has(incNode.id)) {
        nodeMap.set(incNode.id, incNode);
      }
      addOrMergeEdge(edgeMap, {
        id: `edge:${nodeId}->${incNode.id}`,
        source: nodeId,
        target: incNode.id,
        relation: 'MATCHED_INCIDENT',
        label: 'Matches incident',
        isHighlighted: true,
        sharedCount: 2,
      });
    }
  }

  // Also ensure historicalMatches from the latest 25 investigations link cleanly
  const matchIncidentIds = Array.from(
    new Set(
      investigations.flatMap((inv) =>
        (inv.historicalMatches || []).map((m) => m.incidentId).filter(Boolean)
      )
    )
  );
  if (matchIncidentIds.length > 0) {
    const incDocs = await ScamIncident.find({ incidentId: { $in: matchIncidentIds } })
      .select('incidentId incidentTitle scamCategory severity isDemoData demoLabel timestamp')
      .lean();
    const incDocById = new Map(incDocs.map((d) => [d.incidentId, d]));

    for (const inv of investigations) {
      for (const match of inv.historicalMatches || []) {
        const incDoc = incDocById.get(match.incidentId) || match;
        if (!incDoc?.incidentId) continue;
        const incNode = buildIncidentNode(incDoc);
        if (!nodeMap.has(incNode.id)) {
          nodeMap.set(incNode.id, incNode);
        }

        const matchedEntries =
          Array.isArray(match.matchedEntities) && match.matchedEntities.length > 0
            ? match.matchedEntities
            : (match.matchedIdentifiers || []).map((value) => ({ value, entityType: '' }));

        let linkedToEntity = false;
        for (const entry of matchedEntries) {
          const entryNorm = String(entry.value || '').trim().toLowerCase();
          const entryDigits = entryNorm.replace(/\D/g, '');
          for (const [k, candidateNode] of entityNodeByKey.entries()) {
            const [, keyVal] = k.split('::');
            if (keyVal === entryNorm || (entryDigits.length >= 7 && keyVal === entryDigits)) {
              linkedToEntity = true;
              if (!candidateNode.metadata.linkedIncidents.includes(incDoc.incidentId)) {
                candidateNode.metadata.linkedIncidents.push(incDoc.incidentId);
              }
              candidateNode.metadata.isShared = true;
              addOrMergeEdge(edgeMap, {
                id: `edge:${candidateNode.id}->${incNode.id}`,
                source: candidateNode.id,
                target: incNode.id,
                relation: 'MATCHED_INCIDENT',
                label: 'Matches incident',
                isHighlighted: true,
                sharedCount: 2,
              });
            }
          }
        }

        if (!linkedToEntity) {
          addOrMergeEdge(edgeMap, {
            id: `edge:inv:${inv.investigationId}->${incNode.id}`,
            source: `inv:${inv.investigationId}`,
            target: incNode.id,
            relation: 'MATCHED_INCIDENT',
            label: 'Matches incident',
            isHighlighted: true,
            sharedCount: 2,
          });
        }
      }
    }
  }

  const nodes = Array.from(nodeMap.values());
  const edges = Array.from(edgeMap.values());

  return {
    mode: 'overview',
    nodes,
    edges,
    stats: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      investigationCount: investigations.length,
      entityCount: nodes.filter((n) => n.id.startsWith('ent:')).length,
      historicalMatchCount: nodes.filter((n) => n.type === 'historical_incident').length,
      sharedEntityCount,
      cappedAt: cappedLimit,
    },
  };
}
