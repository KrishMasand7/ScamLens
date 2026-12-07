import { ScamIncident } from '../models/ScamIncident.js';
import { getDatabaseStatus } from '../config/db.js';

/**
 * Explainable Threat Detection & Heuristic Scoring Engine (ScamLens AI)
 *
 * Pure deterministic rule + historical identifier matching engine (no LLM used for scoring).
 * Uses 5 non-overlapping scoring buckets totaling 100 points to prevent double-counting:
 *   - URGENCY_AND_THREAT:         max 20 pts
 *   - SUSPICIOUS_PAYMENT_DEMAND:  max 20 pts
 *   - SUSPICIOUS_URL_INDICATORS:  max 25 pts
 *   - HISTORICAL_IDENTIFIER_MATCH:max 25 pts
 *   - IMPERSONATION_INDICATORS:   max 10 pts
 */

export const SCORING_BUCKETS = {
  URGENCY_AND_THREAT: { maxPoints: 20, label: 'Urgency & Threat Language' },
  SUSPICIOUS_PAYMENT_DEMAND: { maxPoints: 20, label: 'Suspicious Payment Demand' },
  SUSPICIOUS_URL_INDICATORS: { maxPoints: 25, label: 'Suspicious URL Indicators' },
  HISTORICAL_IDENTIFIER_MATCH: { maxPoints: 25, label: 'Historical Identifier Match' },
  IMPERSONATION_INDICATORS: { maxPoints: 10, label: 'Impersonation Indicators' },
};

const OFFICIAL_SAFE_DOMAINS = new Set([
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'kotak.com',
  'pnbindia.in',
  'bankofbaroda.in',
  'rbi.org.in',
  'incometax.gov.in',
  'uidai.gov.in',
  'epfindia.gov.in',
  'npci.org.in',
  'indiapost.gov.in',
  'bescom.co.in',
  'mahadiscom.in',
  'tatapower.com',
  'paypal.com',
  'phonepe.com',
  'paytm.com',
  'amazon.in',
  'amazon.com',
  'dhl.com',
  'fedex.com',
  'bluedart.com',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'info',
  'biz',
  'online',
  'site',
  'shop',
  'club',
  'click',
  'link',
  'verify',
  'secure',
  'support',
  'vip',
  'live',
  'win',
  'loan',
  'icu',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'test',
  'example',
]);

export function mapScoreToSeverity(score) {
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

function bucketPointsToContribution(points) {
  if (points >= 20) return 'HIGH';
  if (points >= 10) return 'MEDIUM';
  return 'LOW';
}

function isOfficialDomain(domain = '') {
  const clean = domain.toLowerCase().replace(/^www\./, '');
  if (OFFICIAL_SAFE_DOMAINS.has(clean)) return true;
  for (const official of OFFICIAL_SAFE_DOMAINS) {
    if (clean.endsWith(`.${official}`)) return true;
  }
  return false;
}

/**
 * Checks if text resembles a standard informational bank/transaction alert without scam lures.
 */
function detectLegitimateTransactionalContext(text, identifiers) {
  const isInformationalTxn =
    /\b(debited\s+(?:from|for)|credited\s+(?:to|with)|available\s+balance|avail\s+bal|stmt\s+generated|statement\s+is\s+ready|upi\s+ref\s*(?:no)?|if\s+not\s+done\s+by\s+you|do\s+not\s+share\s+(?:your\s+)?(?:otp|pin)|as\s+per\s+your\s+request|on\s+your\s+request|nearest\s+(?:sbi|hdfc|icici|bank)?\s*branch)\b/i.test(
      text
    );

  const hasSuspiciousDomains = (identifiers.domains || []).some(
    (d) => !isOfficialDomain(d)
  );
  const hasShortenedUrls = (identifiers.shortenedUrls || []).length > 0;
  const hasApkMention = /\.apk\b|\binstall\s+apk\b/i.test(text);

  return isInformationalTxn && !hasSuspiciousDomains && !hasShortenedUrls && !hasApkMention;
}

const PATTERN_RULES = [
  // 1. Electricity disconnection threats
  {
    code: 'ELECTRICITY_DISCONNECTION_THREAT',
    indicatorName: 'Electricity Disconnection Threat',
    description:
      'Threatens imminent power or electricity disconnection due to an unpaid bill to coerce immediate payment or callback.',
    bucket: 'URGENCY_AND_THREAT',
    pattern:
      /\b(?:electricity|power\s*(?:supply)?|meter|bescom|msedcl|mahavitaran|tata\s*power|bses|tangedco|uppcl|cesc|kseb)\b[\s\S]{0,120}\b(?:disconnect(?:ed|ion)?|cut\s+off|power\s+cut|unpaid\s+bill|update\s+bill)\b|\b(?:disconnect(?:ed|ion)?|power\s+cut)\b[\s\S]{0,120}\b(?:electricity|power\s*(?:supply)?|bill|meter|tonight|today)\b/i,
  },
  // 2. Fake account suspension notifications
  {
    code: 'FAKE_ACCOUNT_SUSPENSION',
    indicatorName: 'Fake Account Suspension Notification',
    description:
      'Claims an account, SIM, or card is suspended, blocked, or frozen to pressure the recipient into taking urgent action.',
    bucket: 'URGENCY_AND_THREAT',
    pattern:
      /\b(?:account|card|upi|wallet|sim|netbanking|yono|service)\b[\s\S]{0,60}\b(?:suspended|blocked|frozen|locked|deactivated|hold|terminated|disabled)\b(?![\s\S]{0,40}\b(?:call\s+official\s+helpline|visit\s+nearest\s+branch)\b)/i,
  },
  // 3. Urgency and fear-based manipulation
  {
    code: 'URGENCY_FEAR_MANIPULATION',
    indicatorName: 'Urgency & Fear-Based Manipulation',
    description:
      'Uses tight deadlines, legal threats, or alarmist language to bypass rational verification.',
    bucket: 'URGENCY_AND_THREAT',
    pattern:
      /\b(?:urgent(?:ly)?|act\s+(?:fast|now|immediately)|within\s+(?:\d+\s*(?:hours?|hrs?|minutes?|mins?))|final\s+(?:notice|warning)|legal\s+action|arrest\s+warrant|police\s+case|cyber\s+cell\s+notice|disconnect\s+tonight|verify\s+immediately)\b/i,
  },
  // 4. Bank KYC update scams
  {
    code: 'BANK_KYC_UPDATE_SCAM',
    indicatorName: 'Bank KYC Update Scam Pattern',
    description:
      'Solicits KYC, PAN, or Aadhaar re-verification via an external link, unverified phone number, or messaging app.',
    bucket: 'IMPERSONATION_INDICATORS',
    pattern:
      /\b(?:kyc|re-?kyc|pan\s*(?:card)?\s*update|aadhaar\s*update)\b[\s\S]{0,90}\b(?:pending|expired|update|verify|complete|link|click|call|suspend|block)\b/i,
  },
  // 5. Government subsidy impersonation
  {
    code: 'GOVT_SUBSIDY_IMPERSONATION',
    indicatorName: 'Government Subsidy / Welfare Impersonation',
    description:
      'Impersonates a government department, tax agency, or welfare subsidy scheme to lure claims or collect processing fees.',
    bucket: 'IMPERSONATION_INDICATORS',
    pattern:
      /\b(?:pm\s*kisan|pm\s*awas|govt\.?\s*subsidy|government\s*(?:subsidy|grant|scheme|yojana)|free\s*laptop\s*scheme|lpg\s*subsidy|tax\s*refund\s*(?:approved|claim)|income\s*tax\s*refund)\b/i,
  },
  // 6. Lottery and prize scams
  {
    code: 'LOTTERY_PRIZE_SCAM',
    indicatorName: 'Lottery & Prize Scam',
    description:
      'Claims an unsolicited lottery, jackpot, or lucky-draw prize win often paired with PII or fee demands.',
    bucket: 'SUSPICIOUS_PAYMENT_DEMAND',
    pattern:
      /\b(?:congratulations|you\s+have\s+won|won\s+(?:a\s+)?(?:lottery|jackpot|prize|lucky\s*draw|kbc)|claim\s+(?:your\s+)?prize|lucky\s+winner|sweepstakes)\b/i,
  },
  // 7. Fake investment opportunities
  {
    code: 'FAKE_INVESTMENT_SCAM',
    indicatorName: 'Fake Investment / Guaranteed Return Scheme',
    description:
      'Promises unrealistic, risk-free, or guaranteed financial/crypto returns to solicit deposits.',
    bucket: 'SUSPICIOUS_PAYMENT_DEMAND',
    pattern:
      /\b(?:guaranteed\s+(?:returns?|profit|roi)|double\s+your\s+(?:money|deposit|btc|eth|crypto)|risk-?free\s+(?:trading|investment)|earn\s+(?:rs\.?|₹|\$)\s?\d{3,}\s*(?:daily|per\s*day|weekly)|vip\s+(?:trading|crypto)\s+signals|35%\s+weekly)\b/i,
  },
  // 8. Fake courier delivery charges
  {
    code: 'FAKE_COURIER_DELIVERY_CHARGE',
    indicatorName: 'Fake Courier Delivery / Customs Fee Scam',
    description:
      'Claims a parcel is held at customs or warehouse and demands a small clearance or redelivery fee.',
    bucket: 'SUSPICIOUS_PAYMENT_DEMAND',
    pattern:
      /\b(?:parcel|package|courier|consignment|shipment)\b[\s\S]{0,90}\b(?:held\s+at\s+customs|customs\s*(?:fee|duty|clearance)|redelivery\s*fee|delivery\s*charge|clearance\s*fee|pay\s*(?:rs\.?|₹|\$)\s?\d+)\b/i,
  },
  // 9. Suspicious payment demands
  {
    code: 'SUSPICIOUS_PAYMENT_DEMAND',
    indicatorName: 'Suspicious Payment / Fee / Credential Demand',
    description:
      'Requests upfront fees, gift card codes, wire transfers, UPI PIN entry to receive money, or direct crypto transfers.',
    bucket: 'SUSPICIOUS_PAYMENT_DEMAND',
    pattern:
      /\b(?:processing\s+fee|registration\s+fee|refundable\s+deposit|security\s+deposit|gift\s*card|redemption\s+code|wire\s+transfer|send\s+(?:btc|eth|usdt|crypto)|enter\s+(?:your\s+)?upi\s*pin\s+to\s+(?:receive|claim)|approve\s+upi\s+request\s+to\s+get|confirm\s+(?:your\s+)?(?:password|otp|pin|cvv|seed\s*phrase))\b/i,
  },
  // 10. APK download requests
  {
    code: 'APK_DOWNLOAD_REQUEST',
    indicatorName: 'Suspicious APK Download Request',
    description:
      'Instructs the recipient to download or install an Android APK file outside official app stores (common banking malware vector).',
    bucket: 'SUSPICIOUS_URL_INDICATORS',
    pattern:
      /\b(?:download|install|open)\b[\s\S]{0,45}\b(?:[a-z0-9_.-]+\.apk|apk\s*(?:file|app|link)|anydesk|teamviewer|quicksupport)\b|\b[a-z0-9_.-]+\.apk\b/i,
  },
];

/**
 * Queries historical ScamIncident records in MongoDB using concrete suspicious identifiers.
 * Intentionally avoids matching on legitimate brand names alone to prevent false positives.
 */
async function matchHistoricalIncidents(extractedIdentifiers = {}) {
  if (getDatabaseStatus() !== 'connected') {
    return [];
  }

  const queryClauses = [];
  const suspiciousDomains = (extractedIdentifiers.domains || []).filter(
    (d) => !isOfficialDomain(d)
  );

  if (suspiciousDomains.length) {
    queryClauses.push({ 'extractedEntities.domains': { $in: suspiciousDomains } });
  }
  if (extractedIdentifiers.emails?.length) {
    queryClauses.push({
      'extractedEntities.emails': { $in: extractedIdentifiers.emails },
    });
  }
  if (extractedIdentifiers.phoneNumbers?.length) {
    queryClauses.push({
      'extractedEntities.phoneNumbers': { $in: extractedIdentifiers.phoneNumbers },
    });
  }
  if (extractedIdentifiers.cryptoWallets?.length) {
    queryClauses.push({
      'extractedEntities.cryptoWallets': { $in: extractedIdentifiers.cryptoWallets },
    });
  }
  if (extractedIdentifiers.urls?.length) {
    queryClauses.push({
      'extractedEntities.urls': { $in: extractedIdentifiers.urls },
    });
  }

  if (queryClauses.length === 0) {
    return [];
  }

  const candidates = await ScamIncident.find({ $or: queryClauses }).limit(10).lean();
  const matches = [];

  for (const incident of candidates) {
    const matchedIdentifiers = [];
    const entities = incident.extractedEntities || {};

    for (const [field, incomingList] of [
      ['domains', suspiciousDomains],
      ['emails', extractedIdentifiers.emails || []],
      ['phoneNumbers', extractedIdentifiers.phoneNumbers || []],
      ['cryptoWallets', extractedIdentifiers.cryptoWallets || []],
      ['urls', extractedIdentifiers.urls || []],
    ]) {
      const incomingSet = new Set(incomingList.map((v) => v.toLowerCase()));
      for (const val of entities[field] || []) {
        if (incomingSet.has(val.toLowerCase())) {
          matchedIdentifiers.push(val);
        }
      }
    }

    if (matchedIdentifiers.length > 0) {
      const similarityScore = Math.min(98, 45 + matchedIdentifiers.length * 25);
      matches.push({
        incidentRef: incident._id,
        incidentId: incident.incidentId,
        incidentTitle: incident.incidentTitle,
        scamCategory: incident.scamCategory,
        similarityScore,
        matchedIdentifiers,
        isDemoData: Boolean(incident.isDemoData),
      });
    }
  }

  return matches.sort((a, b) => b.similarityScore - a.similarityScore).slice(0, 5);
}

/**
 * Evaluates all scam patterns, entity indicators, and historical matches to produce
 * a deterministic, explainable 0-100 threat score without double-counting.
 */
export async function scoreThreatEvidence({
  originalMessage = '',
  communicationSource = 'OTHER',
  extractedEntities = [],
  groupedIdentifiers = {},
}) {
  const text = String(originalMessage || '');
  const isLegitTransactional = detectLegitimateTransactionalContext(
    text,
    groupedIdentifiers
  );

  const candidateSignals = [];

  // A. Pattern-based detection (10 textual scam patterns)
  for (const rule of PATTERN_RULES) {
    const match = text.match(rule.pattern);
    if (!match) continue;

    // Protect legitimate informational OTP / debit alerts from false positives
    if (
      isLegitTransactional &&
      (rule.code === 'SUSPICIOUS_PAYMENT_DEMAND' ||
        rule.code === 'FAKE_ACCOUNT_SUSPENSION' ||
        rule.code === 'BANK_KYC_UPDATE_SCAM')
    ) {
      continue;
    }

    candidateSignals.push({
      code: rule.code,
      indicatorName: rule.indicatorName,
      description: rule.description,
      evidencePhrase: match[0].trim(),
      bucket: rule.bucket,
    });
  }

  // B. URL & Shortened URL indicators (Pattern 11 + suspicious domains/IP URLs)
  if ((groupedIdentifiers.shortenedUrls || []).length > 0) {
    candidateSignals.push({
      code: 'SUSPICIOUS_SHORTENED_URL',
      indicatorName: 'Suspicious Shortened URL',
      description:
        'Uses a URL shortener service to obscure the true destination domain (handled strictly as inert text).',
      evidencePhrase: groupedIdentifiers.shortenedUrls[0],
      bucket: 'SUSPICIOUS_URL_INDICATORS',
    });
  }

  const suspiciousDomains = (groupedIdentifiers.domains || []).filter(
    (d) => !isOfficialDomain(d)
  );
  const flaggedUrlOrDomain = extractedEntities.find(
    (e) =>
      (e.entityType === 'URL' || e.entityType === 'DOMAIN') &&
      !isOfficialDomain(e.normalizedValue) &&
      (e.associatedIndicators?.includes('SUSPICIOUS_TLD') ||
        e.associatedIndicators?.includes('PHISHING_KEYWORD_IN_DOMAIN') ||
        e.associatedIndicators?.includes('HYPHENATED_LOOKALIKE_DOMAIN') ||
        e.associatedIndicators?.includes('IP_BASED_URL') ||
        (SUSPICIOUS_TLDS.has(e.normalizedValue.split('.').pop()?.toLowerCase()) &&
          suspiciousDomains.includes(e.normalizedValue)))
  );

  if (flaggedUrlOrDomain) {
    candidateSignals.push({
      code: 'SUSPICIOUS_PHISHING_URL_OR_DOMAIN',
      indicatorName: 'Suspicious Phishing URL / Lookalike Domain',
      description:
        'References a non-official domain featuring suspicious TLDs, phishing keywords, hyphenated lookalikes, or raw IP hosting.',
      evidencePhrase: flaggedUrlOrDomain.originalValue,
      bucket: 'SUSPICIOUS_URL_INDICATORS',
    });
  } else if (
    (groupedIdentifiers.ipAddresses || []).length > 0 &&
    (groupedIdentifiers.urls || []).length > 0
  ) {
    candidateSignals.push({
      code: 'IP_HOSTED_URL',
      indicatorName: 'IP-Hosted Destination URL',
      description:
        'Links directly to a raw IPv4 address instead of a verified organizational domain.',
      evidencePhrase: groupedIdentifiers.urls[0],
      bucket: 'SUSPICIOUS_URL_INDICATORS',
    });
  }

  // C. Impersonation attempts (Pattern 12)
  const impersonated = extractedEntities.filter(
    (e) => e.entityType === 'IMPERSONATED_ENTITY'
  );
  const hasOfficialDomain = (groupedIdentifiers.domains || []).some((d) =>
    isOfficialDomain(d)
  );
  if (impersonated.length > 0 && !isLegitTransactional) {
    const hasRiskyChannelOrContext =
      suspiciousDomains.length > 0 ||
      (groupedIdentifiers.shortenedUrls || []).length > 0 ||
      (!hasOfficialDomain &&
        ((groupedIdentifiers.upiIds || []).length > 0 ||
          (groupedIdentifiers.phoneNumbers || []).length > 0)) ||
      candidateSignals.some(
        (s) =>
          s.bucket === 'URGENCY_AND_THREAT' ||
          s.bucket === 'SUSPICIOUS_PAYMENT_DEMAND' ||
          s.bucket === 'IMPERSONATION_INDICATORS'
      );

    if (hasRiskyChannelOrContext) {
      candidateSignals.push({
        code: 'IMPERSONATION_ATTEMPT',
        indicatorName: 'Organizational / Brand Impersonation Attempt',
        description:
          'Mentions a trusted bank, government department, utility, courier, or payment brand alongside unofficial contact or threat indicators.',
        evidencePhrase: impersonated.map((e) => e.normalizedValue).join(', '),
        bucket: 'IMPERSONATION_INDICATORS',
      });
    }
  }

  // D. Historical identifier matching (+25 bucket)
  const historicalMatches = await matchHistoricalIncidents(groupedIdentifiers);
  if (historicalMatches.length > 0) {
    const topMatch = historicalMatches[0];
    candidateSignals.push({
      code: 'HISTORICAL_IDENTIFIER_MATCH',
      indicatorName: 'Historical Scam Identifier Match',
      description: `Matches identifier(s) previously recorded in incident ${topMatch.incidentId} (${topMatch.scamCategory}).`,
      evidencePhrase: topMatch.matchedIdentifiers.join(', '),
      bucket: 'HISTORICAL_IDENTIFIER_MATCH',
    });
  }

  // Deduplicate by indicator code, then allocate each bucket's fixed points ONCE
  // so overlapping indicators in the same bucket never double-count.
  const seenCodes = new Set();
  const bucketAwarded = new Set();
  const bucketBreakdown = {};

  for (const [bucketKey, cfg] of Object.entries(SCORING_BUCKETS)) {
    bucketBreakdown[bucketKey] = {
      label: cfg.label,
      points: 0,
      maxPoints: cfg.maxPoints,
      matchedIndicators: [],
    };
  }

  const detectedIndicators = [];
  let totalScore = 0;

  for (const signal of candidateSignals) {
    if (seenCodes.has(signal.code)) continue;
    seenCodes.add(signal.code);

    const bucketConfig = SCORING_BUCKETS[signal.bucket];
    let pointsAssigned = 0;
    let countedInScore = false;
    let description = signal.description;

    if (!bucketAwarded.has(signal.bucket)) {
      bucketAwarded.add(signal.bucket);
      pointsAssigned = bucketConfig.maxPoints;
      countedInScore = true;
      totalScore += pointsAssigned;
      bucketBreakdown[signal.bucket].points = pointsAssigned;
    } else {
      description = `${signal.description} (Corroborating signal in "${bucketConfig.label}" bucket; +0 additional pts to prevent double-counting.)`;
    }

    bucketBreakdown[signal.bucket].matchedIndicators.push(signal.indicatorName);

    const severityContribution = bucketPointsToContribution(
      countedInScore ? pointsAssigned : 0
    );

    detectedIndicators.push({
      code: signal.code,
      indicatorName: signal.indicatorName,
      label: signal.indicatorName,
      category: signal.bucket,
      description,
      evidencePhrase: signal.evidencePhrase,
      evidence: signal.evidencePhrase,
      pointsAssigned,
      weight: pointsAssigned,
      severityContribution,
      severity: severityContribution,
      scoringBucket: signal.bucket,
      countedInScore,
    });
  }

  const threatScore = Math.min(100, totalScore);
  const threatSeverity = mapScoreToSeverity(threatScore);

  const activeBucketSummaries = Object.values(bucketBreakdown)
    .filter((b) => b.points > 0)
    .map((b) => `${b.label} (+${b.points}/${b.maxPoints})`);

  const explanationText =
    detectedIndicators.length === 0
      ? `Heuristic analysis of ${communicationSource} message yielded a threat score of 0/100 (LOW). No scam patterns, suspicious URLs, payment demands, or historical threat matches were detected.${
          isLegitTransactional
            ? ' Informational transaction pattern detected without malicious indicators.'
            : ''
        }`
      : `Heuristic analysis of ${communicationSource} message produced a threat score of ${threatScore}/100 (${threatSeverity}) across ${detectedIndicators.length} detected indicator(s). Score breakdown: ${activeBucketSummaries.join('; ')}.`;

  return {
    threatScore,
    threatSeverity,
    detectedIndicators,
    historicalMatches,
    bucketBreakdown,
    investigationSummary: explanationText,
    scoringExplanation: {
      method: 'DETERMINISTIC_HEURISTIC_V1',
      isProbabilistic: false,
      disclaimer:
        'Heuristic score based on rule-based pattern and identifier indicators (0-100); not a scientifically validated fraud probability.',
      totalScore: threatScore,
      severity: threatSeverity,
      severityBands: {
        LOW: '0-29',
        MEDIUM: '30-59',
        HIGH: '60-100',
      },
      summary: explanationText,
      bucketBreakdown,
    },
    aiMetadata: {
      provider: 'heuristic',
      model: 'deterministic-5-bucket-v1',
      enriched: false,
    },
  };
}
