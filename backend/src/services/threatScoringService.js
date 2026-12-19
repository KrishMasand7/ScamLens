import { ScamIncident } from '../models/ScamIncident.js';
import { getDatabaseStatus } from '../config/db.js';

/**
 * Canonical severity thresholds used consistently across backend, database, API, and frontend.
 */
export const SEVERITY_THRESHOLDS = Object.freeze({
  LOW: { min: 0, max: 24, label: '0-24' },
  MEDIUM: { min: 25, max: 49, label: '25-49' },
  HIGH: { min: 50, max: 74, label: '50-74' },
  CRITICAL: { min: 75, max: 100, label: '75-100' },
});

/**
 * Configurable weighted scoring table covering all 10 Module 3 risk indicator categories.
 * Each category awards points at most once per investigation to prevent double-counting.
 */
export const DEFAULT_SCORING_CONFIG = Object.freeze({
  categories: {
    CREDENTIAL_THEFT_REQUEST: {
      weight: 35,
      maxPoints: 35,
      label: 'Requests for OTP, PIN, CVV or Passwords',
      description:
        'Solicits one-time passcodes, PINs, card CVV codes, login passwords, or wallet recovery phrases.',
    },
    SUSPICIOUS_URL: {
      weight: 25,
      maxPoints: 25,
      label: 'Suspicious or Shortened URLs',
      description:
        'Contains URL shorteners, suspicious TLDs, phishing/lookalike domains, raw IP links, or APK download lures.',
    },
    CRYPTO_PAYMENT_REQUEST: {
      weight: 25,
      maxPoints: 25,
      label: 'Cryptocurrency Payment Requests',
      description:
        'References cryptocurrency wallet addresses or solicits crypto transfers / guaranteed-return crypto deposits.',
    },
    PAYMENT_UPI_REQUEST: {
      weight: 22,
      maxPoints: 22,
      label: 'Payment Requests & UPI Identifiers',
      description:
        'Includes UPI payment handles, advance/customs/processing fees, gift card codes, or urgent transfer demands.',
    },
    HISTORICAL_INCIDENT_MATCH: {
      weight: 25,
      maxPoints: 25,
      basePoints: 15,
      perIdentifierPoints: 5,
      label: 'Historical Incident Matches',
      description:
        'Shares concrete extracted identifiers with previously recorded scam incidents in the database.',
    },
    URGENCY_THREAT: {
      weight: 18,
      maxPoints: 18,
      label: 'Urgency & Threatening Language',
      description:
        'Applies artificial time pressure, account suspension claims, disconnection threats, or legal intimidation.',
    },
    BRAND_IMPERSONATION: {
      weight: 16,
      maxPoints: 16,
      label: 'Impersonation of Trusted Organizations',
      description:
        'References a trusted bank, government body, utility, courier, or payment brand alongside risky or unofficial channels.',
    },
    SUSPICIOUS_EMAIL_DOMAIN: {
      weight: 15,
      maxPoints: 15,
      label: 'Suspicious Email Domains',
      description:
        'Uses an unverified, lookalike, suspicious-TLD, or impersonation-aliased email domain.',
    },
    BANK_ACCOUNT_IFSC: {
      weight: 10,
      maxPoints: 10,
      label: 'Bank Account & IFSC References',
      description:
        'Contains bank account or IFSC routing identifiers (low risk alone; corroborative when combined with scam lures).',
    },
    MULTI_INDICATOR_CORROBORATION: {
      weight: 10,
      maxPoints: 10,
      minCoreCategories: 3,
      label: 'Multiple Suspicious Communication Indicators',
      description:
        'Three or more independent threat categories converged within the same communication.',
    },
  },
});

// Export SCORING_BUCKETS for backwards compatibility with existing imports.
export const SCORING_BUCKETS = Object.fromEntries(
  Object.entries(DEFAULT_SCORING_CONFIG.categories).map(([key, cfg]) => [
    key,
    { maxPoints: cfg.maxPoints, label: cfg.label },
  ])
);

const OFFICIAL_SAFE_DOMAINS = new Set([
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'kotak.com',
  'pnbindia.in',
  'bankofbaroda.in',
  'canarabank.com',
  'unionbankofindia.co.in',
  'idfcfirstbank.com',
  'yesbank.in',
  'indusind.com',
  'rbi.org.in',
  'incometax.gov.in',
  'uidai.gov.in',
  'epfindia.gov.in',
  'npci.org.in',
  'indiapost.gov.in',
  'bescom.co.in',
  'mahadiscom.in',
  'mahavitaran.in',
  'tatapower.com',
  'adanipower.com',
  'bsesdelhi.com',
  'tangedco.org',
  'uppcl.org',
  'paypal.com',
  'phonepe.com',
  'paytm.com',
  'razorpay.com',
  'amazon.in',
  'amazon.com',
  'dhl.com',
  'fedex.com',
  'bluedart.com',
  'delhivery.com',
  'ups.com',
  'google.com',
  'microsoft.com',
  'microsoftonline.com',
  'apple.com',
  'github.com',
  'binance.com',
  'coinbase.com',
  'chase.com',
  'bankofamerica.com',
  'wellsfargo.com',
  'irs.gov',
]);

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'yahoo.co.in',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'proton.me',
  'protonmail.com',
  'rediffmail.com',
  'icloud.com',
  'aol.com',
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

/**
 * Deterministic mapping from 0-100 risk score to severity label.
 */
export function mapScoreToSeverity(score) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  if (clamped >= SEVERITY_THRESHOLDS.CRITICAL.min) return 'CRITICAL';
  if (clamped >= SEVERITY_THRESHOLDS.HIGH.min) return 'HIGH';
  if (clamped >= SEVERITY_THRESHOLDS.MEDIUM.min) return 'MEDIUM';
  return 'LOW';
}

function pointsToContributionSeverity(points, maxWeight = 35) {
  if (points <= 0) return 'LOW';
  if (points >= 30 || points >= maxWeight * 0.85) return 'HIGH';
  if (points >= 15) return 'MEDIUM';
  return 'LOW';
}

export function isOfficialDomain(domain = '') {
  const clean = String(domain || '')
    .trim()
    .toLowerCase()
    .replace(/^www\./, '');
  if (!clean) return false;
  if (OFFICIAL_SAFE_DOMAINS.has(clean)) return true;
  if (/\.(?:gov\.in|nic\.in|gov)$/i.test(clean)) return true;
  for (const official of OFFICIAL_SAFE_DOMAINS) {
    if (clean.endsWith(`.${official}`)) return true;
  }
  return false;
}

function escapeRegex(value = '') {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractDomainFromUrl(urlString = '') {
  try {
    const parsed = new URL(urlString);
    return parsed.hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

function extractDomainFromEmail(email = '') {
  const parts = String(email).toLowerCase().split('@');
  return parts.length === 2 ? parts[1].replace(/^www\./, '') : '';
}

function hasSecurityAwarenessDisclaimer(text) {
  return /\b(?:do\s+not|don['’]?t|never|not\s+to|no\s+bank\s+(?:or\s+employee\s+)?(?:ever\s+)?asks?\s+for)\b[\s\S]{0,45}\b(?:share|disclose|reveal|give|tell|provide|send|enter)\b[\s\S]{0,45}\b(?:otp|one[- ]time\s+password|pin|upi\s*pin|atm\s*pin|cvv|password|mpin)\b|\b(?:bank|we)\s+never\s+asks?\s+for\s+(?:your\s+)?(?:otp|pin|cvv|password)\b/i.test(
    text
  );
}

/**
 * Detects defensive transaction alerts (debit/credit/OTP alerts with safe phrasing)
 * so legitimate bank notifications are not misclassified as scams.
 */
function detectLegitimateTransactionalContext(text, groupedIdentifiers) {
  const isInformationalTxn =
    /\b(debited\s+(?:from|for|by)|credited\s+(?:to|with|by)|available\s+balance|avail\s+bal|stmt\s+generated|statement\s+is\s+ready|upi\s+ref\s*(?:no)?|if\s+not\s+done\s+by\s+you|as\s+per\s+your\s+request|on\s+your\s+request|nearest\s+(?:sbi|hdfc|icici|axis|bank)?\s*branch)\b/i.test(
      text
    ) || hasSecurityAwarenessDisclaimer(text);

  const hasNonOfficialUrl = (groupedIdentifiers.urls || []).some((u) => {
    const dom = extractDomainFromUrl(u);
    return dom && !isOfficialDomain(dom);
  });
  const hasShortenedUrls = (groupedIdentifiers.shortenedUrls || []).length > 0;
  const hasApkMention = /\.apk\b|\binstall\s+apk\b/i.test(text);
  const hasCredentialTheft = detectCredentialTheft(text).length > 0;

  return (
    isInformationalTxn &&
    !hasNonOfficialUrl &&
    !hasShortenedUrls &&
    !hasApkMention &&
    !hasCredentialTheft
  );
}

/**
 * Strips negated security disclaimers before matching active credential theft requests.
 */
function detectCredentialTheft(text) {
  const sanitizedForCheck = text.replace(
    /\b(?:do\s+not|don['’]?t|never|not\s+to|nobody\s+will\s+ask\s+to)\s+(?:share|disclose|reveal|give|tell|provide|send|enter|forward)[\s\S]{0,70}?\b(?:otp|one[- ]time\s+password|pin|upi\s*pin|atm\s*pin|cvv|cvc|password|passcode|mpin|tpin|seed\s*phrase|recovery\s*phrase|private\s*key)\b/gi,
    ' [SAFE_SECURITY_NOTICE] '
  );

  const evidence = [];
  const patterns = [
    /\b(?:share|send|provide|enter|submit|confirm|verify|tell|give|forward|reply\s+with|type|input|disclose)\b(?:\s+(?:your|the|us|this|valid))?(?:\s+[a-z0-9/-]+){0,4}\s+\b(?:otp|one[- ]time\s+password|pin|upi\s*pin|atm\s*pin|cvv|cvc|password|passcode|mpin|tpin|seed\s*phrase|recovery\s*phrase|private\s*key)\b/gi,
    /\b(?:otp|one[- ]time\s+password|upi\s*pin|atm\s*pin|cvv|cvc|mpin|tpin|seed\s*phrase|recovery\s*phrase)\b[\s\S]{0,35}\b(?:is\s+required|required|needed|mandatory|to\s+(?:verify|unlock|claim|receive|cancel|refund|activate|complete|stop))\b/gi,
    /\b(?:confirm|verify|update)\s+(?:your\s+)?(?:password|otp|pin|cvv|card\s+details|kyc\s+pin)\b/gi,
  ];

  for (const regex of patterns) {
    let m;
    while ((m = regex.exec(sanitizedForCheck)) !== null) {
      const phrase = m[0].trim();
      if (phrase && !evidence.includes(phrase)) {
        evidence.push(phrase);
      }
    }
  }

  return evidence;
}

const URGENCY_SUBRULES = [
  {
    subCode: 'ELECTRICITY_DISCONNECTION_THREAT',
    label: 'Electricity Disconnection Threat',
    pattern:
      /\b(?:electricity|power\s*(?:supply)?|meter|bescom|msedcl|mahavitaran|tata\s*power|bses|tangedco|uppcl|cesc|kseb)\b[\s\S]{0,120}\b(?:disconnect(?:ed|ion)?|cut\s+off|power\s+cut|unpaid\s+bill|update\s+bill)\b|\b(?:disconnect(?:ed|ion)?|power\s+cut)\b[\s\S]{0,120}\b(?:electricity|power\s*(?:supply)?|bill|meter|tonight|today)\b/i,
  },
  {
    subCode: 'FAKE_ACCOUNT_SUSPENSION',
    label: 'Account / Service Suspension Threat',
    ignoreInLegitTxn: true,
    pattern:
      /\b(?:account|card|upi|wallet|sim|netbanking|yono|service|kyc)\b[\s\S]{0,60}\b(?:suspended|blocked|frozen|locked|deactivated|on\s+hold|terminated|disabled|expired)\b(?![\s\S]{0,40}\b(?:call\s+official\s+helpline|visit\s+nearest\s+branch)\b)/i,
  },
  {
    subCode: 'URGENCY_FEAR_MANIPULATION',
    label: 'Urgency & Coercive Deadline Language',
    pattern:
      /\b(?:urgent(?:ly)?|act\s+(?:fast|now|immediately)|within\s+(?:\d+\s*(?:hours?|hrs?|minutes?|mins?))|final\s+(?:notice|warning)|legal\s+action|arrest\s+warrant|police\s+case|cyber\s+cell\s+notice|disconnect\s+tonight|verify\s+immediately|immediately\s+to\s+(?:avoid|prevent|stop|unlock|cancel)|(?:pay|transfer|verify|update|click|complete)\b[\s\S]{0,40}\bimmediately)\b/i,
  },
];

const PAYMENT_SUBRULES = [
  {
    subCode: 'FAKE_COURIER_DELIVERY_CHARGE',
    label: 'Courier / Customs Delivery Fee Demand',
    pattern:
      /\b(?:parcel|package|courier|consignment|shipment)\b[\s\S]{0,90}\b(?:held\s+at\s+customs|customs\s*(?:fee|duty|clearance)|redelivery\s*fee|delivery\s*charge|clearance\s*fee|pay\s*(?:rs\.?|inr|₹|\$)\s?\d+(?:\.\d{1,2})?)\b/i,
  },
  {
    subCode: 'LOTTERY_PRIZE_SCAM',
    label: 'Lottery / Prize Claim Fee Lure',
    pattern:
      /\b(?:congratulations|you\s+have\s+won|won\s+(?:a\s+)?(?:lottery|jackpot|prize|lucky\s*draw|kbc)|claim\s+(?:your\s+)?prize|lucky\s+winner|sweepstakes)\b/i,
  },
  {
    subCode: 'UPFRONT_FEE_OR_GIFT_CARD',
    label: 'Upfront Fee, Gift Card, Wire, or UPI Collect Demand',
    pattern:
      /\b(?:processing\s+fee|registration\s+fee|verification\s+fee|kyc\s+penalty|refundable\s+deposit|security\s+deposit|gift\s*cards?|redemption\s+codes?|wire\s+transfer|approve\s+upi\s+request|accept\s+collect\s+request|pay\s+(?:rs\.?|inr|₹|\$)\s?\d+(?:\.\d{1,2})?(?:\s*(?:fee|penalty|charge|deposit))?)\b/i,
  },
];

const CRYPTO_SUBRULES = [
  {
    subCode: 'CRYPTO_TRANSFER_SOLICITATION',
    label: 'Cryptocurrency Transfer / Investment Lure',
    pattern:
      /\b(?:send\s+(?:[\d.]+\s+)?(?:btc|eth|usdt|sol|crypto)|deposit\s+(?:[\d.]+\s+)?(?:btc|eth|usdt|crypto)|crypto\s+wallet|double\s+your\s+(?:btc|eth|crypto|deposit)|vip\s+(?:crypto|trading)\s+signals|guaranteed\s+(?:returns?|profit|roi)[\s\S]{0,60}(?:btc|eth|usdt|crypto|trading|weekly|daily)|risk-?free\s+(?:crypto|trading|investment))\b/i,
  },
];

const TECH_OR_KYC_SUBRULES = [
  {
    subCode: 'BANK_KYC_UPDATE_SCAM',
    label: 'Unsolicited KYC / PAN / Aadhaar Update Lure',
    ignoreInLegitTxn: true,
    pattern:
      /\b(?:kyc|re-?kyc|pan\s*(?:card)?\s*update|aadhaar\s*update)\b[\s\S]{0,90}\b(?:pending|expired|update|verify|complete|link|click|call|suspend|block|penalty|fee)\b/i,
  },
  {
    subCode: 'GOVT_SUBSIDY_IMPERSONATION',
    label: 'Government Subsidy / Tax Refund Lure',
    pattern:
      /\b(?:pm\s*kisan|pm\s*awas|govt\.?\s*subsidy|government\s*(?:subsidy|grant|scheme|yojana)|free\s*laptop\s*scheme|lpg\s*subsidy|tax\s*refund\s*(?:approved|claim)|income\s*tax\s*refund)\b/i,
  },
  {
    subCode: 'APK_OR_REMOTE_ACCESS_LURE',
    label: 'Suspicious APK or Remote Access Software Lure',
    pattern:
      /\b(?:download|install|open)\b[\s\S]{0,45}\b(?:[a-z0-9_.-]+\.apk|apk\s*(?:file|app|link)|anydesk|teamviewer|ultraviewer|quicksupport)\b|\b[a-z0-9_.-]+\.apk\b/i,
  },
];

function buildPhoneMatchRegex(phoneValue) {
  const digits = String(phoneValue || '').replace(/\D/g, '');
  if (digits.length < 7) return null;
  const pattern = digits
    .split('')
    .map((d) => escapeRegex(d))
    .join('[\\s.-]*');
  return new RegExp(`^\\+?${pattern}$`);
}

function normalizeComparablePhone(value) {
  const digits = String(value || '').replace(/\D/g, '');
  return digits.length >= 7 ? digits : String(value || '').toLowerCase();
}

const ENTITY_TYPE_HUMAN_LABELS = {
  DOMAIN: 'domain',
  URL: 'URL',
  EMAIL: 'email address',
  PHONE: 'phone number',
  PHONE_NUMBER: 'phone number',
  CRYPTO_WALLET: 'crypto wallet',
  UPI_ID: 'UPI ID',
  PAYMENT_HANDLE: 'payment handle',
  IP_ADDRESS: 'IP address',
};

/**
 * Matches concrete extracted identifiers against actual ScamIncident documents in MongoDB.
 * Never invents matches, never queries when no concrete suspicious identifiers exist,
 * and never matches on brand mentions alone.
 */
export async function matchHistoricalIncidents(
  extractedIdentifiers = {},
  { incidentLookupFn = null } = {}
) {
  if (!incidentLookupFn && getDatabaseStatus() !== 'connected') {
    return [];
  }

  const suspiciousDomains = (extractedIdentifiers.domains || [])
    .map((d) => d.toLowerCase())
    .filter((d) => !isOfficialDomain(d));

  const suspiciousUrls = (extractedIdentifiers.urls || []).filter((u) => {
    const dom = extractDomainFromUrl(u);
    return !dom || !isOfficialDomain(dom);
  });

  const emails = (extractedIdentifiers.emails || []).map((e) => e.toLowerCase());
  const phoneNumbers = extractedIdentifiers.phoneNumbers || [];
  const cryptoWallets = extractedIdentifiers.cryptoWallets || [];
  const upiSet = new Set(
    (extractedIdentifiers.upiIds || []).map((u) => String(u).toLowerCase())
  );
  const paymentHandles = Array.from(
    new Set([
      ...(extractedIdentifiers.paymentHandles || []),
      ...(extractedIdentifiers.upiIds || []),
    ])
  ).map((p) => p.toLowerCase());
  const ipAddresses = extractedIdentifiers.ipAddresses || [];

  const queryClauses = [];
  if (suspiciousDomains.length) {
    queryClauses.push({ 'extractedEntities.domains': { $in: suspiciousDomains } });
  }
  if (suspiciousUrls.length) {
    queryClauses.push({ 'extractedEntities.urls': { $in: suspiciousUrls } });
  }
  if (emails.length) {
    queryClauses.push({ 'extractedEntities.emails': { $in: emails } });
  }
  if (phoneNumbers.length) {
    const phoneRegexes = phoneNumbers
      .map((p) => buildPhoneMatchRegex(p))
      .filter(Boolean);
    if (phoneRegexes.length) {
      queryClauses.push({ 'extractedEntities.phoneNumbers': { $in: phoneRegexes } });
    }
  }
  if (cryptoWallets.length) {
    const walletRegexes = cryptoWallets.map((w) => new RegExp(`^${escapeRegex(w)}$`, 'i'));
    queryClauses.push({ 'extractedEntities.cryptoWallets': { $in: walletRegexes } });
  }
  if (paymentHandles.length) {
    queryClauses.push({ 'extractedEntities.paymentHandles': { $in: paymentHandles } });
  }
  if (ipAddresses.length) {
    queryClauses.push({ 'extractedEntities.ipAddresses': { $in: ipAddresses } });
  }

  if (queryClauses.length === 0) {
    return [];
  }

  const candidates = incidentLookupFn
    ? await incidentLookupFn({ queryClauses, extractedIdentifiers })
    : await ScamIncident.find({ $or: queryClauses }).limit(10).lean();

  if (!Array.isArray(candidates) || candidates.length === 0) {
    return [];
  }

  const fieldConfigs = [
    {
      field: 'domains',
      incomingList: suspiciousDomains,
      entityType: () => 'DOMAIN',
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({ 'extractedEntities.domains': String(v).toLowerCase() }),
    },
    {
      field: 'urls',
      incomingList: suspiciousUrls,
      entityType: () => 'URL',
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({ 'extractedEntities.urls': v }),
    },
    {
      field: 'emails',
      incomingList: emails,
      entityType: () => 'EMAIL',
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({ 'extractedEntities.emails': String(v).toLowerCase() }),
    },
    {
      field: 'phoneNumbers',
      incomingList: phoneNumbers,
      entityType: () => 'PHONE',
      normalize: (v) => normalizeComparablePhone(v),
      buildDbFilter: (v) => {
        const rx = buildPhoneMatchRegex(v);
        return rx ? { 'extractedEntities.phoneNumbers': rx } : { 'extractedEntities.phoneNumbers': v };
      },
    },
    {
      field: 'cryptoWallets',
      incomingList: cryptoWallets,
      entityType: () => 'CRYPTO_WALLET',
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({
        'extractedEntities.cryptoWallets': new RegExp(`^${escapeRegex(v)}$`, 'i'),
      }),
    },
    {
      field: 'paymentHandles',
      incomingList: paymentHandles,
      entityType: (v) => (upiSet.has(String(v).toLowerCase()) ? 'UPI_ID' : 'PAYMENT_HANDLE'),
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({ 'extractedEntities.paymentHandles': String(v).toLowerCase() }),
    },
    {
      field: 'ipAddresses',
      incomingList: ipAddresses,
      entityType: () => 'IP_ADDRESS',
      normalize: (v) => String(v).toLowerCase(),
      buildDbFilter: (v) => ({ 'extractedEntities.ipAddresses': v }),
    },
  ];

  const sharedCountCache = new Map();
  const canQueryDbCounts = !incidentLookupFn && getDatabaseStatus() === 'connected';

  async function resolveSharedIncidentCount(cfg, rawValue) {
    const cacheKey = `${cfg.field}::${cfg.normalize(rawValue)}`;
    if (sharedCountCache.has(cacheKey)) {
      return sharedCountCache.get(cacheKey);
    }
    let count;
    if (canQueryDbCounts) {
      count = await ScamIncident.countDocuments(cfg.buildDbFilter(rawValue));
    } else {
      const targetNorm = cfg.normalize(rawValue);
      count = candidates.filter((cand) =>
        (cand.extractedEntities?.[cfg.field] || []).some((v) => cfg.normalize(v) === targetNorm)
      ).length;
    }
    const safeCount = Math.max(1, count || 1);
    sharedCountCache.set(cacheKey, safeCount);
    return safeCount;
  }

  const matches = [];

  for (const incident of candidates) {
    const matchedIdentifiers = [];
    const matchedEntities = [];
    const entities = incident.extractedEntities || {};

    for (const cfg of fieldConfigs) {
      const incomingSet = new Set(cfg.incomingList.map((v) => cfg.normalize(v)));
      for (const val of entities[cfg.field] || []) {
        const normalizedVal = cfg.normalize(val);
        if (incomingSet.has(normalizedVal)) {
          if (!matchedIdentifiers.includes(val)) {
            matchedIdentifiers.push(val);
          }
          const resolvedType = cfg.entityType(val);
          if (
            !matchedEntities.some(
              (entry) =>
                entry.entityType === resolvedType &&
                cfg.normalize(entry.value) === normalizedVal
            )
          ) {
            const sharedIncidentCount = await resolveSharedIncidentCount(cfg, val);
            const humanType = ENTITY_TYPE_HUMAN_LABELS[resolvedType] || 'identifier';
            matchedEntities.push({
              value: val,
              entityType: resolvedType,
              sharedIncidentCount,
              reason: `Exact normalized ${humanType} match found in incident ${incident.incidentId}.`,
            });
          }
        }
      }
    }

    if (matchedIdentifiers.length > 0) {
      const similarityScore = Math.min(98, 45 + matchedIdentifiers.length * 25);
      const summaryTypes = matchedEntities
        .map((e) => `${ENTITY_TYPE_HUMAN_LABELS[e.entityType] || e.entityType} "${e.value}"`)
        .join(', ');
      matches.push({
        incidentRef: incident._id || null,
        incidentId: incident.incidentId,
        incidentTitle: incident.incidentTitle,
        scamCategory: incident.scamCategory,
        similarityScore,
        matchedIdentifiers,
        matchedEntities,
        matchReason: `Matched normalized ${summaryTypes} against recorded incident ${incident.incidentId}.`,
        isDemoData: Boolean(incident.isDemoData),
      });
    }
  }

  return matches.sort((a, b) => b.similarityScore - a.similarityScore).slice(0, 5);
}

function classifyRiskCategory({
  threatScore,
  countedCategories,
  matchedSubCodes,
  historicalMatches,
}) {
  if (threatScore === 0 || countedCategories.size === 0) {
    return 'BENIGN';
  }
  if (countedCategories.has('CRYPTO_PAYMENT_REQUEST')) {
    return 'CRYPTO_SCAM';
  }
  if (countedCategories.has('CREDENTIAL_THEFT_REQUEST')) {
    return 'CREDENTIAL_PHISHING';
  }
  if (matchedSubCodes.has('FAKE_COURIER_DELIVERY_CHARGE')) {
    return 'DELIVERY_SCAM';
  }
  if (matchedSubCodes.has('ELECTRICITY_DISCONNECTION_THREAT')) {
    return 'UTILITY_EXTORTION';
  }
  if (matchedSubCodes.has('APK_OR_REMOTE_ACCESS_LURE')) {
    return 'MALWARE_TECH_SUPPORT';
  }
  if (matchedSubCodes.has('LOTTERY_PRIZE_SCAM')) {
    return 'LOTTERY_PRIZE_SCAM';
  }
  if (
    countedCategories.has('BRAND_IMPERSONATION') &&
    (countedCategories.has('PAYMENT_UPI_REQUEST') ||
      matchedSubCodes.has('BANK_KYC_UPDATE_SCAM') ||
      matchedSubCodes.has('GOVT_SUBSIDY_IMPERSONATION'))
  ) {
    return 'IMPERSONATION_FRAUD';
  }
  if (countedCategories.has('PAYMENT_UPI_REQUEST')) {
    return 'PAYMENT_FRAUD';
  }
  if (countedCategories.has('SUSPICIOUS_URL')) {
    return 'SUSPICIOUS_LINK';
  }
  if (countedCategories.has('SUSPICIOUS_EMAIL_DOMAIN')) {
    return 'PHISHING_EMAIL';
  }
  if (countedCategories.has('URGENCY_THREAT')) {
    return 'SOCIAL_ENGINEERING';
  }
  if (countedCategories.has('BRAND_IMPERSONATION')) {
    return 'IMPERSONATION_FRAUD';
  }
  if (countedCategories.has('HISTORICAL_INCIDENT_MATCH')) {
    return historicalMatches[0]?.scamCategory || 'KNOWN_SCAM_INDICATOR';
  }
  if (countedCategories.has('BANK_ACCOUNT_IFSC')) {
    return 'UNVERIFIED_FINANCIAL_REFERENCE';
  }
  return 'GENERAL_SUSPICIOUS';
}

/**
 * Generates context-aware, evidence-grounded recommendations.
 */
export function generateRecommendations({
  countedCategories,
  matchedSubCodes,
  groupedIdentifiers,
  threatSeverity,
  historicalMatches,
}) {
  const details = [];
  const addRec = (code, priority, action, reason) => {
    if (!details.some((d) => d.code === code)) {
      details.push({ code, priority, action, reason });
    }
  };

  if (countedCategories.has('SUSPICIOUS_URL') || matchedSubCodes.has('APK_OR_REMOTE_ACCESS_LURE')) {
    addRec(
      'DO_NOT_CLICK_LINKS',
      'HIGH',
      'Do not click suspicious or shortened links, and never install APK files or remote-access tools from unverified messages.',
      'Suspicious URL, shortened redirect, or APK/remote-access lure detected.'
    );
  }

  if (countedCategories.has('CREDENTIAL_THEFT_REQUEST')) {
    addRec(
      'DO_NOT_SHARE_CREDENTIALS',
      'CRITICAL',
      'Do not share OTPs, ATM/UPI PINs, card CVVs, passwords, or wallet recovery phrases with anyone.',
      'Message solicits sensitive authentication or card credentials.'
    );
  }

  if (
    countedCategories.has('PAYMENT_UPI_REQUEST') ||
    countedCategories.has('BANK_ACCOUNT_IFSC')
  ) {
    addRec(
      'VERIFY_PAYMENT_OFFICIAL_CHANNELS',
      'HIGH',
      'Verify any payment, fee, refund, or bank transfer request through official contact channels, and never enter a UPI PIN to receive funds.',
      'Direct payment handle, fee demand, or banking transfer identifier detected.'
    );
  }

  if (countedCategories.has('CRYPTO_PAYMENT_REQUEST')) {
    addRec(
      'AVOID_UNVERIFIED_CRYPTO_TRANSFERS',
      'HIGH',
      'Do not transfer cryptocurrency to unverified wallet addresses or guaranteed-return schemes; blockchain transactions cannot be reversed.',
      'Cryptocurrency wallet or high-yield crypto transfer solicitation detected.'
    );
  }

  if (countedCategories.has('BRAND_IMPERSONATION')) {
    const brandList = (groupedIdentifiers.impersonatedEntities || []).slice(0, 3);
    const brands =
      brandList.length > 1
        ? `${brandList.slice(0, -1).join(', ')} or ${brandList[brandList.length - 1]}`
        : brandList[0];
    addRec(
      'CONTACT_ORGANIZATION_DIRECTLY',
      'HIGH',
      `Verify claims directly with ${brands || 'the referenced organization'} using its official app, website, or published helpline—not the links or phone numbers in this message.`,
      'Trusted organization referenced alongside suspicious or unofficial channels.'
    );
  }

  if (countedCategories.has('SUSPICIOUS_EMAIL_DOMAIN')) {
    addRec(
      'VERIFY_SENDER_EMAIL_DOMAIN',
      'MEDIUM',
      'Inspect the full sender email domain before replying and avoid trusting lookalike or unverified mailboxes.',
      'Suspicious or impersonation-aliased email domain detected.'
    );
  }

  if (countedCategories.has('URGENCY_THREAT')) {
    addRec(
      'RESIST_ARTIFICIAL_URGENCY',
      'MEDIUM',
      'Pause before acting on account suspension, utility disconnection, or legal threat claims designed to rush verification.',
      'Coercive urgency or threat language detected.'
    );
  }

  if (historicalMatches.length > 0) {
    addRec(
      'BLOCK_KNOWN_SCAM_INDICATORS',
      'CRITICAL',
      `Treat this sender as high-risk and block further contact; extracted identifiers match ${historicalMatches.length} recorded scam incident(s).`,
      'Database match found against historical scam incident indicators.'
    );
  }

  if (details.length > 0) {
    addRec(
      'PRESERVE_EVIDENCE',
      'MEDIUM',
      'Preserve the original message, screenshots, URLs, sender details, and any transaction references as evidence.',
      'Preserved artifacts support fraud reporting and investigation.'
    );
  }

  if (threatSeverity === 'HIGH' || threatSeverity === 'CRITICAL') {
    addRec(
      'REPORT_TO_OFFICIAL_CHANNELS',
      'HIGH',
      'Report suspected financial or cyber fraud through official channels (your bank fraud helpline, cybercrime.gov.in / 1930 in India, or local cybercrime authorities).',
      `Overall threat severity evaluated as ${threatSeverity}.`
    );
  }

  if (details.length === 0) {
    addRec(
      'STANDARD_CAUTION',
      'LOW',
      'No immediate threat indicators detected. Continue standard verification practices before acting on unexpected requests.',
      'Investigation returned LOW heuristic risk with no active scam indicators.'
    );
  }

  return {
    recommendations: details.map((d) => d.action),
    recommendationsDetail: details,
  };
}

/**
 * Evaluates all 10 risk indicator categories, positive/negative signals,
 * historical database matches, and explainable recommendations.
 */
export async function scoreThreatEvidence({
  originalMessage = '',
  communicationSource = 'OTHER',
  extractedEntities = [],
  groupedIdentifiers = {},
  config = DEFAULT_SCORING_CONFIG,
  historicalLookupFn = null,
}) {
  const text = String(originalMessage || '');
  const categoriesCfg = config.categories || DEFAULT_SCORING_CONFIG.categories;
  const isLegitTransactional = detectLegitimateTransactionalContext(
    text,
    groupedIdentifiers
  );

  const candidateSignals = [];
  const matchedSubCodes = new Set();
  const urlDomainsScored = new Set();

  // 1. Requests for OTP, PIN, CVV or passwords
  const credentialEvidence = detectCredentialTheft(text);
  if (credentialEvidence.length > 0) {
    candidateSignals.push({
      code: 'CREDENTIAL_THEFT_REQUEST',
      category: 'CREDENTIAL_THEFT_REQUEST',
      indicatorName: categoriesCfg.CREDENTIAL_THEFT_REQUEST.label,
      description: categoriesCfg.CREDENTIAL_THEFT_REQUEST.description,
      evidenceItems: credentialEvidence.slice(0, 4),
    });
  }

  // 2. Suspicious or shortened URLs (plus APK / IP URLs)
  const suspiciousUrlEvidence = [];
  const shortenedUrls = groupedIdentifiers.shortenedUrls || [];
  for (const sUrl of shortenedUrls) {
    suspiciousUrlEvidence.push(sUrl);
    const dom = extractDomainFromUrl(sUrl);
    if (dom) urlDomainsScored.add(dom);
  }

  const emailOnlyDomains = new Set(
    (groupedIdentifiers.emails || []).map((e) => extractDomainFromEmail(e)).filter(Boolean)
  );
  const urlDomainsFromUrls = new Set(
    (groupedIdentifiers.urls || []).map((u) => extractDomainFromUrl(u)).filter(Boolean)
  );

  const flaggedUrlEntities = extractedEntities.filter((e) => {
    if (e.entityType !== 'URL' && e.entityType !== 'DOMAIN') return false;
    const domain =
      e.entityType === 'URL'
        ? extractDomainFromUrl(e.normalizedValue)
        : String(e.normalizedValue || '').toLowerCase();
    if (!domain || isOfficialDomain(domain)) return false;

    // Prevent email-only domains from triggering SUSPICIOUS_URL (handled under SUSPICIOUS_EMAIL_DOMAIN)
    if (e.entityType === 'DOMAIN' && emailOnlyDomains.has(domain) && !urlDomainsFromUrls.has(domain)) {
      return false;
    }

    const tld = domain.split('.').pop()?.toLowerCase() || '';
    return (
      e.associatedIndicators?.includes('SUSPICIOUS_TLD') ||
      e.associatedIndicators?.includes('PHISHING_KEYWORD_IN_DOMAIN') ||
      e.associatedIndicators?.includes('HYPHENATED_LOOKALIKE_DOMAIN') ||
      e.associatedIndicators?.includes('IP_BASED_URL') ||
      SUSPICIOUS_TLDS.has(tld)
    );
  });

  for (const entity of flaggedUrlEntities) {
    const dom =
      entity.entityType === 'URL'
        ? extractDomainFromUrl(entity.normalizedValue)
        : String(entity.normalizedValue || '').toLowerCase();
    if (dom) urlDomainsScored.add(dom);
    if (!suspiciousUrlEvidence.includes(entity.originalValue)) {
      suspiciousUrlEvidence.push(entity.originalValue);
    }
  }

  if ((groupedIdentifiers.ipAddresses || []).length > 0 && (groupedIdentifiers.urls || []).length > 0) {
    for (const ip of groupedIdentifiers.ipAddresses) {
      if (!suspiciousUrlEvidence.includes(ip)) suspiciousUrlEvidence.push(ip);
    }
  }

  // Brand + unrelated non-official URL when combined with lure/urgency
  const impersonated = extractedEntities.filter((e) => e.entityType === 'IMPERSONATED_ENTITY');
  if (
    suspiciousUrlEvidence.length === 0 &&
    (groupedIdentifiers.urls || []).length > 0 &&
    impersonated.length > 0 &&
    !isLegitTransactional
  ) {
    const mismatchUrl = (groupedIdentifiers.urls || []).find((u) => {
      const dom = extractDomainFromUrl(u);
      return (
        dom &&
        !isOfficialDomain(dom) &&
        !impersonated.some((b) =>
          dom.includes(b.normalizedValue.toLowerCase().replace(/\s+/g, ''))
        )
      );
    });
    const hasRiskContext =
      URGENCY_SUBRULES.some((r) => r.pattern.test(text)) ||
      PAYMENT_SUBRULES.some((r) => r.pattern.test(text)) ||
      TECH_OR_KYC_SUBRULES.some((r) => r.pattern.test(text)) ||
      credentialEvidence.length > 0;
    if (mismatchUrl && hasRiskContext) {
      const dom = extractDomainFromUrl(mismatchUrl);
      if (dom) urlDomainsScored.add(dom);
      suspiciousUrlEvidence.push(mismatchUrl);
    }
  }

  for (const rule of TECH_OR_KYC_SUBRULES) {
    if (rule.subCode === 'APK_OR_REMOTE_ACCESS_LURE') {
      const m = text.match(rule.pattern);
      if (m) {
        matchedSubCodes.add(rule.subCode);
        suspiciousUrlEvidence.push(m[0].trim());
      }
    }
  }

  if (suspiciousUrlEvidence.length > 0) {
    candidateSignals.push({
      code: 'SUSPICIOUS_URL',
      category: 'SUSPICIOUS_URL',
      indicatorName: categoriesCfg.SUSPICIOUS_URL.label,
      description: categoriesCfg.SUSPICIOUS_URL.description,
      evidenceItems: Array.from(new Set(suspiciousUrlEvidence)).slice(0, 5),
    });
  }

  // 3. Cryptocurrency payment requests
  const cryptoEvidence = [];
  for (const wallet of groupedIdentifiers.cryptoWallets || []) {
    cryptoEvidence.push(wallet);
  }
  for (const rule of CRYPTO_SUBRULES) {
    const m = text.match(rule.pattern);
    if (m) {
      matchedSubCodes.add(rule.subCode);
      cryptoEvidence.push(m[0].trim());
    }
  }
  if (cryptoEvidence.length > 0) {
    candidateSignals.push({
      code: 'CRYPTO_PAYMENT_REQUEST',
      category: 'CRYPTO_PAYMENT_REQUEST',
      indicatorName: categoriesCfg.CRYPTO_PAYMENT_REQUEST.label,
      description: categoriesCfg.CRYPTO_PAYMENT_REQUEST.description,
      evidenceItems: Array.from(new Set(cryptoEvidence)).slice(0, 5),
    });
  }

  // 4. Payment requests and UPI identifiers (fiat/UPI/fees/gift cards)
  const paymentEvidence = [];
  if (!isLegitTransactional) {
    for (const upi of groupedIdentifiers.upiIds || []) {
      paymentEvidence.push(upi);
    }
    for (const handle of groupedIdentifiers.paymentHandles || []) {
      if (!paymentEvidence.includes(handle)) paymentEvidence.push(handle);
    }
  }
  for (const rule of PAYMENT_SUBRULES) {
    const m = text.match(rule.pattern);
    if (m && !isLegitTransactional) {
      matchedSubCodes.add(rule.subCode);
      paymentEvidence.push(m[0].trim());
    }
  }
  if (paymentEvidence.length > 0) {
    candidateSignals.push({
      code: 'PAYMENT_UPI_REQUEST',
      category: 'PAYMENT_UPI_REQUEST',
      indicatorName: categoriesCfg.PAYMENT_UPI_REQUEST.label,
      description: categoriesCfg.PAYMENT_UPI_REQUEST.description,
      evidenceItems: Array.from(new Set(paymentEvidence)).slice(0, 5),
    });
  }

  // 5. Urgency and threatening language
  const urgencyEvidence = [];
  for (const rule of URGENCY_SUBRULES) {
    if (rule.ignoreInLegitTxn && isLegitTransactional) continue;
    const m = text.match(rule.pattern);
    if (m) {
      matchedSubCodes.add(rule.subCode);
      urgencyEvidence.push(m[0].trim());
    }
  }
  if (urgencyEvidence.length > 0) {
    candidateSignals.push({
      code: 'URGENCY_THREAT',
      category: 'URGENCY_THREAT',
      indicatorName: categoriesCfg.URGENCY_THREAT.label,
      description: categoriesCfg.URGENCY_THREAT.description,
      evidenceItems: Array.from(new Set(urgencyEvidence)).slice(0, 5),
    });
  }

  // 6. Suspicious email domains (avoid double-counting domains already counted in SUSPICIOUS_URL)
  const emailEntities = extractedEntities.filter((e) => e.entityType === 'EMAIL');
  const suspiciousEmails = [];
  const allSuspiciousEmailDomainsAlreadyInUrl = [];

  for (const emailEnt of emailEntities) {
    const emailDom = extractDomainFromEmail(emailEnt.normalizedValue);
    if (!emailDom || isOfficialDomain(emailDom)) continue;

    const isFreeWebmailWithBrandOrAlias =
      FREE_WEBMAIL_DOMAINS.has(emailDom) &&
      (impersonated.length > 0 ||
        emailEnt.associatedIndicators?.includes('IMPERSONATION_MAILBOX_ALIAS'));

    const hasDomainRisk =
      emailEnt.associatedIndicators?.includes('SUSPICIOUS_TLD') ||
      emailEnt.associatedIndicators?.includes('PHISHING_KEYWORD_IN_DOMAIN') ||
      emailEnt.associatedIndicators?.includes('HYPHENATED_LOOKALIKE_DOMAIN') ||
      (emailEnt.associatedIndicators?.includes('IMPERSONATION_MAILBOX_ALIAS') &&
        !isOfficialDomain(emailDom)) ||
      isFreeWebmailWithBrandOrAlias;

    if (hasDomainRisk) {
      suspiciousEmails.push(emailEnt.normalizedValue);
      allSuspiciousEmailDomainsAlreadyInUrl.push(urlDomainsScored.has(emailDom));
    }
  }

  if (suspiciousEmails.length > 0) {
    const sharedWithUrl =
      allSuspiciousEmailDomainsAlreadyInUrl.length > 0 &&
      allSuspiciousEmailDomainsAlreadyInUrl.every(Boolean);

    candidateSignals.push({
      code: 'SUSPICIOUS_EMAIL_DOMAIN',
      category: 'SUSPICIOUS_EMAIL_DOMAIN',
      indicatorName: categoriesCfg.SUSPICIOUS_EMAIL_DOMAIN.label,
      description: sharedWithUrl
        ? `${categoriesCfg.SUSPICIOUS_EMAIL_DOMAIN.description} (Email domain already counted under Suspicious or Shortened URLs; +0 pts to prevent double-counting.)`
        : categoriesCfg.SUSPICIOUS_EMAIL_DOMAIN.description,
      evidenceItems: Array.from(new Set(suspiciousEmails)).slice(0, 4),
      skipPoints: sharedWithUrl,
    });
  }

  // 7. Bank account and IFSC references (and masked card reference if not already flagged)
  const bankEvidence = [];
  if (!isLegitTransactional) {
    for (const acc of groupedIdentifiers.bankAccounts || []) {
      bankEvidence.push(`Account:${acc}`);
    }
    for (const ifsc of groupedIdentifiers.ifscCodes || []) {
      bankEvidence.push(`IFSC:${ifsc}`);
    }
    for (const maskedCard of groupedIdentifiers.cardNumbers || []) {
      bankEvidence.push(`Card:${maskedCard}`);
    }
  }
  if (bankEvidence.length > 0) {
    candidateSignals.push({
      code: 'BANK_ACCOUNT_IFSC',
      category: 'BANK_ACCOUNT_IFSC',
      indicatorName: categoriesCfg.BANK_ACCOUNT_IFSC.label,
      description: categoriesCfg.BANK_ACCOUNT_IFSC.description,
      evidenceItems: bankEvidence.slice(0, 5),
    });
  }

  // Track KYC/Govt lure subcodes for classification & impersonation corroboration
  const kycOrGovtEvidence = [];
  for (const rule of TECH_OR_KYC_SUBRULES) {
    if (rule.subCode === 'APK_OR_REMOTE_ACCESS_LURE') continue;
    if (rule.ignoreInLegitTxn && isLegitTransactional) continue;
    const m = text.match(rule.pattern);
    if (m) {
      matchedSubCodes.add(rule.subCode);
      kycOrGovtEvidence.push(m[0].trim());
    }
  }

  // 8. Impersonation of trusted organizations (brand mention alone is NEVER sufficient)
  const hasOfficialDomain = (groupedIdentifiers.domains || []).some((d) => isOfficialDomain(d));
  const hasOtherSuspiciousSignal = candidateSignals.some(
    (s) =>
      s.category === 'CREDENTIAL_THEFT_REQUEST' ||
      s.category === 'SUSPICIOUS_URL' ||
      s.category === 'PAYMENT_UPI_REQUEST' ||
      s.category === 'CRYPTO_PAYMENT_REQUEST' ||
      s.category === 'URGENCY_THREAT' ||
      s.category === 'SUSPICIOUS_EMAIL_DOMAIN'
  );
  const hasUnofficialPhoneOnlyWithKyc =
    !hasOfficialDomain &&
    kycOrGovtEvidence.length > 0 &&
    (groupedIdentifiers.phoneNumbers || []).length > 0;

  if (
    impersonated.length > 0 &&
    !isLegitTransactional &&
    (hasOtherSuspiciousSignal || kycOrGovtEvidence.length > 0 || hasUnofficialPhoneOnlyWithKyc)
  ) {
    const brandEvidence = impersonated.map((e) => e.normalizedValue);
    if (kycOrGovtEvidence.length > 0) {
      brandEvidence.push(...kycOrGovtEvidence);
    }
    candidateSignals.push({
      code: 'BRAND_IMPERSONATION',
      category: 'BRAND_IMPERSONATION',
      indicatorName: categoriesCfg.BRAND_IMPERSONATION.label,
      description: categoriesCfg.BRAND_IMPERSONATION.description,
      evidenceItems: Array.from(new Set(brandEvidence)).slice(0, 5),
    });
  }

  // 9. Historical incident matches (actual DB records only; never invented)
  const historicalMatches = await matchHistoricalIncidents(groupedIdentifiers, {
    incidentLookupFn: historicalLookupFn,
  });

  if (historicalMatches.length > 0) {
    const topMatch = historicalMatches[0];
    const allMatchedIds = Array.from(
      new Set(historicalMatches.flatMap((m) => m.matchedIdentifiers || []))
    );
    const histCfg = categoriesCfg.HISTORICAL_INCIDENT_MATCH;
    const dynamicHistPoints = Math.min(
      histCfg.maxPoints,
      (histCfg.basePoints ?? 15) + allMatchedIds.length * (histCfg.perIdentifierPoints ?? 5)
    );
    candidateSignals.push({
      code: 'HISTORICAL_INCIDENT_MATCH',
      category: 'HISTORICAL_INCIDENT_MATCH',
      indicatorName: histCfg.label,
      description: `Matches concrete identifier(s) from database incident ${topMatch.incidentId} (${topMatch.scamCategory}).`,
      evidenceItems: allMatchedIds.slice(0, 6),
      customPoints: dynamicHistPoints,
    });
  }

  // Score allocation across non-overlapping categories
  const bucketBreakdown = {};
  for (const [key, cfg] of Object.entries(categoriesCfg)) {
    bucketBreakdown[key] = {
      label: cfg.label,
      points: 0,
      maxPoints: cfg.maxPoints,
      matchedIndicators: [],
      evidence: [],
    };
  }

  const countedCategories = new Set();
  const detectedIndicators = [];
  const riskFactors = [];
  let rawScore = 0;

  for (const signal of candidateSignals) {
    const cfg = categoriesCfg[signal.category];
    const canScore = !signal.skipPoints && !countedCategories.has(signal.category);
    const pointsAssigned = canScore
      ? Math.min(cfg.maxPoints, signal.customPoints ?? cfg.weight)
      : 0;

    if (canScore && pointsAssigned > 0) {
      countedCategories.add(signal.category);
      rawScore += pointsAssigned;
      bucketBreakdown[signal.category].points = pointsAssigned;
    }

    bucketBreakdown[signal.category].matchedIndicators.push(signal.indicatorName);
    bucketBreakdown[signal.category].evidence.push(...signal.evidenceItems);

    const severityContribution = pointsToContributionSeverity(pointsAssigned, cfg.maxPoints);
    const evidencePhrase = signal.evidenceItems.join(', ');

    detectedIndicators.push({
      code: signal.code,
      indicatorName: signal.indicatorName,
      label: signal.indicatorName,
      category: signal.category,
      description: signal.description,
      evidencePhrase,
      evidence: evidencePhrase,
      evidenceItems: signal.evidenceItems,
      pointsAssigned,
      weight: pointsAssigned,
      severityContribution,
      severity: severityContribution,
      scoringBucket: signal.category,
      countedInScore: canScore && pointsAssigned > 0,
    });

    riskFactors.push({
      code: signal.code,
      category: signal.category,
      label: signal.indicatorName,
      pointsAssigned,
      maxPoints: cfg.maxPoints,
      countedInScore: canScore && pointsAssigned > 0,
      severity: severityContribution,
      evidence: signal.evidenceItems,
      reason: signal.description,
    });
  }

  // 10. Multiple suspicious communication indicators (corroboration bonus when >= 3 core categories fire)
  const multiCfg = categoriesCfg.MULTI_INDICATOR_CORROBORATION;
  const minCore = multiCfg.minCoreCategories ?? 3;
  if (countedCategories.size >= minCore) {
    const activeLabels = Array.from(countedCategories).map(
      (cat) => categoriesCfg[cat]?.label || cat
    );
    const pointsAssigned = multiCfg.maxPoints;
    countedCategories.add('MULTI_INDICATOR_CORROBORATION');
    rawScore += pointsAssigned;
    bucketBreakdown.MULTI_INDICATOR_CORROBORATION.points = pointsAssigned;
    bucketBreakdown.MULTI_INDICATOR_CORROBORATION.matchedIndicators.push(multiCfg.label);
    bucketBreakdown.MULTI_INDICATOR_CORROBORATION.evidence.push(...activeLabels);

    const severityContribution = pointsToContributionSeverity(pointsAssigned, multiCfg.maxPoints);

    detectedIndicators.push({
      code: 'MULTI_INDICATOR_CORROBORATION',
      indicatorName: multiCfg.label,
      label: multiCfg.label,
      category: 'MULTI_INDICATOR_CORROBORATION',
      description: `${multiCfg.description} (${activeLabels.length} independent risk categories triggered).`,
      evidencePhrase: activeLabels.join('; '),
      evidence: activeLabels.join('; '),
      evidenceItems: activeLabels,
      pointsAssigned,
      weight: pointsAssigned,
      severityContribution,
      severity: severityContribution,
      scoringBucket: 'MULTI_INDICATOR_CORROBORATION',
      countedInScore: true,
    });

    riskFactors.push({
      code: 'MULTI_INDICATOR_CORROBORATION',
      category: 'MULTI_INDICATOR_CORROBORATION',
      label: multiCfg.label,
      pointsAssigned,
      maxPoints: multiCfg.maxPoints,
      countedInScore: true,
      severity: severityContribution,
      evidence: activeLabels,
      reason: `${activeLabels.length} distinct risk indicator categories detected concurrently.`,
    });
  }

  const threatScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const threatSeverity = mapScoreToSeverity(threatScore);

  // Compute contribution percentages relative to total un-clamped raw points
  const percentDenom = rawScore > 0 ? rawScore : 1;
  for (const ind of detectedIndicators) {
    ind.contributionPercent =
      rawScore > 0 ? Math.round((ind.pointsAssigned / percentDenom) * 100) : 0;
  }
  for (const rf of riskFactors) {
    rf.contributionPercent =
      rawScore > 0 ? Math.round((rf.pointsAssigned / percentDenom) * 100) : 0;
  }

  // Positive & Negative signals for balanced explainability
  const positiveSignals = [];
  const officialDomainsFound = (groupedIdentifiers.domains || []).filter((d) =>
    isOfficialDomain(d)
  );
  if (officialDomainsFound.length > 0) {
    positiveSignals.push({
      code: 'OFFICIAL_VERIFIED_DOMAIN',
      label: 'Official Organization Domain Referenced',
      description:
        'Message references domain(s) matching the verified official organization allowlist.',
      evidence: officialDomainsFound.join(', '),
    });
  }
  if (hasSecurityAwarenessDisclaimer(text)) {
    positiveSignals.push({
      code: 'SECURITY_AWARENESS_DISCLAIMER',
      label: 'Defensive Credential Warning Present',
      description:
        'Message explicitly warns recipients not to share OTPs, PINs, or CVVs.',
      evidence: 'Defensive non-sharing notice',
    });
  }
  if (isLegitTransactional) {
    positiveSignals.push({
      code: 'INFORMATIONAL_TRANSACTION_CONTEXT',
      label: 'Standard Informational Transaction Alert Context',
      description:
        'Matches routine debit/credit/statement notification phrasing without malicious links or payment demands.',
      evidence: 'Informational banking notice pattern',
    });
  }
  if (historicalMatches.length === 0) {
    positiveSignals.push({
      code: 'NO_HISTORICAL_INCIDENT_MATCH',
      label: 'No Historical Scam Database Match',
      description:
        'Extracted identifiers did not match any recorded scam incident in the database.',
      evidence: '0 database matches',
    });
  }
  if (threatScore === 0) {
    positiveSignals.push({
      code: 'NO_THREAT_INDICATORS',
      label: 'No Active Threat Indicators Detected',
      description:
        'No phishing URLs, credential theft requests, coercive urgency, or payment lures were detected.',
      evidence: 'Score 0/100',
    });
  }

  const negativeSignals = detectedIndicators.map((ind) => ({
    code: ind.code,
    category: ind.category,
    label: ind.indicatorName,
    pointsAssigned: ind.pointsAssigned,
    countedInScore: ind.countedInScore,
    evidence: ind.evidence,
    description: ind.description,
  }));

  const riskCategory = classifyRiskCategory({
    threatScore,
    countedCategories,
    matchedSubCodes,
    historicalMatches,
  });

  const { recommendations, recommendationsDetail } = generateRecommendations({
    countedCategories,
    matchedSubCodes,
    groupedIdentifiers,
    threatSeverity,
    historicalMatches,
  });

  // Human-readable investigation explanation & concise summary
  const activeFactorSummaries = riskFactors
    .filter((f) => f.pointsAssigned > 0)
    .map((f) => `${f.label} (+${f.pointsAssigned}/${f.maxPoints} pts: ${f.evidence.slice(0, 2).join(', ')})`);

  const investigationSummary =
    detectedIndicators.length === 0
      ? `Analyzed ${communicationSource} message: heuristic risk score ${threatScore}/100 (${threatSeverity}, category: ${riskCategory}). No scam indicators or historical database matches were detected.`
      : `Analyzed ${communicationSource} message: heuristic risk score ${threatScore}/100 (${threatSeverity}, category: ${riskCategory}) across ${detectedIndicators.length} indicator(s) and ${historicalMatches.length} historical match(es).`;

  const explanationParts = [investigationSummary];
  if (activeFactorSummaries.length > 0) {
    explanationParts.push(`Score contributions: ${activeFactorSummaries.join('; ')}.`);
  }
  if (positiveSignals.length > 0) {
    explanationParts.push(
      `Positive/mitigating signals: ${positiveSignals.map((p) => p.label).join(', ')}.`
    );
  }
  if (historicalMatches.length > 0) {
    explanationParts.push(
      `Database intelligence: matched ${historicalMatches.length} recorded incident(s) (${historicalMatches.map((m) => m.incidentId).join(', ')}).`
    );
  }
  explanationParts.push(
    'Note: This deterministic heuristic risk score (0-100) reflects rule and identifier evidence and is not a statistically validated probability of fraud.'
  );

  const explanation = explanationParts.join(' ');

  return {
    threatScore,
    threatSeverity,
    riskCategory,
    riskFactors,
    detectedIndicators,
    positiveSignals,
    negativeSignals,
    historicalMatches,
    recommendations,
    explanation,
    investigationSummary,
    bucketBreakdown,
    scoringExplanation: {
      method: 'DETERMINISTIC_HEURISTIC_V2',
      isProbabilistic: false,
      disclaimer:
        'Heuristic risk score based on configurable deterministic rule weights and database-backed identifier matching (0-100); not a statistically validated probability of fraud.',
      totalScore: threatScore,
      severity: threatSeverity,
      riskCategory,
      severityBands: {
        LOW: SEVERITY_THRESHOLDS.LOW.label,
        MEDIUM: SEVERITY_THRESHOLDS.MEDIUM.label,
        HIGH: SEVERITY_THRESHOLDS.HIGH.label,
        CRITICAL: SEVERITY_THRESHOLDS.CRITICAL.label,
      },
      summary: investigationSummary,
      explanation,
      bucketBreakdown,
      positiveSignals,
      negativeSignals,
      recommendationsDetail,
    },
    aiMetadata: {
      provider: 'heuristic',
      model: 'deterministic-10-category-v2',
      enriched: false,
    },
  };
}
