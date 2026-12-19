/**
 * Digital Evidence Extraction Engine (ScamLens AI)
 *
 * Dynamically extracts, validates, normalizes, and deduplicates digital identifiers
 * from arbitrary user-submitted suspicious communications using deterministic rules.
 * All suspicious URLs are handled strictly as inert text and are never fetched or executed.
 */

const URL_SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
  's.id',
  'bl.ink',
  'clk.sh',
  'short.io',
  'lnkd.in',
  't.ly',
  'v.gd',
  'u.nu',
]);

const KNOWN_UPI_HANDLES = new Set([
  'upi',
  'okicici',
  'okaxis',
  'oksbi',
  'okhdfcbank',
  'ybl',
  'ibl',
  'axl',
  'paytm',
  'apl',
  'icici',
  'sbi',
  'hdfcbank',
  'kotak',
  'axisbank',
  'indus',
  'federal',
  'barodampay',
  'fbl',
  'jio',
  'airtel',
  'freecharge',
  'slice',
  'jupiteraxis',
  'naviaxis',
  'ptyes',
  'ptaxis',
  'pthdfcbank',
  'ptsbi',
  'waicici',
  'wahdfcbank',
  'wasbi',
  'waaxis',
  'ikwik',
  'pingpay',
  'aubank',
  'idfcfirst',
  'yesbank',
]);

const KNOWN_IFSC_BANK_PREFIXES = new Set([
  'SBIN',
  'HDFC',
  'ICIC',
  'UTIB',
  'AXIS',
  'KKBK',
  'PUNB',
  'BARB',
  'CNRB',
  'UBIN',
  'IDFB',
  'YESB',
  'IOBA',
  'BKID',
  'MAHB',
  'AIRP',
  'PYTM',
  'FDRL',
  'INDB',
  'CIUB',
  'CITI',
  'HSBC',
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

const NON_DOMAIN_FILE_EXTENSIONS = new Set([
  'pdf',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'svg',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'ppt',
  'pptx',
  'txt',
  'csv',
  'zip',
  'rar',
  '7z',
  'apk',
  'exe',
  'msi',
  'dmg',
  'js',
  'css',
  'html',
  'json',
  'xml',
  'mp3',
  'mp4',
]);

const IMPERSONATED_CATALOG = [
  // Banks
  { canonical: 'State Bank of India', category: 'BANK', aliases: ['state bank of india', 'sbi', 'yonosbi', 'yono sbi'] },
  { canonical: 'HDFC Bank', category: 'BANK', aliases: ['hdfc bank', 'hdfc'] },
  { canonical: 'ICICI Bank', category: 'BANK', aliases: ['icici bank', 'icici'] },
  { canonical: 'Axis Bank', category: 'BANK', aliases: ['axis bank'] },
  { canonical: 'Kotak Mahindra Bank', category: 'BANK', aliases: ['kotak mahindra bank', 'kotak bank', 'kotak 811'] },
  { canonical: 'Punjab National Bank', category: 'BANK', aliases: ['punjab national bank', 'pnb'] },
  { canonical: 'Bank of Baroda', category: 'BANK', aliases: ['bank of baroda', 'bob world'] },
  { canonical: 'Canara Bank', category: 'BANK', aliases: ['canara bank'] },
  { canonical: 'Union Bank of India', category: 'BANK', aliases: ['union bank of india', 'union bank'] },
  { canonical: 'IDFC First Bank', category: 'BANK', aliases: ['idfc first bank', 'idfc bank'] },
  { canonical: 'Yes Bank', category: 'BANK', aliases: ['yes bank'] },
  { canonical: 'IndusInd Bank', category: 'BANK', aliases: ['indusind bank', 'indusind'] },
  { canonical: 'Reserve Bank of India', category: 'BANK', aliases: ['reserve bank of india', 'rbi'] },
  { canonical: 'Chase Bank', category: 'BANK', aliases: ['chase bank', 'chase'] },
  { canonical: 'Bank of America', category: 'BANK', aliases: ['bank of america'] },
  { canonical: 'Wells Fargo', category: 'BANK', aliases: ['wells fargo'] },

  // Government departments
  { canonical: 'Income Tax Department', category: 'GOVERNMENT_DEPARTMENT', aliases: ['income tax department', 'income tax india', 'e-filing portal', 'incometax'] },
  { canonical: 'EPFO', category: 'GOVERNMENT_DEPARTMENT', aliases: ['epfo', 'employees provident fund'] },
  { canonical: 'UIDAI / Aadhaar', category: 'GOVERNMENT_DEPARTMENT', aliases: ['uidai', 'aadhaar', 'aadhar'] },
  { canonical: 'TRAI', category: 'GOVERNMENT_DEPARTMENT', aliases: ['trai', 'telecom regulatory authority'] },
  { canonical: 'NPCI', category: 'GOVERNMENT_DEPARTMENT', aliases: ['npci', 'national payments corporation'] },
  { canonical: 'Cyber Crime Cell', category: 'GOVERNMENT_DEPARTMENT', aliases: ['cyber crime cell', 'cybercrime cell', 'cyber crime police', 'cybercrime portal', 'i4c'] },
  { canonical: 'Passport Seva', category: 'GOVERNMENT_DEPARTMENT', aliases: ['passport seva'] },
  { canonical: 'GST Department', category: 'GOVERNMENT_DEPARTMENT', aliases: ['gst department', 'gst portal', 'gstn'] },
  { canonical: 'Customs Department', category: 'GOVERNMENT_DEPARTMENT', aliases: ['customs department', 'indian customs', 'customs clearance'] },
  { canonical: 'Ministry of Home Affairs', category: 'GOVERNMENT_DEPARTMENT', aliases: ['ministry of home affairs', 'mha'] },
  { canonical: 'CBI', category: 'GOVERNMENT_DEPARTMENT', aliases: ['central bureau of investigation', 'cbi'] },
  { canonical: 'IRS', category: 'GOVERNMENT_DEPARTMENT', aliases: ['irs', 'internal revenue service'] },

  // Electricity providers
  { canonical: 'BESCOM', category: 'ELECTRICITY_PROVIDER', aliases: ['bescom'] },
  { canonical: 'MSEDCL / Mahavitaran', category: 'ELECTRICITY_PROVIDER', aliases: ['msedcl', 'mahavitaran'] },
  { canonical: 'Tata Power', category: 'ELECTRICITY_PROVIDER', aliases: ['tata power', 'tatapower'] },
  { canonical: 'Adani Electricity', category: 'ELECTRICITY_PROVIDER', aliases: ['adani electricity'] },
  { canonical: 'BSES', category: 'ELECTRICITY_PROVIDER', aliases: ['bses rajdhani', 'bses yamuna', 'bses'] },
  { canonical: 'TANGEDCO', category: 'ELECTRICITY_PROVIDER', aliases: ['tangedco', 'tneb'] },
  { canonical: 'UPPCL', category: 'ELECTRICITY_PROVIDER', aliases: ['uppcl'] },
  { canonical: 'CESC', category: 'ELECTRICITY_PROVIDER', aliases: ['cesc'] },
  { canonical: 'PSPCL', category: 'ELECTRICITY_PROVIDER', aliases: ['pspcl'] },
  { canonical: 'KSEB', category: 'ELECTRICITY_PROVIDER', aliases: ['kseb'] },
  { canonical: 'Torrent Power', category: 'ELECTRICITY_PROVIDER', aliases: ['torrent power'] },
  { canonical: 'Electricity Board', category: 'ELECTRICITY_PROVIDER', aliases: ['electricity board', 'electricity department', 'power distribution'] },

  // Courier services
  { canonical: 'India Post', category: 'COURIER_SERVICE', aliases: ['india post', 'indiapost', 'speed post'] },
  { canonical: 'Blue Dart', category: 'COURIER_SERVICE', aliases: ['blue dart', 'bluedart'] },
  { canonical: 'DTDC', category: 'COURIER_SERVICE', aliases: ['dtdc'] },
  { canonical: 'Delhivery', category: 'COURIER_SERVICE', aliases: ['delhivery'] },
  { canonical: 'DHL', category: 'COURIER_SERVICE', aliases: ['dhl express', 'dhl'] },
  { canonical: 'FedEx', category: 'COURIER_SERVICE', aliases: ['fedex'] },
  { canonical: 'UPS', category: 'COURIER_SERVICE', aliases: ['ups courier', 'ups parcel'] },
  { canonical: 'Ecom Express', category: 'COURIER_SERVICE', aliases: ['ecom express'] },
  { canonical: 'Aramex', category: 'COURIER_SERVICE', aliases: ['aramex'] },

  // Payment platforms
  { canonical: 'PhonePe', category: 'PAYMENT_PLATFORM', aliases: ['phonepe', 'phone pe'] },
  { canonical: 'Google Pay', category: 'PAYMENT_PLATFORM', aliases: ['google pay', 'gpay', 'g pay'] },
  { canonical: 'Paytm', category: 'PAYMENT_PLATFORM', aliases: ['paytm'] },
  { canonical: 'BHIM UPI', category: 'PAYMENT_PLATFORM', aliases: ['bhim upi', 'bhim'] },
  { canonical: 'Amazon Pay', category: 'PAYMENT_PLATFORM', aliases: ['amazon pay'] },
  { canonical: 'PayPal', category: 'PAYMENT_PLATFORM', aliases: ['paypal'] },
  { canonical: 'Razorpay', category: 'PAYMENT_PLATFORM', aliases: ['razorpay'] },
  { canonical: 'CRED', category: 'PAYMENT_PLATFORM', aliases: ['cred pay'] },
  { canonical: 'Binance', category: 'PAYMENT_PLATFORM', aliases: ['binance'] },
  { canonical: 'Coinbase', category: 'PAYMENT_PLATFORM', aliases: ['coinbase'] },
];

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function getContextWindow(text, start, end, radius = 65) {
  const from = Math.max(0, start - radius);
  const to = Math.min(text.length, end + radius);
  return text.slice(from, to).toLowerCase();
}

function overlapsAny(start, end, occupiedSpans) {
  return occupiedSpans.some((span) => start < span.end && end > span.start);
}

/**
 * Luhn checksum validation for credit/debit card numbers.
 */
export function passesLuhnCheck(digits) {
  let sum = 0;
  let shouldDouble = false;

  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9) return false;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

export function maskCardNumber(value = '') {
  const digits = String(value).replace(/\D/g, '');
  if (digits.length < 4) return '****';
  const last4 = digits.slice(-4);
  if (digits.length === 16) {
    return `****-****-****-${last4}`;
  }
  return `${'*'.repeat(Math.max(8, digits.length - 4))}${last4}`;
}

function detectCardNetwork(digits) {
  if (/^4\d{12}(\d{3})?(\d{3})?$/.test(digits)) return 'VISA';
  if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)\d{12})$/.test(digits)) {
    return 'MASTERCARD';
  }
  if (/^3[47]\d{13}$/.test(digits)) return 'AMEX';
  if (/^(?:6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return 'DISCOVER';
  if (/^(?:60|65|81|82|508)\d{13,14}$/.test(digits)) return 'RUPAY';
  return null;
}

function defangUrl(urlString) {
  return urlString.replace(/^https?:\/\//i, (match) =>
    match.toLowerCase().startsWith('https') ? 'hxxps://' : 'hxxp://'
  );
}

function normalizeDomain(hostname = '') {
  return hostname.trim().toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
}

function isLikelyIpV4(host) {
  return /^(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)$/.test(
    host
  );
}

function buildDomainIndicators(domain, context) {
  const indicators = [];
  const tld = domain.split('.').pop()?.toLowerCase() || '';

  if (SUSPICIOUS_TLDS.has(tld)) {
    indicators.push('SUSPICIOUS_TLD');
  }
  if (URL_SHORTENER_DOMAINS.has(domain)) {
    indicators.push('URL_SHORTENER_DOMAIN');
  }
  if (/(verify|secure|kyc|update|login|support|refund|reward|claim|alert|portal|pay)/.test(domain)) {
    indicators.push('PHISHING_KEYWORD_IN_DOMAIN');
  }
  if ((domain.match(/-/g) || []).length >= 2) {
    indicators.push('HYPHENATED_LOOKALIKE_DOMAIN');
  }
  if (/(click|login|verify|otp|kyc|suspend|blocked|update)/.test(context)) {
    indicators.push('CREDENTIAL_OR_URGENCY_CONTEXT');
  }

  return indicators;
}

/**
 * Extracts and normalizes all digital evidence identifiers from arbitrary message text.
 */
export function extractDigitalEvidence(rawText = '') {
  const text = String(rawText || '');
  const entityMap = new Map();
  const occupiedSpans = [];
  const cardMaskSpans = [];

  function addEntity({
    entityType,
    originalValue,
    normalizedValue,
    detectionMethod,
    confidence,
    associatedIndicators = [],
  }) {
    if (!normalizedValue) return;
    const key = `${entityType}::${normalizedValue.toLowerCase()}`;
    const existing = entityMap.get(key);

    if (existing) {
      const mergedIndicators = new Set([
        ...existing.associatedIndicators,
        ...associatedIndicators,
      ]);
      existing.associatedIndicators = Array.from(mergedIndicators);
      existing.confidence = Math.max(existing.confidence, confidence);
      return;
    }

    entityMap.set(key, {
      entityType,
      originalValue,
      normalizedValue,
      detectionMethod,
      confidence,
      associatedIndicators: Array.from(new Set(associatedIndicators)),
    });
  }

  // 1. Web Targets: URLs & Shortened URLs (never opened or executed; stored strictly as inert text)
  const urlRegex = /\b(?:https?:\/\/[^\s<>"')\]}]+|www\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:\/[^\s<>"')\]}]*)?)/gi;
  let match;
  while ((match = urlRegex.exec(text)) !== null) {
    const rawMatched = match[0].replace(/[.,;!?]+$/, '');
    const start = match.index;
    const end = start + rawMatched.length;
    occupiedSpans.push({ start, end });

    const candidateUrl = rawMatched.toLowerCase().startsWith('www.')
      ? `https://${rawMatched}`
      : rawMatched;

    let parsed;
    try {
      parsed = new URL(candidateUrl);
    } catch {
      continue;
    }

    const hostname = normalizeDomain(parsed.hostname);
    const normalizedPath = parsed.pathname === '/' ? '' : parsed.pathname;
    const normalizedUrl = `${parsed.protocol}//${hostname}${parsed.port ? `:${parsed.port}` : ''}${normalizedPath}${parsed.search}`;
    const context = getContextWindow(text, start, end);
    const isShortener =
      URL_SHORTENER_DOMAINS.has(hostname) && normalizedPath.length > 1;

    const urlIndicators = [
      'INERT_TEXT_ONLY',
      ...buildDomainIndicators(hostname, context),
    ];

    if (isLikelyIpV4(hostname)) {
      urlIndicators.push('IP_BASED_URL');
      addEntity({
        entityType: 'IP_ADDRESS',
        originalValue: parsed.hostname,
        normalizedValue: parsed.hostname,
        detectionMethod: 'URL_HOST_IPV4_PARSER',
        confidence: 96,
        associatedIndicators: ['IP_HOSTED_URL', 'OBFUSCATED_DESTINATION'],
      });
    } else if (hostname) {
      addEntity({
        entityType: 'DOMAIN',
        originalValue: parsed.hostname,
        normalizedValue: hostname,
        detectionMethod: 'URL_HOSTNAME_NORMALIZATION',
        confidence: 95,
        associatedIndicators: buildDomainIndicators(hostname, context),
      });
    }

    if (isShortener) {
      urlIndicators.push('SHORTENED_URL_OBFUSCATION');
      addEntity({
        entityType: 'SHORTENED_URL',
        originalValue: rawMatched,
        normalizedValue: normalizedUrl,
        detectionMethod: 'SHORTENER_DOMAIN_REGISTRY',
        confidence: 96,
        associatedIndicators: [
          ...urlIndicators,
          `DEFANGED:${defangUrl(normalizedUrl)}`,
        ],
      });
    } else {
      addEntity({
        entityType: 'URL',
        originalValue: rawMatched,
        normalizedValue: normalizedUrl,
        detectionMethod: 'URL_REGEX_AND_WHATWG_PARSER',
        confidence: 95,
        associatedIndicators: [
          ...urlIndicators,
          `DEFANGED:${defangUrl(normalizedUrl)}`,
        ],
      });
    }
  }

  // Detect bare shortener links without http:// or www. (e.g., bit.ly/3xYz9 or tinyurl.com/kyc99)
  const bareShortenerPattern = Array.from(URL_SHORTENER_DOMAINS)
    .map(escapeRegex)
    .join('|');
  const bareShortenerRegex = new RegExp(
    `\\b(?:${bareShortenerPattern})\\/[a-zA-Z0-9_-]{2,}\\b`,
    'gi'
  );
  while ((match = bareShortenerRegex.exec(text)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (overlapsAny(start, end, occupiedSpans)) continue;
    occupiedSpans.push({ start, end });

    const rawMatched = match[0];
    const [host, ...rest] = rawMatched.split('/');
    const normalizedHost = normalizeDomain(host);
    const normalizedUrl = `https://${normalizedHost}/${rest.join('/')}`;
    const context = getContextWindow(text, start, end);

    addEntity({
      entityType: 'SHORTENED_URL',
      originalValue: rawMatched,
      normalizedValue: normalizedUrl,
      detectionMethod: 'BARE_SHORTENER_PATH_REGEX',
      confidence: 92,
      associatedIndicators: [
        'INERT_TEXT_ONLY',
        'SHORTENED_URL_OBFUSCATION',
        ...buildDomainIndicators(normalizedHost, context),
        `DEFANGED:${defangUrl(normalizedUrl)}`,
      ],
    });

    addEntity({
      entityType: 'DOMAIN',
      originalValue: host,
      normalizedValue: normalizedHost,
      detectionMethod: 'SHORTENED_URL_HOST_EXTRACTION',
      confidence: 92,
      associatedIndicators: buildDomainIndicators(normalizedHost, context),
    });
  }

  // 2. Contact & Financial Handles with "@": Emails vs UPI IDs
  const atHandleRegex = /\b([a-zA-Z0-9._%+-]{2,64})@([a-zA-Z0-9.-]{2,64})\b/g;
  while ((match = atHandleRegex.exec(text)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const fullHandle = match[0].replace(/[.,;!?]+$/, '');
    const localPart = match[1];
    const domainOrPsp = match[2].replace(/[.,;!?]+$/, '').toLowerCase();
    const context = getContextWindow(text, start, end);

    const hasDot = domainOrPsp.includes('.');
    const ext = hasDot ? domainOrPsp.split('.').pop() : '';

    if (
      !hasDot &&
      (KNOWN_UPI_HANDLES.has(domainOrPsp) ||
        /\b(upi|vpa|gpay|google pay|phonepe|paytm|bhim|pay|transfer|refund|collect)\b/i.test(
          context
        ))
    ) {
      occupiedSpans.push({ start, end });
      const normalizedUpi = `${localPart.toLowerCase()}@${domainOrPsp}`;
      const indicators = ['UPI_PAYMENT_HANDLE'];
      if (KNOWN_UPI_HANDLES.has(domainOrPsp)) {
        indicators.push('VERIFIED_UPI_PSP_SUFFIX');
      }
      if (/\b(refund|collect|prize|reward|kyc|fee|deposit|pay)\b/i.test(context)) {
        indicators.push('PAYMENT_SOLICITATION_CONTEXT');
      }

      addEntity({
        entityType: 'UPI_ID',
        originalValue: fullHandle,
        normalizedValue: normalizedUpi,
        detectionMethod: KNOWN_UPI_HANDLES.has(domainOrPsp)
          ? 'UPI_PSP_REGISTRY_MATCH'
          : 'UPI_CONTEXTUAL_HANDLE_REGEX',
        confidence: KNOWN_UPI_HANDLES.has(domainOrPsp) ? 95 : 80,
        associatedIndicators: indicators,
      });
      continue;
    }

    if (
      hasDot &&
      /^[a-z]{2,24}$/i.test(ext) &&
      !NON_DOMAIN_FILE_EXTENSIONS.has(ext)
    ) {
      occupiedSpans.push({ start, end });
      const normalizedEmail = `${localPart.toLowerCase()}@${domainOrPsp}`;
      const normalizedDomain = normalizeDomain(domainOrPsp);
      const emailIndicators = buildDomainIndicators(normalizedDomain, context);
      if (/(support|security|admin|verify|helpdesk|billing|alert|claims)/.test(localPart.toLowerCase())) {
        emailIndicators.push('IMPERSONATION_MAILBOX_ALIAS');
      }

      addEntity({
        entityType: 'EMAIL',
        originalValue: fullHandle,
        normalizedValue: normalizedEmail,
        detectionMethod: 'RFC_EMAIL_REGEX_AND_TLD_CHECK',
        confidence: 94,
        associatedIndicators: emailIndicators,
      });

      addEntity({
        entityType: 'DOMAIN',
        originalValue: domainOrPsp,
        normalizedValue: normalizedDomain,
        detectionMethod: 'EMAIL_DOMAIN_EXTRACTION',
        confidence: 92,
        associatedIndicators: buildDomainIndicators(normalizedDomain, context),
      });
    }
  }

  // 3. Credit/Debit Card Candidates (Strict Luhn + BIN network validation)
  const cardRegex = /(?<!\d)(?:\d[\s-]?){13,19}(?!\d)/g;
  while ((match = cardRegex.exec(text)) !== null) {
    const rawMatched = match[0].trim();
    const start = match.index;
    const end = start + rawMatched.length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const digits = rawMatched.replace(/[\s-]/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    if (/^(\d)\1+$/.test(digits)) continue;

    const network = detectCardNetwork(digits);
    if (!network || !passesLuhnCheck(digits)) continue;

    occupiedSpans.push({ start, end });
    const maskedCard = maskCardNumber(digits);
    cardMaskSpans.push({ start, end, replacement: maskedCard });

    const context = getContextWindow(text, start, end);
    const indicators = ['LUHN_VERIFIED_CARD', `CARD_NETWORK_${network}`, 'CARD_NUMBER_MASKED'];
    if (/\b(card|cvv|expiry|exp|pin|debit|credit|visa|mastercard|rupay|verify)\b/i.test(context)) {
      indicators.push('CARD_PAYMENT_CONTEXT');
    }

    addEntity({
      entityType: 'CARD_NUMBER',
      originalValue: maskedCard,
      normalizedValue: maskedCard,
      detectionMethod: 'LUHN_CHECKSUM_AND_BIN_VALIDATION',
      confidence: indicators.includes('CARD_PAYMENT_CONTEXT') ? 96 : 86,
      associatedIndicators: indicators,
    });
  }

  // 4. IFSC Codes (11-character Indian Financial System Code: 4 alpha + '0' + 6 alphanumeric)
  const ifscRegex = /(?<![A-Za-z0-9])[A-Za-z]{4}0[A-Za-z0-9]{6}(?![A-Za-z0-9])/g;
  while ((match = ifscRegex.exec(text)) !== null) {
    const rawMatched = match[0];
    const start = match.index;
    const end = start + rawMatched.length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const normalizedIfsc = rawMatched.toUpperCase();
    const bankPrefix = normalizedIfsc.slice(0, 4);
    const branchPart = normalizedIfsc.slice(5);
    const context = getContextWindow(text, start, end);
    const hasDigitInBranch = /\d/.test(branchPart);
    const hasIfscContext = /\b(ifsc|branch|bank|neft|rtgs|imps|account|a\/c)\b/i.test(
      context
    );

    if (!hasDigitInBranch && !hasIfscContext && !KNOWN_IFSC_BANK_PREFIXES.has(bankPrefix)) {
      continue;
    }

    occupiedSpans.push({ start, end });
    const indicators = ['VALID_IFSC_FORMAT'];
    if (KNOWN_IFSC_BANK_PREFIXES.has(bankPrefix)) {
      indicators.push(`IFSC_BANK_PREFIX_${bankPrefix}`);
    }
    if (hasIfscContext) {
      indicators.push('BANKING_TRANSFER_CONTEXT');
    }

    addEntity({
      entityType: 'IFSC_CODE',
      originalValue: rawMatched,
      normalizedValue: normalizedIfsc,
      detectionMethod: 'RBI_IFSC_STRUCTURE_VALIDATION',
      confidence:
        KNOWN_IFSC_BANK_PREFIXES.has(bankPrefix) || hasIfscContext ? 95 : 82,
      associatedIndicators: indicators,
    });
  }

  // 5. Indian Mobile Numbers (+91 / 91 / 0 + 10 digits starting with 6-9)
  const indianMobileRegex =
    /(?<!\d)(?:(?:\+91|91)[\s.-]?|0)?([6-9]\d{4}[\s.-]?\d{5}|[6-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{4}|[6-9]\d{9})(?!\d)/g;
  while ((match = indianMobileRegex.exec(text)) !== null) {
    const rawMatched = match[0].trim();
    const start = match.index;
    const end = start + match[0].length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const allDigits = rawMatched.replace(/\D/g, '');
    const tenDigits = allDigits.slice(-10);
    if (!/^[6-9]\d{9}$/.test(tenDigits)) continue;

    const preceding = text.slice(Math.max(0, start - 35), start).toLowerCase();
    const hasExplicitAccountPrefix =
      /(?:a\/c|ac|acc|acct|account|beneficiary)\s*(?:no\.?|number)?\s*[:#-]?\s*$/.test(
        preceding
      ) && !/^\+91/.test(rawMatched);

    if (hasExplicitAccountPrefix) {
      continue;
    }

    occupiedSpans.push({ start, end });
    const normalizedPhone = `+91${tenDigits}`;
    const context = getContextWindow(text, start, end);
    const indicators = ['INDIAN_MOBILE_NUMBER'];
    if (/^\+?91/.test(rawMatched)) {
      indicators.push('EXPLICIT_INDIA_COUNTRY_CODE');
    }
    if (/\b(call|whatsapp|sms|contact|helpline|support|toll|verify)\b/i.test(context)) {
      indicators.push('CONTACT_SOLICITATION_CONTEXT');
    }

    addEntity({
      entityType: 'INDIAN_MOBILE',
      originalValue: rawMatched,
      normalizedValue: normalizedPhone,
      detectionMethod: 'INDIAN_TELECOM_PREFIX_AND_E164_NORMALIZATION',
      confidence: /^\+?91/.test(rawMatched) ? 96 : 90,
      associatedIndicators: indicators,
    });
  }

  // 5b. International Phone Numbers with explicit '+' prefix (non-overlapping with Indian mobile)
  const intlPhoneRegex = /(?<!\w)\+[1-9]\d{0,2}(?:[\s.-]\d{2,5}){2,4}(?!\d)/g;
  while ((match = intlPhoneRegex.exec(text)) !== null) {
    const rawMatched = match[0].trim();
    const start = match.index;
    const end = start + match[0].length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const digits = rawMatched.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) continue;

    occupiedSpans.push({ start, end });
    const normalizedPhone = `+${digits}`;
    const context = getContextWindow(text, start, end);
    const indicators = ['INTERNATIONAL_PHONE_NUMBER'];
    if (/\b(call|whatsapp|sms|contact|helpline|support|toll|reply|phone)\b/i.test(context)) {
      indicators.push('CONTACT_SOLICITATION_CONTEXT');
    }

    addEntity({
      entityType: 'PHONE',
      originalValue: rawMatched,
      normalizedValue: normalizedPhone,
      detectionMethod: 'INTL_E164_PHONE_REGEX',
      confidence: indicators.includes('CONTACT_SOLICITATION_CONTEXT') ? 92 : 84,
      associatedIndicators: indicators,
    });
  }

  // 6. Bank Account Number Candidates (9-18 digits, requires banking context & excludes random numbers)
  const bankAccountRegex = /(?<!\d)(?:\d[\s-]?){9,18}(?!\d)/g;
  while ((match = bankAccountRegex.exec(text)) !== null) {
    const rawMatched = match[0].trim();
    const start = match.index;
    const end = start + match[0].length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const digits = rawMatched.replace(/[\s-]/g, '');
    if (digits.length < 9 || digits.length > 18) continue;
    if (/^(\d)\1+$/.test(digits)) continue;

    const context = getContextWindow(text, start, end, 70);
    const hasBankingContext =
      /\b(account|a\/c|ac\s*no|acc\s*no|acct|account\s*number|bank|ifsc|neft|rtgs|imps|beneficiary|savings|current\s*account|deposit\s*to)\b/i.test(
        context
      );

    if (!hasBankingContext) continue;

    // Exclude order/tracking/reference/OTP/pin numbers if they precede the digits directly
    const immediatePrefix = text.slice(Math.max(0, start - 22), start).toLowerCase();
    if (/(?:order|tracking|awb|parcel|ticket|invoice|ref|reference|otp|pin)\s*(?:no|id|#|:)?\s*$/.test(immediatePrefix)) {
      continue;
    }

    occupiedSpans.push({ start, end });
    const indicators = ['BANKING_CONTEXT_VALIDATED'];
    if (/\b(ifsc|neft|rtgs|imps|beneficiary)\b/i.test(context)) {
      indicators.push('FUND_TRANSFER_INSTRUCTION');
    }

    addEntity({
      entityType: 'BANK_ACCOUNT',
      originalValue: rawMatched,
      normalizedValue: digits,
      detectionMethod: 'CONTEXT_GATED_DIGIT_LENGTH_VALIDATION',
      confidence: indicators.includes('FUND_TRANSFER_INSTRUCTION') ? 90 : 82,
      associatedIndicators: indicators,
    });
  }

  // 7. Standalone IPv4 Addresses
  const ipv4Regex =
    /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)(?!\d)/g;
  while ((match = ipv4Regex.exec(text)) !== null) {
    const rawMatched = match[0];
    const start = match.index;
    const end = start + rawMatched.length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const prefix = text.slice(Math.max(0, start - 2), start).toLowerCase();
    if (/v\s*$/.test(prefix)) continue;

    occupiedSpans.push({ start, end });
    addEntity({
      entityType: 'IP_ADDRESS',
      originalValue: rawMatched,
      normalizedValue: rawMatched,
      detectionMethod: 'IPV4_OCTET_RANGE_VALIDATION',
      confidence: 92,
      associatedIndicators: ['STANDALONE_IPV4_INDICATOR'],
    });
  }

  // 8. Standalone Domains (excluding already-matched URLs/emails/IPs/file extensions)
  const domainRegex =
    /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b/g;
  while ((match = domainRegex.exec(text)) !== null) {
    const rawMatched = match[0];
    const start = match.index;
    const end = start + rawMatched.length;
    if (overlapsAny(start, end, occupiedSpans)) continue;

    const ext = rawMatched.split('.').pop()?.toLowerCase() || '';
    if (NON_DOMAIN_FILE_EXTENSIONS.has(ext)) continue;
    if (/^\d+(\.\d+)+$/.test(rawMatched)) continue;

    const normalized = normalizeDomain(rawMatched);
    const context = getContextWindow(text, start, end);
    occupiedSpans.push({ start, end });

    addEntity({
      entityType: 'DOMAIN',
      originalValue: rawMatched,
      normalizedValue: normalized,
      detectionMethod: 'STANDALONE_HOSTNAME_VALIDATION',
      confidence: SUSPICIOUS_TLDS.has(ext) ? 90 : 84,
      associatedIndicators: buildDomainIndicators(normalized, context),
    });
  }

  // 9. Impersonated Entities (Banks, Govt Depts, Electricity Providers, Couriers, Payment Platforms)
  for (const entry of IMPERSONATED_CATALOG) {
    for (const alias of entry.aliases) {
      const aliasRegex = new RegExp(`\\b${escapeRegex(alias)}\\b`, 'gi');
      const aliasMatch = aliasRegex.exec(text);
      if (!aliasMatch) continue;

      const context = getContextWindow(
        text,
        aliasMatch.index,
        aliasMatch.index + aliasMatch[0].length,
        90
      );
      const indicators = [`IMPERSONATED_${entry.category}`];

      if (entry.category === 'ELECTRICITY_PROVIDER' && /\b(disconnect|bill|power cut|unpaid|tonight|update)\b/i.test(context)) {
        indicators.push('ELECTRICITY_DISCONNECTION_SCAM_PATTERN');
      }
      if (entry.category === 'COURIER_SERVICE' && /\b(customs|parcel|held|duty|delivery fee|package)\b/i.test(context)) {
        indicators.push('COURIER_CUSTOMS_FEE_PATTERN');
      }
      if (entry.category === 'GOVERNMENT_DEPARTMENT' && /\b(arrest|warrant|penalty|tax|refund|kyc|blocked|aadhaar)\b/i.test(context)) {
        indicators.push('GOVERNMENT_COERCION_OR_TAX_PATTERN');
      }
      if (entry.category === 'BANK' && /\b(kyc|blocked|suspended|otp|pan|account|verify|login)\b/i.test(context)) {
        indicators.push('BANK_KYC_OR_SUSPENSION_PATTERN');
      }
      if (entry.category === 'PAYMENT_PLATFORM' && /\b(cashback|refund|request|approve|pin|wallet|kyc)\b/i.test(context)) {
        indicators.push('PAYMENT_PLATFORM_LURE_PATTERN');
      }

      addEntity({
        entityType: 'IMPERSONATED_ENTITY',
        originalValue: aliasMatch[0],
        normalizedValue: entry.canonical,
        detectionMethod: 'IMPERSONATION_CATALOG_BOUNDARY_MATCH',
        confidence: indicators.length > 1 ? 94 : 84,
        associatedIndicators: indicators,
      });
      break;
    }
  }

  const extractedEntities = Array.from(entityMap.values());

  // Build grouped summary compatible with Investigation & historical matching
  const grouped = {
    urls: [],
    shortenedUrls: [],
    domains: [],
    emails: [],
    phoneNumbers: [],
    upiIds: [],
    ifscCodes: [],
    bankAccounts: [],
    cardNumbers: [],
    cryptoWallets: [],
    ipAddresses: [],
    paymentHandles: [],
    impersonatedEntities: [],
    brandMentions: [],
  };

  for (const entity of extractedEntities) {
    switch (entity.entityType) {
      case 'URL':
        grouped.urls.push(entity.normalizedValue);
        break;
      case 'SHORTENED_URL':
        grouped.shortenedUrls.push(entity.normalizedValue);
        grouped.urls.push(entity.normalizedValue);
        break;
      case 'DOMAIN':
        grouped.domains.push(entity.normalizedValue);
        break;
      case 'EMAIL':
        grouped.emails.push(entity.normalizedValue);
        break;
      case 'INDIAN_MOBILE':
      case 'PHONE':
        grouped.phoneNumbers.push(entity.normalizedValue);
        break;
      case 'UPI_ID':
        grouped.upiIds.push(entity.normalizedValue);
        grouped.paymentHandles.push(entity.normalizedValue);
        break;
      case 'IFSC_CODE':
        grouped.ifscCodes.push(entity.normalizedValue);
        break;
      case 'BANK_ACCOUNT':
        grouped.bankAccounts.push(entity.normalizedValue);
        break;
      case 'CARD_NUMBER':
        grouped.cardNumbers.push(entity.normalizedValue);
        break;
      case 'IP_ADDRESS':
        grouped.ipAddresses.push(entity.normalizedValue);
        break;
      case 'IMPERSONATED_ENTITY':
        grouped.impersonatedEntities.push(entity.normalizedValue);
        grouped.brandMentions.push(entity.normalizedValue);
        break;
      default:
        break;
    }
  }

  // Also preserve crypto wallet extraction if present in messages
  const cryptoMatches = [
    ...(text.match(/\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b/g) || []),
    ...(text.match(/\b0x[a-fA-F0-9]{40}\b/g) || []),
  ];
  const seenWallets = new Set();
  for (const wallet of cryptoMatches) {
    const key = wallet.toLowerCase();
    if (!seenWallets.has(key)) {
      seenWallets.add(key);
      grouped.cryptoWallets.push(wallet);
      extractedEntities.push({
        entityType: 'CRYPTO_WALLET',
        originalValue: wallet,
        normalizedValue: wallet,
        detectionMethod: 'BLOCKCHAIN_ADDRESS_FORMAT_REGEX',
        confidence: 94,
        associatedIndicators: ['CRYPTO_WALLET_ADDRESS'],
      });
    }
  }

  let sanitizedMessage = text;
  if (cardMaskSpans.length > 0) {
    cardMaskSpans.sort((a, b) => b.start - a.start);
    for (const span of cardMaskSpans) {
      sanitizedMessage =
        sanitizedMessage.slice(0, span.start) +
        span.replacement +
        sanitizedMessage.slice(span.end);
    }
  }

  return {
    extractedEntities,
    groupedIdentifiers: grouped,
    sanitizedMessage,
  };
}
