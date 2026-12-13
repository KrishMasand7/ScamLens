import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  extractDigitalEvidence,
  maskCardNumber,
  passesLuhnCheck,
} from '../src/services/evidenceExtractionService.js';
import {
  DEFAULT_SCORING_CONFIG,
  SEVERITY_THRESHOLDS,
  mapScoreToSeverity,
  scoreThreatEvidence,
} from '../src/services/threatScoringService.js';
import { scoreToSeverity as facadeScoreToSeverity } from '../src/services/threatAnalysisService.js';
import { scoreToSeverity as frontendScoreToSeverity } from '../../frontend/src/utils/riskStyles.js';

async function analyzeText(
  originalMessage,
  { communicationSource = 'SMS', historicalLookupFn = null, config = DEFAULT_SCORING_CONFIG } = {}
) {
  const { extractedEntities, groupedIdentifiers, sanitizedMessage } =
    extractDigitalEvidence(originalMessage);

  const analysis = await scoreThreatEvidence({
    originalMessage,
    communicationSource,
    extractedEntities,
    groupedIdentifiers,
    config,
    historicalLookupFn,
  });

  return {
    analysis,
    extractedEntities,
    groupedIdentifiers,
    sanitizedMessage,
  };
}

describe('Module 3: Severity Threshold Consistency & Boundaries', () => {
  it('enforces exact boundary thresholds across backend and frontend mappers', () => {
    const boundaries = [
      [0, 'LOW'],
      [24, 'LOW'],
      [25, 'MEDIUM'],
      [49, 'MEDIUM'],
      [50, 'HIGH'],
      [74, 'HIGH'],
      [75, 'CRITICAL'],
      [100, 'CRITICAL'],
    ];

    assert.deepEqual(SEVERITY_THRESHOLDS.LOW, { min: 0, max: 24, label: '0-24' });
    assert.deepEqual(SEVERITY_THRESHOLDS.MEDIUM, { min: 25, max: 49, label: '25-49' });
    assert.deepEqual(SEVERITY_THRESHOLDS.HIGH, { min: 50, max: 74, label: '50-74' });
    assert.deepEqual(SEVERITY_THRESHOLDS.CRITICAL, { min: 75, max: 100, label: '75-100' });

    for (const [score, expected] of boundaries) {
      assert.equal(mapScoreToSeverity(score), expected, `backend score ${score}`);
      assert.equal(facadeScoreToSeverity(score), expected, `facade score ${score}`);
      assert.equal(frontendScoreToSeverity(score), expected, `frontend score ${score}`);
    }
  });
});

describe('Module 3: Core Scam & Benign Scenarios', () => {
  it('1. scores a completely benign message as 0 LOW with positive signals', async () => {
    const { analysis } = await analyzeText(
      'Hi team, our weekly engineering standup has been moved to 3:30 PM tomorrow in Conference Room B.',
      { communicationSource: 'EMAIL' }
    );

    assert.equal(analysis.threatScore, 0);
    assert.equal(analysis.threatSeverity, 'LOW');
    assert.equal(analysis.riskCategory, 'BENIGN');
    assert.equal(analysis.detectedIndicators.length, 0);
    assert.equal(analysis.negativeSignals.length, 0);
    assert.ok(analysis.positiveSignals.some((s) => s.code === 'NO_THREAT_INDICATORS'));
    assert.ok(analysis.recommendations.length >= 1);
    assert.match(analysis.explanation, /not a statistically validated probability of fraud/i);
  });

  it('2. detects a suspicious shortened URL and recommends not clicking it', async () => {
    const { analysis, groupedIdentifiers } = await analyzeText(
      'Please check your document status here: https://bit.ly/3xYz9abc',
      { communicationSource: 'SMS' }
    );

    assert.equal(groupedIdentifiers.shortenedUrls.length, 1);
    assert.equal(analysis.threatScore, 25);
    assert.equal(analysis.threatSeverity, 'MEDIUM');
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'SUSPICIOUS_URL'));
    assert.ok(analysis.recommendations.some((r) => /do not click/i.test(r)));
  });

  it('3. detects bank impersonation with a payment request as HIGH/CRITICAL', async () => {
    const { analysis } = await analyzeText(
      'HDFC Bank Alert: Your KYC is expired. Pay Rs 999 verification fee immediately to hdfc.kyc@ybl or transfer to A/C 123456789012 IFSC HDFC0001234.',
      { communicationSource: 'SMS' }
    );

    assert.ok(analysis.threatScore >= 50, `Expected >= 50, got ${analysis.threatScore}`);
    assert.ok(['HIGH', 'CRITICAL'].includes(analysis.threatSeverity));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'BRAND_IMPERSONATION'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'PAYMENT_UPI_REQUEST'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'BANK_ACCOUNT_IFSC'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'URGENCY_THREAT'));
    assert.ok(analysis.recommendations.some((r) => /official/i.test(r)));
  });

  it('4. detects an OTP theft attempt while not flagging defensive bank OTP notices', async () => {
    const { analysis: theft } = await analyzeText(
      'SBI Security: Your account is suspended. Share your OTP and ATM PIN immediately to reactivate your card.',
      { communicationSource: 'WHATSAPP' }
    );

    assert.ok(theft.threatScore >= 50, `Expected >= 50, got ${theft.threatScore}`);
    assert.ok(['HIGH', 'CRITICAL'].includes(theft.threatSeverity));
    assert.ok(theft.detectedIndicators.some((i) => i.category === 'CREDENTIAL_THEFT_REQUEST'));
    assert.ok(theft.recommendations.some((r) => /do not share otps/i.test(r)));

    const { analysis: legitOtp } = await analyzeText(
      'Your OTP for transaction of Rs. 450.00 is 482910. Do not share your OTP with anyone. If not done by you, call official helpline.',
      { communicationSource: 'SMS' }
    );
    assert.equal(legitOtp.threatScore, 0);
    assert.equal(legitOtp.threatSeverity, 'LOW');
    assert.ok(legitOtp.positiveSignals.some((s) => s.code === 'SECURITY_AWARENESS_DISCLAIMER'));
  });

  it('5. detects a cryptocurrency investment scam', async () => {
    const { analysis, groupedIdentifiers } = await analyzeText(
      'Join Binance VIP signals for guaranteed returns of 35% weekly! Send 500 USDT to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e or visit https://quantum-yield-vip.xyz/signup.',
      { communicationSource: 'TELEGRAM' }
    );

    assert.equal(groupedIdentifiers.cryptoWallets.length, 1);
    assert.ok(analysis.threatScore >= 50, `Expected >= 50, got ${analysis.threatScore}`);
    assert.equal(analysis.riskCategory, 'CRYPTO_SCAM');
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'CRYPTO_PAYMENT_REQUEST'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'SUSPICIOUS_URL'));
    assert.ok(analysis.recommendations.some((r) => /cryptocurrency/i.test(r)));
  });

  it('6. detects a delivery fee scam', async () => {
    const { analysis } = await analyzeText(
      'DHL Express: Your parcel #DL88421 is held at customs. Pay the $2.95 clearance fee immediately at https://dhl-parcel-clear.test/pay.',
      { communicationSource: 'SMS' }
    );

    assert.ok(analysis.threatScore >= 75, `Expected CRITICAL >= 75, got ${analysis.threatScore}`);
    assert.equal(analysis.threatSeverity, 'CRITICAL');
    assert.equal(analysis.riskCategory, 'DELIVERY_SCAM');
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'PAYMENT_UPI_REQUEST'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'SUSPICIOUS_URL'));
    assert.ok(analysis.detectedIndicators.some((i) => i.category === 'BRAND_IMPERSONATION'));
  });

  it('7. ensures a suspicious message containing only a mobile number does not get a HIGH risk score', async () => {
    const { analysis, groupedIdentifiers } = await analyzeText(
      'Please call +91 9876543210 regarding your inquiry.',
      { communicationSource: 'SMS' }
    );

    assert.deepEqual(groupedIdentifiers.phoneNumbers, ['+919876543210']);
    assert.equal(analysis.threatScore, 0);
    assert.equal(analysis.threatSeverity, 'LOW');

    const { analysis: urgentPhoneOnly } = await analyzeText(
      'Urgent: please call +91 9876543210.',
      { communicationSource: 'SMS' }
    );
    assert.ok(urgentPhoneOnly.threatScore < 25);
    assert.equal(urgentPhoneOnly.threatSeverity, 'LOW');
  });

  it('8. scores a message containing a legitimate official URL as LOW with positive signal', async () => {
    const { analysis } = await analyzeText(
      'HDFC Bank: Your monthly statement is ready. View it securely at https://www.hdfcbank.com/personal/ways-to-bank.',
      { communicationSource: 'EMAIL' }
    );

    assert.equal(analysis.threatScore, 0);
    assert.equal(analysis.threatSeverity, 'LOW');
    assert.equal(analysis.detectedIndicators.length, 0);
    assert.ok(analysis.positiveSignals.some((s) => s.code === 'OFFICIAL_VERIFIED_DOMAIN'));
  });

  it('9. prevents double-counting across overlapping indicators and shared domains', async () => {
    const single = await analyzeText(
      'URGENT: Pay Rs 500 processing fee via https://sbi-verify-portal.xyz/login and email support@sbi-verify-portal.xyz.',
      { communicationSource: 'EMAIL' }
    );

    const repeated = await analyzeText(
      'URGENT! Final notice! Act immediately within 24 hours or account suspended! Pay Rs 500 processing fee and registration fee via scam@ybl or gift card at https://sbi-verify-portal.xyz/login and https://bit.ly/3xYz9abc and email support@sbi-verify-portal.xyz.',
      { communicationSource: 'EMAIL' }
    );

    // Every scored category must appear with pointsAssigned <= its maxPoints
    const categoryTotals = {};
    for (const factor of repeated.analysis.riskFactors) {
      categoryTotals[factor.category] = (categoryTotals[factor.category] || 0) + factor.pointsAssigned;
    }
    for (const [category, pts] of Object.entries(categoryTotals)) {
      const max = DEFAULT_SCORING_CONFIG.categories[category].maxPoints;
      assert.ok(pts <= max, `${category} exceeded maxPoints (${pts} > ${max})`);
    }

    // Shared domain across URL and Email must NOT be double-counted
    const emailFactor = single.analysis.riskFactors.find(
      (f) => f.category === 'SUSPICIOUS_EMAIL_DOMAIN'
    );
    assert.ok(emailFactor, 'Expected SUSPICIOUS_EMAIL_DOMAIN corroborating factor');
    assert.equal(emailFactor.pointsAssigned, 0);
    assert.equal(emailFactor.countedInScore, false);
  });

  it('10. returns empty historicalMatches when database has no matching incident', async () => {
    const nonMatchingDbLookup = async () => [
      {
        _id: '507f1f77bcf86cd799439011',
        incidentId: 'INC-DEMO-001',
        incidentTitle: '[DEMO] Unrelated Bank Phish',
        scamCategory: 'PHISHING',
        extractedEntities: {
          domains: ['novabank-verify-portal.example'],
          emails: ['security@novabank-verify-portal.example'],
          urls: ['https://novabank-verify-portal.example/login'],
          phoneNumbers: [],
          cryptoWallets: [],
          paymentHandles: [],
          ipAddresses: [],
          brandMentions: ['State Bank of India'],
        },
        isDemoData: true,
      },
    ];

    const { analysis } = await analyzeText(
      'State Bank of India customer feedback survey from support@unrelated-vendor.org or +91 9123456789.',
      {
        communicationSource: 'EMAIL',
        historicalLookupFn: nonMatchingDbLookup,
      }
    );

    assert.equal(analysis.historicalMatches.length, 0);
    assert.ok(
      !analysis.detectedIndicators.some((i) => i.category === 'HISTORICAL_INCIDENT_MATCH')
    );
    assert.ok(analysis.positiveSignals.some((s) => s.code === 'NO_HISTORICAL_INCIDENT_MATCH'));
  });
});

describe('Module 3: Safeguards, Determinism & Card Masking', () => {
  it('never establishes fraud from a bank account/IFSC alone or brand mention alone', async () => {
    const { analysis: bankOnly } = await analyzeText(
      'Beneficiary A/C 123456789012, IFSC SBIN0001234.',
      { communicationSource: 'OTHER' }
    );
    assert.ok(bankOnly.threatScore < 25);
    assert.equal(bankOnly.threatSeverity, 'LOW');

    const { analysis: brandOnly } = await analyzeText(
      'I visited State Bank of India and DHL offices today.',
      { communicationSource: 'OTHER' }
    );
    assert.equal(brandOnly.threatScore, 0);
    assert.equal(brandOnly.threatSeverity, 'LOW');
  });

  it('produces strictly deterministic scores across repeated evaluations', async () => {
    const msg =
      'URGENT: Pay Rs 49 customs fee at https://bit.ly/3xYz9abc for your DHL parcel or share OTP!';
    const first = await analyzeText(msg, { communicationSource: 'SMS' });
    const second = await analyzeText(msg, { communicationSource: 'SMS' });

    assert.equal(first.analysis.threatScore, second.analysis.threatScore);
    assert.equal(first.analysis.threatSeverity, second.analysis.threatSeverity);
    assert.equal(first.analysis.riskCategory, second.analysis.riskCategory);
    assert.deepEqual(first.analysis.riskFactors, second.analysis.riskFactors);
    assert.deepEqual(first.analysis.recommendations, second.analysis.recommendations);
  });

  it('masks sensitive Luhn-valid card numbers in extracted entities and sanitizedMessage', async () => {
    const rawCard = '4242 4242 4242 4242';
    const compact = '4242424242424242';
    assert.equal(passesLuhnCheck(compact), true);
    assert.equal(maskCardNumber(compact), '****-****-****-4242');

    const { extractedEntities, groupedIdentifiers, sanitizedMessage, analysis } =
      await analyzeText(`Please verify your Visa card ${rawCard} and CVV immediately.`, {
        communicationSource: 'SMS',
      });

    assert.deepEqual(groupedIdentifiers.cardNumbers, ['****-****-****-4242']);
    assert.ok(!sanitizedMessage.includes(compact));
    assert.ok(!sanitizedMessage.includes(rawCard));
    assert.ok(sanitizedMessage.includes('****-****-****-4242'));

    const cardEntity = extractedEntities.find((e) => e.entityType === 'CARD_NUMBER');
    assert.ok(cardEntity);
    assert.equal(cardEntity.originalValue, '****-****-****-4242');
    assert.equal(cardEntity.normalizedValue, '****-****-****-4242');

    const serialized = JSON.stringify(analysis);
    assert.ok(!serialized.includes(compact));
    assert.ok(!serialized.includes(rawCard));
  });

  it('matches genuine historical incidents when concrete identifiers match', async () => {
    const matchingDbLookup = async () => [
      {
        _id: '507f1f77bcf86cd799439012',
        incidentId: 'INC-DEMO-008',
        incidentTitle: '[DEMO] Spoofed Payment Refund Verification Trap',
        scamCategory: 'PAYMENT_FRAUD',
        extractedEntities: {
          urls: ['https://paypal-refund-desk.example/cancel'],
          domains: ['paypal-refund-desk.example'],
          paymentHandles: ['refunddesk@paytm'],
        },
        isDemoData: true,
      },
    ];

    const { analysis } = await analyzeText(
      'Cancel your PayPal charge via https://paypal-refund-desk.example/cancel or pay refunddesk@paytm urgently.',
      {
        communicationSource: 'SMS',
        historicalLookupFn: matchingDbLookup,
      }
    );

    assert.equal(analysis.historicalMatches.length, 1);
    assert.equal(analysis.historicalMatches[0].incidentId, 'INC-DEMO-008');
    assert.ok(
      analysis.detectedIndicators.some((i) => i.category === 'HISTORICAL_INCIDENT_MATCH')
    );
    assert.equal(analysis.threatSeverity, 'CRITICAL');
  });
});
