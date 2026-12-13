import mongoose from 'mongoose';
import { env } from '../config/env.js';
import { ScamIncident } from '../models/ScamIncident.js';
import { Investigation } from '../models/Investigation.js';
import { User } from '../models/User.js';
import { AuditLog } from '../models/AuditLog.js';
import { syncExtractedEntities } from '../services/entityExtractorService.js';
import { logger } from '../utils/logger.js';

const DEMO_LABEL = 'DEMONSTRATION DATA - FICTIONAL SCAM INCIDENT';

const FICTIONAL_SCAM_INCIDENTS = [
  {
    incidentId: 'INC-DEMO-001',
    incidentTitle: '[DEMO] Urgent Banking Account Suspension Phishing Email',
    scamCategory: 'PHISHING',
    communicationSource: 'EMAIL',
    sampleCommunication:
      'URGENT NOTICE: Your NovaBank checking account has been temporarily locked due to an unauthorized login attempt. Verify your password and OTP within 24 hours at https://novabank-verify-portal.example/login or contact security@novabank-verify-portal.example.',
    extractedEntities: {
      urls: ['https://novabank-verify-portal.example/login'],
      domains: ['novabank-verify-portal.example'],
      emails: ['security@novabank-verify-portal.example'],
      phoneNumbers: [],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: ['Chase'],
    },
    threatIndicators: [
      'Urgency account suspension threat',
      'Lookalike verification domain',
      'Credential and OTP harvesting lure',
    ],
    severity: 'CRITICAL',
    description:
      '[DEMONSTRATION DATA] Fictional credential-harvesting email impersonating a retail bank security alert to steal login passwords and one-time codes.',
    timestamp: new Date('2026-11-18T09:15:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-002',
    incidentTitle: '[DEMO] Fake Parcel Customs Fee SMS Lure',
    scamCategory: 'DELIVERY_SCAM',
    communicationSource: 'SMS',
    sampleCommunication:
      'DHL Express Alert: Your parcel #DL88421 is held at customs. Pay the $2.95 clearance fee immediately at https://dhl-parcel-clear.test/pay or reply to +1-555-0142.',
    extractedEntities: {
      urls: ['https://dhl-parcel-clear.test/pay'],
      domains: ['dhl-parcel-clear.test'],
      emails: [],
      phoneNumbers: ['+1-555-0142'],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: ['DHL'],
    },
    threatIndicators: [
      'Small upfront customs fee lure',
      'Brand impersonation with unrelated domain',
      'SMS smishing call-to-action',
    ],
    severity: 'HIGH',
    description:
      '[DEMONSTRATION DATA] Fictional smishing text impersonating an international courier to capture payment card details via a bogus micro-fee.',
    timestamp: new Date('2026-11-20T14:30:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-003',
    incidentTitle: '[DEMO] Crypto Doubler Giveaway Impersonation',
    scamCategory: 'CRYPTO_SCAM',
    communicationSource: 'TELEGRAM',
    sampleCommunication:
      'Binance VIP Event! Send 0.2 ETH or BTC to our verified pool 0x742d35Cc6634C0532925a3b844Bc454e4438f44e and receive double your deposit within 10 minutes. Support: https://binance-bonus-pool.example',
    extractedEntities: {
      urls: ['https://binance-bonus-pool.example'],
      domains: ['binance-bonus-pool.example'],
      emails: [],
      phoneNumbers: [],
      cryptoWallets: ['0x742d35Cc6634C0532925a3b844Bc454e4438f44e'],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: ['Binance'],
    },
    threatIndicators: [
      'Guaranteed crypto doubling promise',
      'Advance-fee blockchain wallet address',
      'Exchange brand impersonation',
    ],
    severity: 'CRITICAL',
    description:
      '[DEMONSTRATION DATA] Fictional advance-fee cryptocurrency scam promising 2x returns to coerce victims into transferring funds to an attacker-controlled wallet.',
    timestamp: new Date('2026-11-22T18:05:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-004',
    incidentTitle: '[DEMO] Remote Data Entry Job Equipment Fee Scam',
    scamCategory: 'JOB_SCAM',
    communicationSource: 'WHATSAPP',
    sampleCommunication:
      'Congratulations! You are selected for a part-time remote analyst role at ApexLogistics paying $450/day, no experience needed. Contact hr@apex-careers-onboarding.example and pay a refundable $150 software deposit via $apexhrdemo.',
    extractedEntities: {
      urls: [],
      domains: ['apex-careers-onboarding.example'],
      emails: ['hr@apex-careers-onboarding.example'],
      phoneNumbers: [],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: ['$apexhrdemo'],
      brandMentions: [],
    },
    threatIndicators: [
      'Unrealistic daily pay with no experience',
      'Upfront onboarding/equipment deposit request',
      'Off-platform WhatsApp recruitment',
    ],
    severity: 'HIGH',
    description:
      '[DEMONSTRATION DATA] Fictional employment fraud requesting an upfront onboarding deposit through a peer-to-peer handle before granting remote work access.',
    timestamp: new Date('2026-11-24T11:20:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-005',
    incidentTitle: '[DEMO] Fake Antivirus & Remote Desktop Tech Support Alert',
    scamCategory: 'TECH_SUPPORT',
    communicationSource: 'WEBSITE',
    sampleCommunication:
      'CRITICAL MICROSOFT ALERT: Trojan virus detected on IP 198.51.100.42! Call toll-free +1-555-0199 immediately and install AnyDesk so our technician can secure your banking sessions.',
    extractedEntities: {
      urls: [],
      domains: [],
      emails: [],
      phoneNumbers: ['+1-555-0199'],
      cryptoWallets: [],
      ipAddresses: ['198.51.100.42'],
      paymentHandles: [],
      brandMentions: ['Microsoft'],
    },
    threatIndicators: [
      'Fake malware infection scareware',
      'Remote access tool installation request',
      'High-pressure toll-free callback lure',
    ],
    severity: 'HIGH',
    description:
      '[DEMONSTRATION DATA] Fictional browser scareware warning impersonating Microsoft support to gain remote desktop access and extract support fees.',
    timestamp: new Date('2026-11-25T16:40:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-006',
    incidentTitle: '[DEMO] Executive Gift Card Impersonation Request',
    scamCategory: 'IMPERSONATION',
    communicationSource: 'EMAIL',
    sampleCommunication:
      'Hi, I am stuck in a board meeting and cannot take calls. Please purchase five $100 Apple gift cards urgently and email the redemption codes to ceo.office.urgent@exec-mail-relay.example.',
    extractedEntities: {
      urls: [],
      domains: ['exec-mail-relay.example'],
      emails: ['ceo.office.urgent@exec-mail-relay.example'],
      phoneNumbers: [],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: ['Apple'],
    },
    threatIndicators: [
      'CEO/executive business email compromise pattern',
      'Gift card purchase and code-sharing request',
      'Communication channel isolation ("cannot take calls")',
    ],
    severity: 'HIGH',
    description:
      '[DEMONSTRATION DATA] Fictional Business Email Compromise (BEC) lure impersonating a company executive asking an employee to buy gift cards urgently.',
    timestamp: new Date('2026-11-27T08:50:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-007',
    incidentTitle: '[DEMO] High-Yield AI Trading Pool Investment Fraud',
    scamCategory: 'INVESTMENT_FRAUD',
    communicationSource: 'SOCIAL_MEDIA',
    sampleCommunication:
      'Join QuantumYield VIP signals for guaranteed returns of 35% weekly! Minimum deposit 500 USDT to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or register at https://quantum-yield-vip.test/signup.',
    extractedEntities: {
      urls: ['https://quantum-yield-vip.test/signup'],
      domains: ['quantum-yield-vip.test'],
      emails: [],
      phoneNumbers: [],
      cryptoWallets: ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: [],
    },
    threatIndicators: [
      'Guaranteed unrealistic weekly ROI',
      'Direct wallet deposit instruction',
      'Unregulated investment solicitation',
    ],
    severity: 'CRITICAL',
    description:
      '[DEMONSTRATION DATA] Fictional Ponzi/pig-butchering style investment pitch promising guaranteed weekly returns on deposited cryptocurrency.',
    timestamp: new Date('2026-11-29T13:10:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-008',
    incidentTitle: '[DEMO] Spoofed Payment Refund Verification Trap',
    scamCategory: 'PAYMENT_FRAUD',
    communicationSource: 'SMS',
    sampleCommunication:
      'PayPal Notice: A $499.00 charge was initiated. If you did not authorize this, cancel immediately by confirming your KYC update and PIN at https://paypal-refund-desk.example/cancel or paytm handle refunddesk@paytm.',
    extractedEntities: {
      urls: ['https://paypal-refund-desk.example/cancel'],
      domains: ['paypal-refund-desk.example'],
      emails: [],
      phoneNumbers: [],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: ['refunddesk@paytm'],
      brandMentions: ['PayPal'],
    },
    threatIndicators: [
      'Fake unauthorized charge panic trigger',
      'Spoofed refund portal URL',
      'Direct payment handle solicitation',
    ],
    severity: 'HIGH',
    description:
      '[DEMONSTRATION DATA] Fictional payment-reversal scam tricking recipients into authorizing outbound transfers or surrendering account credentials.',
    timestamp: new Date('2026-12-01T10:05:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-009',
    incidentTitle: '[DEMO] International Sweepstakes Lottery Processing Fee Scam',
    scamCategory: 'LOTTERY_SCAM',
    communicationSource: 'EMAIL',
    sampleCommunication:
      'Congratulations! Your email won $750,000 in the Global Euro Draw. To claim prize funds, send your full details and a $95 wire transfer processing fee to claims@euro-draw-payout.example or call +1-555-0177.',
    extractedEntities: {
      urls: [],
      domains: ['euro-draw-payout.example'],
      emails: ['claims@euro-draw-payout.example'],
      phoneNumbers: ['+1-555-0177'],
      cryptoWallets: [],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: [],
    },
    threatIndicators: [
      'Unsolicited lottery jackpot claim',
      'Advance wire transfer processing fee',
      'Personal PII harvesting request',
    ],
    severity: 'MEDIUM',
    description:
      '[DEMONSTRATION DATA] Fictional advance-fee lottery scam claiming an unsolicited prize win requiring upfront wire transfer processing fees.',
    timestamp: new Date('2026-12-03T15:25:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
  {
    incidentId: 'INC-DEMO-010',
    incidentTitle: '[DEMO] Social Engineering Romance Emergency Wire Lure',
    scamCategory: 'ROMANCE_SCAM',
    communicationSource: 'SOCIAL_MEDIA',
    sampleCommunication:
      'My flight back home was blocked at customs and my cards are frozen. Please send $600 via wire transfer or crypto wallet 0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7 so I can meet you tomorrow. Message me at elena.travels.demo@mail-demo.example.',
    extractedEntities: {
      urls: [],
      domains: ['mail-demo.example'],
      emails: ['elena.travels.demo@mail-demo.example'],
      phoneNumbers: [],
      cryptoWallets: ['0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7'],
      ipAddresses: [],
      paymentHandles: [],
      brandMentions: [],
    },
    threatIndicators: [
      'Fabricated travel/customs emergency',
      'Urgent wire or crypto transfer plea',
      'Emotional manipulation pattern',
    ],
    severity: 'MEDIUM',
    description:
      '[DEMONSTRATION DATA] Fictional confidence/romance fraud exploiting an urgent fabricated travel emergency to solicit irreversible funds.',
    timestamp: new Date('2026-12-05T19:45:00Z'),
    isDemoData: true,
    demoLabel: DEMO_LABEL,
  },
];

async function seedDatabase() {
  if (!env.mongoUri) {
    throw new Error('MONGO_URI is not set in environment variables.');
  }

  await mongoose.connect(env.mongoUri, {
    serverSelectionTimeoutMS: 5000,
  });
  logger.info(`Connected to MongoDB for seeding: ${mongoose.connection.host}`);

  // Ensure indexes match updated schema definitions (e.g. separate multikey indexes)
  await Promise.all([ScamIncident.syncIndexes(), Investigation.syncIndexes()]);

  // Seed a default demonstration SOC analyst user
  await User.findOneAndUpdate(
    { userId: 'USR-DEMO-ANALYST-01' },
    {
      $set: {
        userId: 'USR-DEMO-ANALYST-01',
        name: 'SOC Lead Analyst (Demo)',
        email: 'analyst.demo@scamlens.local',
        role: 'LEAD_INVESTIGATOR',
        organization: 'ScamLens AI SOC',
        isActive: true,
      },
    },
    { upsert: true, new: true }
  );

  let seededCount = 0;

  for (const incidentData of FICTIONAL_SCAM_INCIDENTS) {
    const incident = await ScamIncident.findOneAndUpdate(
      { incidentId: incidentData.incidentId },
      { $set: incidentData },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    const scoreMap = { LOW: 15, MEDIUM: 38, HIGH: 62, CRITICAL: 90 };
    await syncExtractedEntities({
      identifiers: incident.extractedEntities,
      riskScore: scoreMap[incident.severity] || 60,
      riskSeverity: incident.severity,
      incidentObjectId: incident._id,
      isDemoData: true,
    });

    seededCount += 1;
  }

  await AuditLog.create({
    action: 'SEED_DATABASE',
    resourceType: 'SCAM_INCIDENT',
    resourceId: 'BATCH-DEMO-10',
    status: 'SUCCESS',
    details: {
      seededIncidents: seededCount,
      isDemoData: true,
      note: 'All seeded incidents are explicitly labelled as fictional demonstration data.',
    },
  });

  logger.info(
    `Successfully seeded ${seededCount} fictional demonstration scam incidents.`
  );
  await mongoose.disconnect();
}

seedDatabase().catch((error) => {
  logger.error('Database seed failed', error);
  process.exit(1);
});
