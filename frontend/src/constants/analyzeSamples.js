export const COMMUNICATION_SOURCE_OPTIONS = [
  { value: 'SMS', label: 'SMS' },
  { value: 'WHATSAPP', label: 'WhatsApp' },
  { value: 'EMAIL', label: 'Email' },
  { value: 'TRANSACTION_ALERT', label: 'Transaction Alert' },
  { value: 'OTHER', label: 'Other' },
];

export const SAMPLE_MESSAGES = [
  {
    id: 'electricity-scam',
    label: 'Electricity Disconnection Scam (SMS)',
    source: 'SMS',
    message:
      'URGENT: Your BESCOM electricity power supply will be disconnected tonight at 9:30 PM due to unpaid bill update. Call immediately +91 9876543210 or update bill at http://bescom-bill-verify.xyz/pay and share OTP to avoid power cut.',
  },
  {
    id: 'bank-kyc-scam',
    label: 'Bank KYC Suspension Scam (SMS)',
    source: 'SMS',
    message:
      'Dear customer, your State Bank of India YONO KYC has expired and your account will be blocked within 24 hours. Click bit.ly/sbi-kyc-update99 immediately and enter your netbanking password and OTP to complete re-KYC or email support@sbi-kyc-alert.online.',
  },
  {
    id: 'lottery-scam',
    label: 'Lottery / Prize Claim Scam (WhatsApp)',
    source: 'WHATSAPP',
    message:
      'Congratulations! You have won a Rs. 25,00,000 KBC lucky draw prize! To claim your prize, pay a Rs. 4,500 processing fee immediately to UPI ID prizeclaim.desk@okaxis or transfer to A/C 918273645501 (IFSC: UTIB0001234). Contact +91 9123456789 urgently.',
  },
  {
    id: 'courier-scam',
    label: 'Courier Customs Fee Scam (SMS)',
    source: 'SMS',
    message:
      'India Post Alert: Your parcel tracking #IP8849201 is held at customs clearance. Pay Rs. 299 customs duty and redelivery fee within 2 hours at http://indiapost-parcel-track.top/clear or your shipment will be returned. Helpline: +91 9988776655.',
  },
  {
    id: 'fake-investment',
    label: 'Fake Crypto Investment Scam (WhatsApp)',
    source: 'WHATSAPP',
    message:
      'VIP Crypto Trading Signals! Guaranteed returns 300% weekly ROI, risk-free investment. Deposit 0.05 BTC or USDT to crypto wallet bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or register via https://vip-crypto-profits.click/join within 1 hour. Contact admin@binance-vip-desk.vip.',
  },
  {
    id: 'legitimate-bank',
    label: 'Legitimate Bank Notification (Transaction Alert)',
    source: 'TRANSACTION_ALERT',
    message:
      'HDFC Bank: INR 2,450.00 debited from A/C XX4821 on 13-Dec-26 via UPI Ref No 434812904321. Available balance: INR 48,320.50. If not done by you, visit https://hdfcbank.com or nearest branch. Bank never asks for your OTP, PIN or CVV.',
  },
];
