import { Building2, Globe, Landmark, Phone, Shield } from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { cn } from '@/utils/cn';

const EVIDENCE_CATEGORIES = [
  {
    key: 'contact',
    title: 'Contact Handles',
    icon: Phone,
    types: new Set(['EMAIL', 'INDIAN_MOBILE', 'PHONE_NUMBER', 'PHONE']),
    accentClass: 'text-accent-blue-glow border-accent-blue/25 bg-accent-blue/10',
    inertNotice: false,
  },
  {
    key: 'financial',
    title: 'Financial Handles',
    icon: Landmark,
    types: new Set([
      'UPI_ID',
      'IFSC_CODE',
      'BANK_ACCOUNT',
      'CARD_NUMBER',
      'CRYPTO_WALLET',
    ]),
    accentClass: 'text-risk-medium-soft border-risk-medium/25 bg-risk-medium/10',
    inertNotice: false,
  },
  {
    key: 'web',
    title: 'Web Targets',
    icon: Globe,
    types: new Set(['URL', 'SHORTENED_URL', 'DOMAIN', 'IP_ADDRESS']),
    accentClass: 'text-risk-high-soft border-risk-high/25 bg-risk-high/10',
    inertNotice: true,
  },
  {
    key: 'impersonated',
    title: 'Impersonated Entities',
    icon: Building2,
    types: new Set(['IMPERSONATED_ENTITY']),
    accentClass: 'text-accent-violet-glow border-accent-violet/25 bg-accent-violet/10',
    inertNotice: false,
  },
];

const ENTITY_TYPE_LABELS = {
  EMAIL: 'Email',
  INDIAN_MOBILE: 'Mobile',
  PHONE: 'Phone',
  PHONE_NUMBER: 'Phone',
  UPI_ID: 'UPI ID',
  IFSC_CODE: 'IFSC Code',
  BANK_ACCOUNT: 'Bank Account',
  CARD_NUMBER: 'Card (Masked)',
  CRYPTO_WALLET: 'Crypto Wallet',
  URL: 'URL',
  SHORTENED_URL: 'Shortened URL',
  DOMAIN: 'Domain',
  IP_ADDRESS: 'IPv4 Address',
  IMPERSONATED_ENTITY: 'Organization',
};

export function ExtractedEvidencePanel({ entities = [] }) {
  const safeEntities = Array.isArray(entities) ? entities : [];

  const grouped = EVIDENCE_CATEGORIES.map((category) => ({
    ...category,
    items: safeEntities.filter((entity) => category.types.has(entity.entityType)),
  }));

  return (
    <Card>
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">
            Extracted Digital Evidence
          </h2>
          <p className="text-xs text-slate-400">
            Identifiers grouped by category with extraction confidence. All URLs and domains are rendered as inert text.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 self-start rounded-full border border-border-subtle bg-navy-950/70 px-3 py-1 font-mono text-xs text-slate-300 sm:self-auto">
          <Shield className="h-3.5 w-3.5 text-accent-blue-glow" />
          {safeEntities.length} Extracted
        </span>
      </CardHeader>

      <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {grouped.map((group) => {
          const Icon = group.icon;
          return (
            <div
              key={group.key}
              className="flex flex-col rounded-xl border border-border-subtle bg-navy-950/60 p-4"
            >
              <div className="mb-3 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <div
                    className={cn(
                      'flex h-7 w-7 items-center justify-center rounded-lg border',
                      group.accentClass
                    )}
                  >
                    <Icon className="h-3.5 w-3.5" />
                  </div>
                  <h3 className="text-sm font-semibold text-white">
                    {group.title}
                  </h3>
                </div>
                <div className="flex items-center gap-2">
                  {group.inertNotice && (
                    <span className="rounded border border-border-subtle bg-navy-900 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Inert Text
                    </span>
                  )}
                  <span className="rounded-full bg-navy-800 px-2 py-0.5 font-mono text-xs text-slate-300 tabular-nums">
                    {group.items.length}
                  </span>
                </div>
              </div>

              {group.items.length === 0 ? (
                <p className="py-3 text-xs text-slate-500">
                  No {group.title.toLowerCase()} detected.
                </p>
              ) : (
                <ul className="space-y-2">
                  {group.items.map((item, idx) => {
                    const displayValue = item.normalizedValue || item.originalValue;
                    const confidence = Math.round(Number(item.confidence) || 0);
                    const typeLabel =
                      ENTITY_TYPE_LABELS[item.entityType] || item.entityType;

                    return (
                      <li
                        key={`${group.key}-${item.entityType}-${displayValue}-${idx}`}
                        className="rounded-lg border border-border-subtle bg-navy-900/80 px-3 py-2.5"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="rounded bg-navy-800 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-slate-300 border border-border-subtle">
                            {typeLabel}
                          </span>
                          <span className="font-mono text-[11px] text-accent-blue-glow tabular-nums">
                            {confidence}% confidence
                          </span>
                        </div>
                        {/* Strictly inert text: never render URLs or domains as clickable links */}
                        <code className="mt-1.5 block break-all font-mono text-xs text-slate-100">
                          {displayValue}
                        </code>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
