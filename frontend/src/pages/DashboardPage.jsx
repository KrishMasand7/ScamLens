import { Link } from 'react-router-dom';
import {
  ShieldAlert,
  Activity,
  Cpu,
  AlertTriangle,
  CheckCircle2,
  ScanSearch,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { StatCard } from '@/components/ui/StatCard';
import { Card, CardHeader, CardContent } from '@/components/ui/Card';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { Button } from '@/components/ui/Button';

export function DashboardPage() {
  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Security Operations Overview"
        description="ScamLens AI design system & foundational architecture shell (PS-02)."
        actions={
          <>
            <Link to="/analyze">
              <Button variant="primary" size="sm">
                <ScanSearch className="h-3.5 w-3.5" />
                <span>Start Investigation</span>
              </Button>
            </Link>
            <Button variant="secondary" size="sm">
              Architecture Ready
            </Button>
          </>
        }
      />

      {/* KPI Design System Preview */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Platform Status"
          value="Initialized"
          subtitle="React + Vite + Tailwind"
          icon={Activity}
          accent="blue"
        />
        <StatCard
          title="AI Providers"
          value="2 Configured"
          subtitle="Gemini API & Groq API"
          icon={Cpu}
          accent="violet"
        />
        <StatCard
          title="High Risk Token"
          value="#EF4444"
          subtitle="Critical threat severity"
          icon={ShieldAlert}
          accent="high"
        />
        <StatCard
          title="Low Risk Token"
          value="#10B981"
          subtitle="Verified safe indicator"
          icon={CheckCircle2}
          accent="low"
        />
      </div>

      {/* Design Tokens & Component Showcase */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-white">
              Semantic Risk Severity Tokens
            </h2>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge level="HIGH" />
              <RiskBadge level="MEDIUM" />
              <RiskBadge level="LOW" />
            </div>
            <p className="text-xs leading-relaxed text-slate-400">
              Deep navy surfaces paired with high-contrast red, amber, and green
              risk indicators ensure rapid analyst triage across evidence
              cards, threat graphs, and PDF intelligence reports.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-white">
              Installed Visualization & Export Stack
            </h2>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 font-mono text-xs text-slate-300">
            <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-3">
              <span className="text-accent-blue-glow">@xyflow/react</span>
              <p className="mt-1 text-slate-500">Threat Entity Graph</p>
            </div>
            <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-3">
              <span className="text-accent-violet-glow">recharts</span>
              <p className="mt-1 text-slate-500">Risk Telemetry Charts</p>
            </div>
            <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-3">
              <span className="text-risk-medium-soft">jspdf</span>
              <p className="mt-1 text-slate-500">Forensic PDF Export</p>
            </div>
            <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-3">
              <span className="text-risk-low-soft">lucide-react</span>
              <p className="mt-1 text-slate-500">SOC Iconography</p>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card elevated>
        <CardContent className="flex items-center gap-3 py-4 text-xs text-slate-300">
          <AlertTriangle className="h-4 w-4 shrink-0 text-risk-medium-soft" />
          <span>
            Module features are intentionally deferred. Ready for your next
            module prompt to implement ingestion, AI analysis, threat graph, or
            reporting.
          </span>
        </CardContent>
      </Card>
    </div>
  );
}
