import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ClipboardPaste,
  Database,
  FileDown,
  Fingerprint,
  LayoutDashboard,
  Loader2,
  Lock,
  ScanSearch,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { ThreatScorePanel } from '@/components/analyze/ThreatScorePanel';
import { AiExplanationSlot } from '@/components/analyze/AiExplanationSlot';
import { SAMPLE_MESSAGES } from '@/constants/analyzeSamples';
import { analyzeInvestigationEvidence } from '@/services/investigationService';
import { cn } from '@/utils/cn';

const FEATURE_CARDS = [
  {
    title: 'Inert IOC Extraction',
    description:
      'Safely extracts URLs, shortened links, domains, phone numbers, UPI IDs, bank accounts, IFSC codes, and crypto wallets strictly as inert text.',
    icon: Fingerprint,
    accent: 'text-accent-blue-glow border-accent-blue/30 bg-accent-blue/10',
  },
  {
    title: 'AI + Rules Hybrid Scoring',
    description:
      'Combines deterministic heuristic rules with AI narrative analysis so AI can surface hidden tactics without weakening rule safeguards.',
    icon: Sparkles,
    accent: 'text-accent-violet-glow border-accent-violet/30 bg-accent-violet/10',
  },
  {
    title: 'Historical Incident Correlation',
    description:
      'Correlates normalized phone numbers, UPI handles, emails, and domains against recorded demonstration scam incidents in MongoDB.',
    icon: Database,
    accent: 'text-risk-medium-soft border-risk-medium/30 bg-risk-medium/10',
  },
  {
    title: 'Interactive Threat Graph',
    description:
      'Maps connections across saved investigations, shared entities, and historical incidents on a zoomable React Flow network canvas.',
    icon: Share2,
    accent: 'text-cyan-300 border-accent-cyan/30 bg-accent-cyan/10',
  },
  {
    title: 'AI Investigation Assistant',
    description:
      'Ask case-specific follow-up questions grounded strictly in saved investigation indicators and evidence, with prompt-injection resistance.',
    icon: Bot,
    accent: 'text-accent-violet-glow border-accent-violet/30 bg-accent-violet/10',
  },
  {
    title: 'Forensic PDF Intel Reports',
    description:
      'Preview and export clean multi-page PDF reports with masked sensitive identifiers, indicator breakdowns, and heuristic disclaimers.',
    icon: FileDown,
    accent: 'text-risk-low-soft border-risk-low/30 bg-risk-low/10',
  },
];

const HOW_IT_WORKS = [
  {
    step: '01',
    title: 'Paste suspicious evidence',
    description:
      'Submit SMS, WhatsApp, email, or transaction alert text. Links and domains are never fetched or executed.',
    icon: ClipboardPaste,
  },
  {
    step: '02',
    title: 'Extract and score deterministically',
    description:
      'The rule engine extracts IOCs, checks historical incidents, and computes a transparent 0–100 heuristic baseline.',
    icon: ShieldAlert,
  },
  {
    step: '03',
    title: 'Inspect AI insight, graph & PDF',
    description:
      'Review plain-language tactics, explore linked entities on the Threat Graph, or export a forensic PDF report.',
    icon: Sparkles,
  },
];

const DEMO_PRESETS = [
  SAMPLE_MESSAGES[0], // Electricity Disconnection Scam
  SAMPLE_MESSAGES[3], // Courier Customs Fee Scam
  SAMPLE_MESSAGES[5], // Legitimate Bank Notification
].filter(Boolean);

export function LandingPage() {
  const [selectedPresetId, setSelectedPresetId] = useState(
    DEMO_PRESETS[0]?.id || ''
  );
  const [demoMessage, setDemoMessage] = useState(DEMO_PRESETS[0]?.message || '');
  const [demoSource, setDemoSource] = useState(DEMO_PRESETS[0]?.source || 'SMS');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [demoError, setDemoError] = useState('');
  const [demoResult, setDemoResult] = useState(null);

  const handleSelectPreset = (sample) => {
    setSelectedPresetId(sample.id);
    setDemoMessage(sample.message);
    setDemoSource(sample.source);
    setDemoError('');
  };

  const handleRunDemo = async (event) => {
    event.preventDefault();
    const trimmed = demoMessage.trim();
    if (trimmed.length < 5) {
      setDemoError('Please enter at least 5 characters to analyze.');
      return;
    }

    setIsAnalyzing(true);
    setDemoError('');

    try {
      const response = await analyzeInvestigationEvidence({
        originalMessage: trimmed,
        communicationSource: demoSource,
      });
      const investigation = response?.data ?? null;
      if (!investigation) {
        throw new Error('Analysis completed without returning an investigation payload.');
      }
      setDemoResult(investigation);
    } catch (err) {
      setDemoError(
        err?.message || 'Unable to run live analysis right now. Please try again.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="relative min-h-screen bg-navy-950 text-slate-100">
      {/* Ambient SOC grid & radial backdrop */}
      <div className="pointer-events-none fixed inset-0 soc-grid-bg opacity-80" />
      <div className="pointer-events-none fixed inset-0 bg-hero-radial" />

      {/* Public Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-border-subtle bg-navy-950/85 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-accent-blue to-accent-violet shadow-glow-blue">
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="block text-sm font-semibold tracking-tight text-white">
                ScamLens AI
              </span>
              <span className="block font-mono text-[10px] uppercase tracking-widest text-accent-blue-glow">
                Threat Intel SOC
              </span>
            </div>
          </Link>

          <nav className="hidden items-center gap-6 text-sm text-slate-300 md:flex">
            <a href="#features" className="hover:text-white transition-colors">
              Features
            </a>
            <a href="#how-it-works" className="hover:text-white transition-colors">
              How It Works
            </a>
            <a href="#hybrid-engine" className="hover:text-white transition-colors">
              Hybrid AI
            </a>
            <a href="#live-demo" className="hover:text-white transition-colors">
              Live Demo
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            <Link to="/dashboard">
              <Button variant="secondary" size="sm">
                <LayoutDashboard className="h-3.5 w-3.5" />
                <span>View Dashboard</span>
              </Button>
            </Link>
            <Link to="/analyze" className="hidden sm:inline-flex">
              <Button variant="primary" size="sm">
                <ScanSearch className="h-3.5 w-3.5" />
                <span>Start Investigation</span>
              </Button>
            </Link>
          </div>
        </div>
      </header>

      <main className="relative z-10">
        {/* Hero Section */}
        <section className="mx-auto max-w-7xl px-4 pb-16 pt-12 sm:px-6 sm:pt-16 lg:px-8 lg:pt-20">
          <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
            <div className="space-y-6 lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-accent-blue/35 bg-accent-blue/10 px-3.5 py-1 text-xs font-medium text-accent-blue-glow">
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>See Beyond the Scam.</span>
              </div>

              <h1 className="text-3xl font-bold tracking-tight text-white sm:text-5xl lg:leading-[1.12]">
                Investigate Digital Threats Before They Reach You.
              </h1>

              <p className="max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                ScamLens AI inspects suspicious SMS, WhatsApp, email, and payment alerts—extracting inert indicators, scoring threat rules, correlating historical incidents, and generating AI-assisted safety guidance.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link to="/analyze">
                  <Button variant="primary" size="lg">
                    <ScanSearch className="h-4 w-4" />
                    <span>Start Investigation</span>
                    <ArrowRight className="h-4 w-4" />
                  </Button>
                </Link>
                <Link to="/dashboard">
                  <Button variant="secondary" size="lg">
                    <LayoutDashboard className="h-4 w-4" />
                    <span>View Dashboard</span>
                  </Button>
                </Link>
              </div>

              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-2 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-accent-blue-glow" />
                  URLs analyzed strictly as inert text
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-risk-low-soft" />
                  Deterministic rules + AI hybrid engine
                </span>
              </div>
            </div>

            {/* Real Component Preview Card */}
            <div className="lg:col-span-5">
              <Card elevated className="border-accent-blue/30 shadow-glow-blue">
                <CardHeader className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ScanSearch className="h-4 w-4 text-accent-blue-glow" />
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Live Pipeline Preview
                    </span>
                  </div>
                  <RiskBadge level={demoResult?.threatSeverity || 'HIGH'} />
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="rounded-xl border border-border-subtle bg-navy-950/80 p-3.5">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Selected Sample ({demoSource})
                    </p>
                    <p className="mt-1.5 line-clamp-3 font-mono text-xs leading-relaxed text-slate-200">
                      {demoMessage}
                    </p>
                  </div>

                  <div className="grid grid-cols-3 gap-2.5 text-center">
                    <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-2.5">
                      <p className="text-[10px] uppercase tracking-wider text-slate-400">
                        Rules
                      </p>
                      <p className="mt-1 font-mono text-xs font-semibold text-white">
                        10 Buckets
                      </p>
                    </div>
                    <div className="rounded-lg border border-accent-violet/30 bg-accent-violet/10 p-2.5">
                      <p className="text-[10px] uppercase tracking-wider text-slate-400">
                        AI Layer
                      </p>
                      <p className="mt-1 font-mono text-xs font-semibold text-accent-violet-glow">
                        AI Hybrid
                      </p>
                    </div>
                    <div className="rounded-lg border border-border-subtle bg-navy-950/60 p-2.5">
                      <p className="text-[10px] uppercase tracking-wider text-slate-400">
                        IOCs
                      </p>
                      <p className="mt-1 font-mono text-xs font-semibold text-accent-blue-glow">
                        Inert Text
                      </p>
                    </div>
                  </div>

                  <a href="#live-demo" className="block">
                    <Button variant="primary" size="md" className="w-full">
                      <Sparkles className="h-4 w-4" />
                      <span>Try the Live AI Demo Below</span>
                    </Button>
                  </a>
                </CardContent>
              </Card>
            </div>
          </div>
        </section>

        {/* Feature Cards */}
        <section
          id="features"
          className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8"
        >
          <div className="mb-8 max-w-2xl">
            <p className="font-mono text-xs uppercase tracking-widest text-accent-blue-glow">
              Capabilities
            </p>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              Built for transparent scam triage
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              Every module in ScamLens AI works together from initial evidence extraction to graph correlation and PDF export.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
            {FEATURE_CARDS.map((feat) => {
              const Icon = feat.icon;
              return (
                <Card key={feat.title} className="hover:border-border-default">
                  <CardContent className="space-y-3 p-5">
                    <div
                      className={cn(
                        'flex h-10 w-10 items-center justify-center rounded-lg border',
                        feat.accent
                      )}
                    >
                      <Icon className="h-5 w-5" />
                    </div>
                    <h3 className="text-base font-semibold text-white">
                      {feat.title}
                    </h3>
                    <p className="text-sm leading-relaxed text-slate-400">
                      {feat.description}
                    </p>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </section>

        {/* How It Works */}
        <section
          id="how-it-works"
          className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8"
        >
          <div className="mb-8 max-w-2xl">
            <p className="font-mono text-xs uppercase tracking-widest text-accent-violet-glow">
              Workflow
            </p>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              How ScamLens AI works
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
            {HOW_IT_WORKS.map((item) => {
              const Icon = item.icon;
              return (
                <Card key={item.step}>
                  <CardContent className="space-y-3 p-5">
                    <div className="flex items-center justify-between">
                      <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-accent-blue/30 bg-accent-blue/10 text-accent-blue-glow">
                        <Icon className="h-4 w-4" />
                      </div>
                      <span className="font-mono text-xs font-semibold text-slate-500">
                        STEP {item.step}
                      </span>
                    </div>
                    <h3 className="text-base font-semibold text-white">
                      {item.title}
                    </h3>
                    <p className="text-sm leading-relaxed text-slate-400">
                      {item.description}
                    </p>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </section>

        {/* AI + Rules Hybrid Analysis Explainer */}
        <section
          id="hybrid-engine"
          className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8"
        >
          <Card className="border-accent-violet/30 shadow-glow-violet">
            <CardContent className="grid grid-cols-1 gap-8 p-6 sm:p-8 lg:grid-cols-12">
              <div className="space-y-3 lg:col-span-5">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-accent-violet/40 bg-accent-violet/15 px-3 py-1 font-mono text-xs text-accent-violet-glow">
                  <Sparkles className="h-3.5 w-3.5" />
                  AI + Rules Hybrid Analysis
                </span>
                <h2 className="text-2xl font-semibold tracking-tight text-white">
                  Deterministic guardrails meet contextual AI reasoning
                </h2>
                <p className="text-sm leading-relaxed text-slate-300">
                  Scam messages often try to evade fixed keyword lists or manipulate language models. ScamLens AI runs both layers in sequence so neither can silently fail.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
                <div className="rounded-xl border border-border-subtle bg-navy-950/75 p-4">
                  <h3 className="text-sm font-semibold text-white">
                    1. Deterministic Rule Engine
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    Extracts normalized IOCs, masks Luhn-valid cards, checks official bank domains, queries MongoDB incident matches, and assigns bounded points across 10 non-overlapping categories.
                  </p>
                </div>
                <div className="rounded-xl border border-accent-violet/25 bg-navy-950/75 p-4">
                  <h3 className="text-sm font-semibold text-accent-violet-glow">
                    2. Monotonic AI Enrichment
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    The AI layer assesses social-engineering tactics and generates plain-language guidance. In hybrid mode, AI can raise a missed threat score but can never lower the rule score.
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </section>

        {/* Live Mini Demo (Real Engine Call + Real UI Components) */}
        <section
          id="live-demo"
          className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8"
        >
          <div className="mb-6 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <p className="font-mono text-xs uppercase tracking-widest text-accent-blue-glow">
                Interactive Sandbox
              </p>
              <h2 className="mt-1 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                Live mini demo
              </h2>
              <p className="mt-1 text-sm text-slate-400">
                Select a sample scenario or edit the text below to run a real analysis against the ScamLens AI backend.
              </p>
            </div>
            <Link to="/analyze">
              <Button variant="secondary" size="sm">
                <span>Open Full Analyzer</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </Link>
          </div>

          <Card>
            <CardContent className="space-y-4 p-5 sm:p-6">
              <div className="flex flex-wrap gap-2">
                {DEMO_PRESETS.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    disabled={isAnalyzing}
                    onClick={() => handleSelectPreset(sample)}
                    className={cn(
                      'rounded-full border px-3 py-1 text-xs font-medium transition-colors',
                      selectedPresetId === sample.id
                        ? 'border-accent-blue/60 bg-accent-blue/15 text-white'
                        : 'border-border-subtle bg-navy-950/70 text-slate-300 hover:border-border-default hover:text-white'
                    )}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>

              <form onSubmit={handleRunDemo} className="space-y-3">
                <textarea
                  rows={4}
                  value={demoMessage}
                  onChange={(e) => {
                    setDemoMessage(e.target.value);
                    if (demoError) setDemoError('');
                  }}
                  disabled={isAnalyzing}
                  aria-label="Demo suspicious message"
                  className="w-full rounded-xl border border-border-default bg-navy-950/90 p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30 sm:text-sm"
                />

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="font-mono text-xs text-slate-400">
                    Source: {demoSource} · Live AI + Rule Engine analysis
                  </span>
                  <Button
                    type="submit"
                    variant="primary"
                    size="md"
                    disabled={isAnalyzing}
                  >
                    {isAnalyzing ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        <span>Analyzing Sample...</span>
                      </>
                    ) : (
                      <>
                        <ScanSearch className="h-4 w-4" />
                        <span>Analyze Sample</span>
                      </>
                    )}
                  </Button>
                </div>
              </form>

              {demoError && (
                <div className="flex items-start gap-2.5 rounded-xl border border-risk-high/40 bg-risk-high/10 p-3.5 text-xs text-risk-high-soft">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{demoError}</span>
                </div>
              )}

              {demoResult && (
                <div className="space-y-5 pt-2 animate-fade-in">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-navy-950/80 px-4 py-3">
                    <span className="font-mono text-xs text-slate-300">
                      Saved record: {demoResult.investigationId}
                    </span>
                    <Link
                      to={`/investigations/${encodeURIComponent(
                        demoResult.investigationId
                      )}`}
                    >
                      <Button variant="secondary" size="sm">
                        <span>View Full Investigation</span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Button>
                    </Link>
                  </div>

                  <ThreatScorePanel
                    investigation={demoResult}
                    sourceLabel={demoSource}
                  />
                  <AiExplanationSlot investigation={demoResult} />
                </div>
              )}
            </CardContent>
          </Card>
        </section>
      </main>

      {/* Footer */}
      <footer className="relative z-10 border-t border-border-subtle bg-navy-900/70">
        <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-8 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
          <div className="space-y-1">
            <p className="text-sm font-semibold text-white">ScamLens AI</p>
            <p className="text-xs text-slate-400">
              See Beyond the Scam. Heuristic score, not a validated fraud probability.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-400">
            <Link to="/dashboard" className="hover:text-white">
              Dashboard
            </Link>
            <Link to="/analyze" className="hover:text-white">
              Evidence Analyzer
            </Link>
            <Link to="/investigations" className="hover:text-white">
              Investigations
            </Link>
            <Link to="/incidents" className="hover:text-white">
              Historical Incidents
            </Link>
            <Link to="/threat-graph" className="hover:text-white">
              Threat Graph
            </Link>
            <Link to="/reports" className="hover:text-white">
              Intel Reports
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
