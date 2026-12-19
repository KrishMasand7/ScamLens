import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  Loader2,
  RotateCcw,
  ScanSearch,
  Sparkles,
  X,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { EmptyState } from '@/components/common/EmptyState';
import { ThreatScorePanel } from '@/components/analyze/ThreatScorePanel';
import { ExtractedEvidencePanel } from '@/components/analyze/ExtractedEvidencePanel';
import { DetectedIndicatorsPanel } from '@/components/analyze/DetectedIndicatorsPanel';
import { AiExplanationSlot } from '@/components/analyze/AiExplanationSlot';
import {
  COMMUNICATION_SOURCE_OPTIONS,
  SAMPLE_MESSAGES,
} from '@/constants/analyzeSamples';
import { analyzeInvestigationEvidence } from '@/services/investigationService';

const MAX_MESSAGE_LENGTH = 20000;
const MIN_MESSAGE_LENGTH = 5;

export function AnalyzeEvidencePage() {
  const [message, setMessage] = useState('');
  const [communicationSource, setCommunicationSource] = useState('SMS');
  const [selectedSampleId, setSelectedSampleId] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [analyzedSourceLabel, setAnalyzedSourceLabel] = useState('');

  const handleSampleChange = (event) => {
    const sampleId = event.target.value;
    setSelectedSampleId(sampleId);
    setError('');

    if (!sampleId) {
      return;
    }

    const sample = SAMPLE_MESSAGES.find((item) => item.id === sampleId);
    if (sample) {
      setMessage(sample.message);
      setCommunicationSource(sample.source);
      setResult(null);
    }
  };

  const handleClear = () => {
    setMessage('');
    setCommunicationSource('SMS');
    setSelectedSampleId('');
    setError('');
    setResult(null);
    setAnalyzedSourceLabel('');
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    const trimmed = message.trim();

    if (trimmed.length < MIN_MESSAGE_LENGTH) {
      setError(
        `Please enter at least ${MIN_MESSAGE_LENGTH} characters of suspicious communication text to analyze.`
      );
      return;
    }

    if (trimmed.length > MAX_MESSAGE_LENGTH) {
      setError(
        `Message exceeds the ${MAX_MESSAGE_LENGTH.toLocaleString()} character limit.`
      );
      return;
    }

    setIsAnalyzing(true);
    setError('');

    try {
      const response = await analyzeInvestigationEvidence({
        originalMessage: trimmed,
        communicationSource,
      });

      const investigation = response?.data ?? null;
      if (!investigation) {
        throw new Error('Analysis completed without investigation payload.');
      }

      const sourceOption = COMMUNICATION_SOURCE_OPTIONS.find(
        (opt) => opt.value === communicationSource
      );
      setAnalyzedSourceLabel(sourceOption?.label || communicationSource);
      setResult(investigation);
    } catch (err) {
      setResult(null);
      setError(
        err?.message || 'Unable to analyze evidence right now. Please try again.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Evidence Analyzer"
        description="Multi-modal suspicious URL, message, and screenshot threat inspection."
      />

      {/* Evidence Submission Form */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <ScanSearch className="h-4 w-4 text-accent-blue-glow" />
            <h2 className="text-sm font-semibold text-white">
              Submit Communication Evidence
            </h2>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {message.length.toLocaleString()} / {MAX_MESSAGE_LENGTH.toLocaleString()} chars
          </span>
        </CardHeader>

        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-5">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {/* Communication Source Selector */}
              <div>
                <label
                  htmlFor="communication-source"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Communication Source
                </label>
                <select
                  id="communication-source"
                  value={communicationSource}
                  onChange={(e) => setCommunicationSource(e.target.value)}
                  disabled={isAnalyzing}
                  className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30 disabled:opacity-60"
                >
                  {COMMUNICATION_SOURCE_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>

              {/* Sample Message Selector */}
              <div>
                <label
                  htmlFor="sample-message"
                  className="mb-1.5 flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  <Sparkles className="h-3.5 w-3.5 text-accent-violet-glow" />
                  <span>Load Sample Message</span>
                </label>
                <select
                  id="sample-message"
                  value={selectedSampleId}
                  onChange={handleSampleChange}
                  disabled={isAnalyzing}
                  className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30 disabled:opacity-60"
                >
                  <option value="">-- Select a sample scenario --</option>
                  {SAMPLE_MESSAGES.map((sample) => (
                    <option key={sample.id} value={sample.id}>
                      {sample.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Large Text Area */}
            <div>
              <label
                htmlFor="suspicious-message"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Suspicious Message Content
              </label>
              <textarea
                id="suspicious-message"
                rows={7}
                maxLength={MAX_MESSAGE_LENGTH}
                value={message}
                onChange={(e) => {
                  setMessage(e.target.value);
                  if (error) setError('');
                }}
                disabled={isAnalyzing}
                placeholder="Paste the suspicious SMS, WhatsApp message, email body, or transaction alert here. URLs and domains are analyzed safely as inert text..."
                className="w-full rounded-xl border border-border-default bg-navy-950/90 p-4 font-mono text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30 disabled:opacity-60"
              />
            </div>

            {/* Action Buttons */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-slate-400">
                Extracted links and domains are treated strictly as inert text and are never fetched or opened.
              </p>

              <div className="flex items-center gap-3">
                <Button
                  type="button"
                  variant="secondary"
                  size="md"
                  onClick={handleClear}
                  disabled={isAnalyzing}
                >
                  <RotateCcw className="h-4 w-4" />
                  <span>Clear</span>
                </Button>

                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  disabled={isAnalyzing}
                >
                  {isAnalyzing ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>Analyzing...</span>
                    </>
                  ) : (
                    <>
                      <ScanSearch className="h-4 w-4" />
                      <span>Analyze Evidence</span>
                    </>
                  )}
                </Button>
              </div>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* Error State */}
      {error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex items-start justify-between gap-4 py-4">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Analysis Failed
                </h3>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setError('')}
              aria-label="Dismiss error"
              className="rounded-lg p-1.5 text-slate-300 hover:bg-navy-800 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </CardContent>
        </Card>
      )}

      {/* Loading Animation */}
      {isAnalyzing && (
        <Card elevated className="border-accent-blue/30">
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <div className="relative mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-accent-blue/40 bg-accent-blue/15 text-accent-blue-glow shadow-glow-blue">
              <Loader2 className="h-7 w-7 animate-spin" />
            </div>
            <h3 className="text-base font-semibold text-white">
              Running Threat Intelligence Pipeline...
            </h3>
            <p className="mt-1.5 max-w-md text-xs text-slate-400">
              Extracting contact, financial, and web indicators, matching historical scam records, and computing heuristic risk score.
            </p>
            <div className="mt-5 h-1.5 w-64 overflow-hidden rounded-full bg-navy-950">
              <div className="h-full w-1/2 animate-pulse rounded-full bg-gradient-to-r from-accent-blue to-accent-violet" />
            </div>
          </CardContent>
        </Card>
      )}

      {/* Empty State */}
      {!isAnalyzing && !result && !error && (
        <EmptyState
          icon={ScanSearch}
          badge="Ready for Inspection"
          title="No Evidence Analyzed Yet"
          description="Paste a suspicious SMS, WhatsApp, email, or transaction alert above—or choose a sample scenario—and click Analyze Evidence to inspect extracted IOCs and heuristic risk indicators."
        />
      )}

      {/* Results Section */}
      {!isAnalyzing && result && (
        <div className="space-y-6 animate-fade-in">
          {(result.investigationId || result._id) && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-navy-900/75 px-4 py-3">
              <div className="text-xs text-slate-400">
                Saved investigation record:{' '}
                <span className="font-mono font-medium text-slate-200">
                  {result.investigationId || result._id}
                </span>
              </div>
              <Link to={`/investigations/${result.investigationId || result._id}`}>
                <Button variant="secondary" size="sm">
                  <span>View full investigation</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </div>
          )}

          <ThreatScorePanel
            investigation={result}
            sourceLabel={analyzedSourceLabel}
          />

          {/* Reserved invisible slot for Module 2 AI Explanation panel */}
          <AiExplanationSlot investigation={result} />

          <ExtractedEvidencePanel entities={result.extractedEntities} />

          <DetectedIndicatorsPanel
            indicators={result.detectedIndicators}
            positiveSignals={result.positiveSignals}
          />
        </div>
      )}
    </div>
  );
}
