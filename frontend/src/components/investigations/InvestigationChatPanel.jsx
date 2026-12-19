import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Bot,
  Loader2,
  Send,
  Sparkles,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import {
  clearInvestigationChatHistory,
  sendInvestigationChatMessage,
} from '@/services/investigationService';
import { cn } from '@/utils/cn';

const MAX_QUESTION_LENGTH = 600;

const SUGGESTED_QUESTIONS = [
  'Why is this high risk?',
  'Which indicators matter most?',
  'Explain the historical matches.',
  'What should I do next?',
  'Explain in simple words.',
];

function getProviderBadge(provider) {
  const normalized = String(provider || '').toLowerCase();
  if (normalized === 'gemini' || normalized === 'groq' || normalized === 'ai') {
    return {
      label: 'AI',
      className: 'border-accent-violet/40 bg-accent-violet/15 text-accent-violet-glow',
    };
  }
  return {
    label: 'Rule-based',
    className: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
  };
}

export function InvestigationChatPanel({ investigationId, initialMessages = [] }) {
  const [messages, setMessages] = useState(() =>
    Array.isArray(initialMessages) ? initialMessages : []
  );
  const [question, setQuestion] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [isClearing, setIsClearing] = useState(false);
  const [error, setError] = useState('');
  const endRef = useRef(null);

  useEffect(() => {
    setMessages(Array.isArray(initialMessages) ? initialMessages : []);
    setError('');
  }, [investigationId, initialMessages]);

  useEffect(() => {
    if (messages.length > 0) {
      endRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [messages.length, isSending]);

  const submitQuestion = async (rawText) => {
    const trimmed = String(rawText || '').trim();
    if (trimmed.length < 2) {
      setError('Please enter at least 2 characters for your question.');
      return;
    }
    if (trimmed.length > MAX_QUESTION_LENGTH) {
      setError(`Question cannot exceed ${MAX_QUESTION_LENGTH} characters.`);
      return;
    }

    setIsSending(true);
    setError('');

    try {
      const response = await sendInvestigationChatMessage(investigationId, trimmed);
      const updated = response?.data?.chatMessages;
      if (Array.isArray(updated)) {
        setMessages(updated);
      } else if (response?.data?.reply) {
        setMessages((prev) => [
          ...prev,
          { role: 'user', content: trimmed },
          response.data.reply,
        ]);
      }
      setQuestion('');
    } catch (err) {
      setError(err?.message || 'Unable to get an assistant response right now.');
    } finally {
      setIsSending(false);
    }
  };

  const handleFormSubmit = async (event) => {
    event.preventDefault();
    if (isSending) return;
    await submitQuestion(question);
  };

  const handleClearChat = async () => {
    if (isSending || isClearing || messages.length === 0) return;
    setIsClearing(true);
    setError('');
    try {
      await clearInvestigationChatHistory(investigationId);
      setMessages([]);
    } catch (err) {
      setError(err?.message || 'Unable to clear chat history right now.');
    } finally {
      setIsClearing(false);
    }
  };

  return (
    <Card className="border-accent-violet/30">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-accent-violet/35 bg-accent-violet/15 text-accent-violet-glow">
            <Sparkles className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              AI Investigation Assistant
            </h2>
            <p className="text-xs text-slate-400">
              Ask grounded questions based strictly on this case&apos;s extracted evidence, indicators, and matches.
            </p>
          </div>
        </div>

        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={messages.length === 0 || isSending || isClearing}
          onClick={handleClearChat}
        >
          {isClearing ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Trash2 className="h-3.5 w-3.5" />
          )}
          <span>Clear chat</span>
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Suggested Question Chips */}
        <div className="flex flex-wrap gap-2">
          {SUGGESTED_QUESTIONS.map((chip) => (
            <button
              key={chip}
              type="button"
              disabled={isSending || isClearing}
              onClick={() => submitQuestion(chip)}
              className="rounded-full border border-accent-violet/30 bg-accent-violet/10 px-3 py-1 text-xs text-slate-200 transition-colors hover:border-accent-violet/60 hover:bg-accent-violet/20 hover:text-white disabled:opacity-50"
            >
              {chip}
            </button>
          ))}
        </div>

        {/* Conversation Thread */}
        <div className="max-h-[380px] space-y-3 overflow-y-auto rounded-xl border border-border-subtle bg-navy-950/75 p-4">
          {messages.length === 0 && !isSending ? (
            <div className="py-6 text-center text-xs text-slate-400">
              Select a suggested question above or ask your own question about this investigation.
            </div>
          ) : (
            messages.map((msg, idx) => {
              const isUser = msg.role === 'user';
              const badge = isUser ? null : getProviderBadge(msg.provider);

              return (
                <div
                  key={msg._id || `${msg.role}-${idx}`}
                  className={cn(
                    'flex gap-2.5',
                    isUser ? 'justify-end' : 'justify-start'
                  )}
                >
                  {!isUser && (
                    <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-accent-violet/35 bg-accent-violet/15 text-accent-violet-glow">
                      <Bot className="h-3.5 w-3.5" />
                    </div>
                  )}

                  <div
                    className={cn(
                      'max-w-[85%] rounded-xl border px-3.5 py-2.5 text-sm leading-relaxed',
                      isUser
                        ? 'border-accent-blue/35 bg-accent-blue/15 text-slate-100'
                        : 'border-border-subtle bg-navy-900/90 text-slate-200'
                    )}
                  >
                    {!isUser && badge && (
                      <div className="mb-1.5 flex items-center justify-between gap-2">
                        <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                          Assistant
                        </span>
                        <span
                          className={cn(
                            'rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium',
                            badge.className
                          )}
                        >
                          {badge.label}
                        </span>
                      </div>
                    )}
                    <p className="whitespace-pre-wrap break-words text-xs sm:text-sm">
                      {msg.content}
                    </p>
                  </div>

                  {isUser && (
                    <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-accent-blue/35 bg-accent-blue/15 text-accent-blue-glow">
                      <User className="h-3.5 w-3.5" />
                    </div>
                  )}
                </div>
              );
            })
          )}

          {isSending && (
            <div className="flex items-center gap-2.5 text-xs text-slate-300">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-accent-violet/35 bg-accent-violet/15 text-accent-violet-glow">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              </div>
              <span>Analyzing structured investigation evidence...</span>
            </div>
          )}

          <div ref={endRef} />
        </div>

        {/* Error Banner */}
        {error && (
          <div className="flex items-start justify-between gap-3 rounded-lg border border-risk-high/40 bg-risk-high/10 px-3 py-2.5 text-xs text-risk-high-soft">
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={() => setError('')}
              aria-label="Dismiss chat error"
              className="rounded p-0.5 hover:bg-navy-800 hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Question Form */}
        <form onSubmit={handleFormSubmit} className="space-y-2">
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={question}
              maxLength={MAX_QUESTION_LENGTH}
              disabled={isSending || isClearing}
              onChange={(e) => {
                setQuestion(e.target.value);
                if (error) setError('');
              }}
              placeholder="Ask about the risk score, indicators, matches, or next steps..."
              aria-label="Ask AI Investigation Assistant"
              className="h-10 flex-1 rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent-violet focus:outline-none focus:ring-2 focus:ring-accent-violet/30 disabled:opacity-60"
            />
            <Button
              type="submit"
              variant="primary"
              size="md"
              disabled={isSending || isClearing || question.trim().length < 2}
            >
              {isSending ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Sending...</span>
                </>
              ) : (
                <>
                  <Send className="h-4 w-4" />
                  <span>Ask</span>
                </>
              )}
            </Button>
          </div>
          <div className="flex items-center justify-between text-[11px] text-slate-500">
            <span>
              Grounded only in this investigation&apos;s structured records. Verify before acting.
            </span>
            <span className="font-mono tabular-nums">
              {question.length} / {MAX_QUESTION_LENGTH}
            </span>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
