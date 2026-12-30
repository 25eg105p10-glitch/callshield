import { useMemo, useState } from 'react';
import { BookmarkPlus, RotateCcw, ShieldAlert } from 'lucide-react';
import { TRIAGE_QUESTIONS } from '../data/knowledgeBase';
import { CallAssessment, ViewId } from '../types/scam';
import { getRecommendations, getThreatLevel } from '../utils/analyzer';
import { getThreatBarColor, RiskBadge } from './RiskBadge';

interface TriageViewProps {
  onNavigate: (view: ViewId) => void;
  onSaveAssessment: (assessment: CallAssessment) => void;
  onNotify: (message: string) => void;
}

export function TriageView({ onNavigate, onSaveAssessment, onNotify }: TriageViewProps) {
  const [answers, setAnswers] = useState<Record<string, boolean | null>>({});

  const summary = useMemo(() => {
    const answeredCount = TRIAGE_QUESTIONS.filter(
      (q) => answers[q.id] === true || answers[q.id] === false
    ).length;
    const yesQuestions = TRIAGE_QUESTIONS.filter((q) => answers[q.id] === true);
    const rawScore = yesQuestions.reduce((acc, q) => acc + q.weight, 0);
    const score = Math.min(100, rawScore);
    const level = getThreatLevel(score);
    return { answeredCount, yesQuestions, score, level };
  }, [answers]);

  const setAnswer = (id: string, value: boolean) => {
    setAnswers((prev) => ({ ...prev, [id]: value }));
  };

  const handleReset = () => setAnswers({});

  const handleLogTriage = () => {
    if (summary.answeredCount === 0) {
      onNotify('Answer at least one question before logging the triage.');
      return;
    }
    const signals = summary.yesQuestions.map((q) => ({
      id: q.id,
      category: q.category,
      label: q.question,
      phrase: 'Confirmed during live triage',
      weight: q.weight,
      explanation: q.legalFact,
    }));
    const entry: CallAssessment = {
      id: `triage-${Date.now()}`,
      timestamp: new Date().toISOString(),
      source: 'triage',
      phoneNumber: 'Live triage check',
      callerClaim: summary.yesQuestions.length > 0 ? 'Suspected impersonation call' : 'Triage check',
      transcript: `Answered ${summary.answeredCount}/${TRIAGE_QUESTIONS.length} questions (${summary.yesQuestions.length} red flags confirmed).`,
      score: summary.score,
      level: summary.level,
      matchedSignals: signals,
      numberFlags: [],
      recommendations: getRecommendations(summary.level, signals),
      reported: false,
    };
    onSaveAssessment(entry);
    onNotify('Live triage summary saved to Incident Log.');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-900 dark:text-slate-100">
            Live Call Triage Check
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
            If someone is pressuring you right now, answer these six quick questions. Take a breath — you are legally free to hang up at any moment.
          </p>
        </div>

        <button
          type="button"
          onClick={handleReset}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 self-start sm:self-auto whitespace-nowrap"
        >
          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Reset Answers</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-8 space-y-3">
          {TRIAGE_QUESTIONS.map((q, index) => {
            const val = answers[q.id];
            return (
              <div
                key={q.id}
                className="rounded-2xl cyber-card p-5 space-y-4"
              >
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      Question 0{index + 1}
                    </p>
                    <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                      {q.question}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      {q.detail}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setAnswer(q.id, true)}
                      aria-pressed={val === true}
                      className={`min-w-[68px] px-4 py-2 rounded-lg text-sm font-semibold border transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500 ${
                        val === true
                          ? 'bg-red-600 border-red-600 text-white'
                          : 'bg-slate-50 dark:bg-[#080D1B]/90 border-slate-200 dark:border-[#398BFF]/20 text-slate-700 dark:text-slate-200 hover:border-red-500/60'
                      }`}
                    >
                      Yes
                    </button>
                    <button
                      type="button"
                      onClick={() => setAnswer(q.id, false)}
                      aria-pressed={val === false}
                      className={`min-w-[68px] px-4 py-2 rounded-lg text-sm font-semibold border transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] ${
                        val === false
                          ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] border-[#398BFF] text-white shadow-sm'
                          : 'bg-slate-50 dark:bg-[#080D1B]/90 border-slate-200 dark:border-[#398BFF]/20 text-slate-700 dark:text-slate-200 hover:border-slate-400'
                      }`}
                    >
                      No
                    </button>
                  </div>
                </div>

                {val === true && (
                  <p className="pt-3 border-t border-slate-200 dark:border-slate-800/80 text-xs text-red-700 dark:text-red-300 leading-relaxed">
                    <strong className="font-semibold">Legal fact:</strong> {q.legalFact}
                  </p>
                )}
              </div>
            );
          })}
        </div>

        {/* Sticky Live Verdict Summary */}
        <aside className="lg:col-span-4 lg:sticky lg:top-24 rounded-2xl cyber-card p-5 space-y-5">
          <div className="space-y-1">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Live triage verdict
            </p>
            {summary.answeredCount === 0 ? (
              <p className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                Waiting for answers
              </p>
            ) : (
              <RiskBadge level={summary.level} score={summary.score} size="md" />
            )}
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {summary.answeredCount}/{TRIAGE_QUESTIONS.length} answered · {summary.yesQuestions.length} red flags
            </p>
          </div>

          <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getThreatBarColor(summary.level)}`}
              style={{ width: `${summary.answeredCount === 0 ? 0 : Math.max(6, summary.score)}%` }}
            />
          </div>

          <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
            {summary.answeredCount === 0
              ? 'Select Yes or No on each item. Even one confirmed “digital arrest” or “safe account” demand is strong evidence of a scam.'
              : summary.score >= 76
              ? 'Critical Risk: This call matches active digital arrest scam behavior. Disconnect right now, do not transfer money, and follow the Emergency Protocol.'
              : summary.score >= 51
              ? 'High Risk: Strong coercion indicators detected. End the call and verify any claim independently using official channels.'
              : summary.score >= 26
              ? 'Moderate Risk: Caution advised. Pause the conversation and verify the agency independently using official published numbers.'
              : 'Low Risk: No strong coercion signals selected yet. Still never share OTPs, PINs, or remote access.'}
          </p>

          <div className="space-y-2.5 pt-2">
            <button
              type="button"
              onClick={() => onNavigate('emergency')}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] hover:from-[#FF5F6E] hover:to-[#FF8B54] text-white text-sm font-semibold shadow-[0_8px_20px_-6px_rgba(255,77,94,0.55)] transition-colors whitespace-nowrap"
            >
              <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Open Emergency Protocol</span>
            </button>

            <button
              type="button"
              onClick={handleLogTriage}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-sm font-medium transition-colors whitespace-nowrap"
            >
              <BookmarkPlus className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Save Triage Result</span>
            </button>
          </div>
        </aside>
      </div>
    </div>
  );
}
