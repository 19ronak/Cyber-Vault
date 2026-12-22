import { AlertTriangle, CheckCircle2, Info, ShieldCheck } from 'lucide-react';
import type { PlainExplanationItem, PlainExplanationSection } from '../types/security';

interface PlainExplanationPanelProps {
  explanation: PlainExplanationSection;
  module: 'file' | 'url';
}

function getItemStyle(item: PlainExplanationItem): {
  border: string;
  badgeText: string;
  badgeBg: string;
  dot: string;
} {
  if (item.kind === 'coverage' || item.kind === 'limitation') {
    return {
      border: 'border-amber-500/30',
      badgeText: 'text-amber-700 dark:text-amber-300',
      badgeBg: 'bg-amber-500/10 border-amber-500/30',
      dot: 'bg-amber-500',
    };
  }
  if (item.kind === 'reassurance') {
    return {
      border: 'border-lime-600/25 dark:border-lime-500/25',
      badgeText: 'text-lime-700 dark:text-lime-300',
      badgeBg: 'bg-lime-500/10 border-lime-500/30',
      dot: 'bg-lime-500',
    };
  }
  if (item.kind === 'context') {
    return {
      border: 'border-sky-500/30',
      badgeText: 'text-sky-700 dark:text-sky-300',
      badgeBg: 'bg-sky-500/10 border-sky-500/30',
      dot: 'bg-sky-500',
    };
  }
  if (item.severity === 'critical') {
    return {
      border: 'border-red-500/35',
      badgeText: 'text-red-700 dark:text-red-300',
      badgeBg: 'bg-red-500/10 border-red-500/30',
      dot: 'bg-red-500',
    };
  }
  if (item.severity === 'high') {
    return {
      border: 'border-orange-500/35',
      badgeText: 'text-orange-700 dark:text-orange-300',
      badgeBg: 'bg-orange-500/10 border-orange-500/30',
      dot: 'bg-orange-500',
    };
  }
  return {
    border: 'border-amber-500/30',
    badgeText: 'text-amber-700 dark:text-amber-300',
    badgeBg: 'bg-amber-500/10 border-amber-500/30',
    dot: 'bg-amber-500',
  };
}

export function PlainExplanationPanel({ explanation, module }: PlainExplanationPanelProps) {
  const accentText =
    module === 'file'
      ? 'text-lime-700 dark:text-lime-400'
      : 'text-amber-700 dark:text-amber-400';

  return (
    <section
      aria-label={explanation.heading}
      className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden"
    >
      <div className="px-5 py-4 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <Info className={`w-4 h-4 shrink-0 ${accentText}`} />
          <div>
            <h3 className="text-sm sm:text-base font-display font-semibold text-zinc-950 dark:text-white">
              {explanation.heading}
            </h3>
            <p className="text-[11px] text-zinc-500">
              Plain-language guide based on the actual checks and findings from this scan
            </p>
          </div>
        </div>
      </div>

      <div className="p-5 sm:p-6 space-y-5">
        {/* Direct answer + certainty note */}
        <div className="space-y-2.5 p-4 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50/80 dark:bg-[#0D0D0F]">
          <p className="text-sm font-medium text-zinc-950 dark:text-zinc-100 leading-relaxed">
            {explanation.overview}
          </p>
          <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
            {explanation.certaintySummary}
          </p>
        </div>

        {/* Finding / Limitation / Context Bullet Items */}
        <div className="space-y-3.5">
          {explanation.items.map((item) => {
            const st = getItemStyle(item);
            return (
              <div
                key={item.id}
                className={`p-4 rounded-[2px] border ${st.border} bg-white dark:bg-[#0D0D0F]/60 space-y-2.5`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${st.dot}`} aria-hidden="true" />
                    <h4 className="text-xs sm:text-sm font-semibold text-zinc-950 dark:text-zinc-100">
                      {item.title}
                    </h4>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-[2px] border font-mono text-[10px] uppercase whitespace-nowrap ${st.badgeBg} ${st.badgeText}`}
                  >
                    {item.certaintyLabel}
                  </span>
                </div>
                <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-disc pl-5 leading-relaxed">
                  {item.points.map((pt, i) => (
                    <li key={`${item.id}-${i}`}>{pt}</li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>

        {/* Practical Next Steps */}
        {explanation.recommendations.length > 0 && (
          <div className="p-4 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-950 dark:text-white">
              {module === 'file' ? (
                <ShieldCheck className="w-4 h-4 text-lime-600 dark:text-lime-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
              )}
              <span>What You Should Do Next</span>
            </div>
            <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300 list-none">
              {explanation.recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2 leading-relaxed">
                  <CheckCircle2 className="w-3.5 h-3.5 mt-0.5 text-zinc-400 dark:text-zinc-500 shrink-0" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        <p className="text-[11px] text-zinc-500 dark:text-zinc-400 border-t border-zinc-200 dark:border-[#242429] pt-3">
          <span className="font-medium text-zinc-700 dark:text-zinc-300">Reading this report:</span>{' '}
          Severity rates how serious a finding could be; Confidence reflects how strongly the evidence supports it; Risk Score sums weighted risk-contributing findings; Assessment is the overall interpretation.
        </p>
      </div>
    </section>
  );
}
