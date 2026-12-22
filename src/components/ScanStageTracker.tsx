import { Check, Loader2 } from 'lucide-react';
import { motion } from 'motion/react';

interface ScanStageTrackerProps {
  title: string;
  stages: string[];
  activeStageIndex: number;
  accent?: 'lime' | 'amber';
}

export function ScanStageTracker({
  title,
  stages,
  activeStageIndex,
  accent = 'lime',
}: ScanStageTrackerProps) {
  const activeStyle =
    accent === 'lime'
      ? 'text-lime-700 dark:text-lime-400 border-lime-600/35 dark:border-lime-400/35 bg-lime-500/8'
      : 'text-amber-700 dark:text-amber-400 border-amber-600/35 dark:border-amber-400/35 bg-amber-500/8';

  const progressPct = Math.round(((activeStageIndex + 1) / stages.length) * 100);

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18 }}
      className="rounded-[3px] border border-zinc-300 dark:border-[#242429] bg-white dark:bg-[#111113] p-5"
    >
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2.5">
          <Loader2
            className={`w-4 h-4 animate-spin ${
              accent === 'lime' ? 'text-lime-500' : 'text-amber-500'
            }`}
          />
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-zinc-100">
            {title}
          </h3>
        </div>
        <span className="text-xs font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
          Stage {Math.min(activeStageIndex + 1, stages.length)} / {stages.length}
        </span>
      </div>

      {/* Stage progress bar reflecting discrete backend steps */}
      <div className="h-1 w-full bg-zinc-200 dark:bg-[#1C1C21] overflow-hidden mb-4">
        <div
          className={`h-full transition-all duration-300 ${
            accent === 'lime' ? 'bg-lime-500' : 'bg-amber-500'
          }`}
          style={{ width: `${progressPct}%` }}
        />
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        {stages.map((label, idx) => {
          const isDone = idx < activeStageIndex;
          const isActive = idx === activeStageIndex;
          return (
            <div
              key={label}
              className={`flex items-center gap-2.5 px-3 py-2 rounded-[2px] border text-xs transition-colors ${
                isActive
                  ? activeStyle
                  : isDone
                    ? 'border-zinc-200 dark:border-[#242429] text-zinc-800 dark:text-zinc-300 bg-zinc-50 dark:bg-[#17171A]'
                    : 'border-zinc-100 dark:border-[#1B1B20] text-zinc-400 dark:text-zinc-600'
              }`}
            >
              <span className="font-mono text-[10px] w-4 shrink-0 text-center">
                {isDone ? (
                  <Check className="w-3.5 h-3.5 text-lime-500 inline" />
                ) : (
                  `0${idx + 1}`
                )}
              </span>
              <span className="font-medium truncate">{label}</span>
            </div>
          );
        })}
      </div>
    </motion.div>
  );
}
