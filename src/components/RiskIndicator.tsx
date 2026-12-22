import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldAlert,
} from 'lucide-react';
import type { RiskLevel } from '../types/security';
import { getRiskStyle } from '../utils/format';

interface RiskIndicatorProps {
  level: RiskLevel;
  compact?: boolean;
}

export function RiskIndicator({ level, compact = false }: RiskIndicatorProps) {
  const style = getRiskStyle(level);

  const Icon =
    level === 'Critical Risk'
      ? AlertOctagon
      : level === 'High Risk'
        ? ShieldAlert
        : level === 'Medium Risk'
          ? AlertTriangle
          : level === 'Low Risk'
            ? Info
            : level === 'Inconclusive'
              ? HelpCircle
              : CheckCircle2;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-mono font-medium rounded-[2px] border whitespace-nowrap shrink-0 ${style.bg} ${style.border} ${style.text}`}
    >
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{compact ? style.shortLabel : level}</span>
    </span>
  );
}
