import React from 'react';
import type { RiskClassification } from '../types/phishguard.ts';

interface RiskGaugeProps {
  score: number;
  classification: RiskClassification;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, classification }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 64;
  const circumference = Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);

  let strokeColor = '#16A34A'; // green-600
  let textColor = 'text-emerald-600 dark:text-emerald-400';
  if (clamped >= 80) {
    strokeColor = '#DC2626';
    textColor = 'text-red-600 dark:text-red-400';
  } else if (clamped >= 60) {
    strokeColor = '#EA580C';
    textColor = 'text-orange-600 dark:text-orange-400';
  } else if (clamped >= 40) {
    strokeColor = '#D97706';
    textColor = 'text-amber-600 dark:text-amber-400';
  } else if (clamped >= 20) {
    strokeColor = '#0284C7';
    textColor = 'text-sky-600 dark:text-sky-400';
  }

  return (
    <div className="flex flex-col items-center justify-center py-2">
      <svg
        viewBox="0 0 160 96"
        className="w-48 h-28 overflow-visible"
        role="img"
        aria-label={`Risk score ${clamped} out of 100: ${classification}`}
      >
        <path
          d="M 16 80 A 64 64 0 0 1 144 80"
          fill="none"
          stroke="currentColor"
          className="text-slate-200 dark:text-slate-800"
          strokeWidth="12"
          strokeLinecap="round"
        />
        <path
          d="M 16 80 A 64 64 0 0 1 144 80"
          fill="none"
          stroke={strokeColor}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: 'stroke-dashoffset 500ms cubic-bezier(0.16, 1, 0.3, 1)' }}
        />
        <text
          x="80"
          y="68"
          textAnchor="middle"
          className="fill-slate-900 dark:fill-slate-50 font-mono text-2xl font-semibold tabular-nums"
        >
          {clamped}
        </text>
        <text
          x="80"
          y="84"
          textAnchor="middle"
          className="fill-slate-500 dark:fill-slate-400 text-[10px] font-medium"
        >
          / 100 RISK SCORE
        </text>
      </svg>
      <p className={`mt-1 text-sm font-semibold ${textColor}`}>{classification}</p>
    </div>
  );
}
