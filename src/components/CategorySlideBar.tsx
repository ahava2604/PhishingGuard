import React from 'react';
import { motion } from 'motion/react';

export interface CategorySlideOption<T extends string> {
  id: T;
  label: string;
  count?: number | string;
}

interface CategorySlideBarProps<T extends string> {
  layoutGroupId: string;
  ariaLabel: string;
  options: Array<CategorySlideOption<T>>;
  value: T;
  onChange: (value: T) => void;
}

export function CategorySlideBar<T extends string>({
  layoutGroupId,
  ariaLabel,
  options,
  value,
  onChange,
}: CategorySlideBarProps<T>) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="flex items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto max-w-full"
    >
      {options.map((opt) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.id)}
            className={`relative px-3.5 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 ${
              active
                ? 'text-slate-950 dark:text-slate-50'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {active && (
              <motion.span
                layoutId={layoutGroupId}
                transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
                className="absolute inset-0 rounded-lg bg-white dark:bg-slate-800 shadow-xs border border-slate-200/70 dark:border-slate-700"
              />
            )}
            <span className="relative z-10">{opt.label}</span>
            {opt.count !== undefined && (
              <span className="relative z-10 font-mono tabular-nums text-[11px] text-slate-400">
                {opt.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
