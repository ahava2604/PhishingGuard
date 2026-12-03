import React, { useState } from 'react';

interface AppIconProps {
  className?: string;
  alt?: string;
}

export const AppIcon: React.FC<AppIconProps> = ({
  className = 'w-8 h-8',
  alt = 'PhishGuard AI App Icon',
}) => {
  const [imgFailed, setImgFailed] = useState(false);

  if (imgFailed) {
    return (
      <div
        className={`${className} rounded-lg bg-slate-950 border border-slate-700/80 flex items-center justify-center shrink-0 overflow-hidden`}
        aria-label={alt}
      >
        <svg viewBox="0 0 64 64" className="w-full h-full" fill="none" aria-hidden="true">
          <rect width="64" height="64" rx="14" fill="#0b1220" />
          <path
            d="M32 10L49 17.5V31.5C49 42.5 41.7 51.3 32 54.5C22.3 51.3 15 42.5 15 31.5V17.5L32 10Z"
            fill="#0f172a"
            stroke="#38bdf8"
            strokeWidth="2.5"
            strokeLinejoin="round"
          />
          <path
            d="M32 14.5C22.3 14.5 14.5 22.3 14.5 32C14.5 41.7 22.3 49.5 32 49.5"
            stroke="#0ea5e9"
            strokeWidth="2.5"
            strokeLinecap="round"
          />
          <line x1="32" y1="9" x2="32" y2="55" stroke="#38bdf8" strokeWidth="1.75" strokeLinecap="round" />
          <line x1="9" y1="32" x2="55" y2="32" stroke="#38bdf8" strokeWidth="1.75" strokeLinecap="round" />
          <line x1="17" y1="47" x2="47" y2="17" stroke="#e2e8f0" strokeWidth="2.2" strokeLinecap="round" />
          <circle cx="32" cy="32" r="5.5" fill="#0b1220" stroke="#e2e8f0" strokeWidth="2.2" />
        </svg>
      </div>
    );
  }

  return (
    <img
      src="/src/assets/images/phishguard_app_icon_1796157485741.jpg"
      alt={alt}
      referrerPolicy="no-referrer"
      onError={() => setImgFailed(true)}
      className={`${className} rounded-lg object-cover border border-slate-300 dark:border-slate-700 shrink-0 bg-slate-950`}
    />
  );
};
