interface BrandLogoProps {
  compact?: boolean;
}

export function BrandLogo({ compact = false }: BrandLogoProps) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none group">
      <span className="relative w-9 h-9 rounded-xl bg-gradient-to-br from-[#25D9C2] via-[#398BFF] to-[#9B6BFF] flex items-center justify-center shadow-[0_0_18px_rgba(57,139,255,0.35)] group-hover:shadow-[0_0_24px_rgba(37,217,194,0.45)] transition-shadow duration-200 shrink-0">
        <span
          className="absolute inset-[1px] rounded-[11px] bg-gradient-to-br from-white/25 to-transparent pointer-events-none"
          aria-hidden="true"
        />
        <svg
          viewBox="0 0 24 24"
          className="relative w-[19px] h-[19px] text-white drop-shadow-xs"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M12 2.75L4.75 5.65v5.6c0 4.58 3.09 8.87 7.25 10 4.16-1.13 7.25-5.42 7.25-10v-5.6L12 2.75Z"
            stroke="currentColor"
            strokeWidth="1.9"
            strokeLinejoin="round"
          />
          <path
            d="M8.8 12.1l2.15 2.15 4.3-4.5"
            stroke="currentColor"
            strokeWidth="2.1"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </span>
      {!compact && (
        <span className="flex flex-col leading-none">
          <span className="font-display font-bold text-[15px] tracking-tight text-slate-900 dark:text-white">
            Call
            <span className="bg-gradient-to-r from-[#25D9C2] via-[#398BFF] to-[#9B6BFF] bg-clip-text text-transparent">
              Shield
            </span>
          </span>
          <span className="text-[11px] font-medium text-slate-500 dark:text-[#8DA2C6] mt-0.5">
            Midnight Defense
          </span>
        </span>
      )}
    </span>
  );
}
