/**
 * The Sliprail mark. A slip rail is a gate made of loose rails: one is drawn aside to let someone through, and then
 * put back. The three rails also make an S.
 */
export function LogoMark({ className = 'h-6 w-6', onDark = false }: { className?: string; onDark?: boolean }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true" focusable="false">
      <path d="M2 4h24v5H7v4H2zM26 28H2v-5h19v-4h5z" className={onDark ? 'fill-white' : 'fill-slate-900'} />
      <path d="M10 13.5h22v5H10z" className={onDark ? 'fill-teal-400' : 'fill-teal-700'} />
    </svg>
  );
}

/** The mark with the name beside it. */
export function Logo({ onDark = false, large = false }: { onDark?: boolean; large?: boolean }) {
  return (
    <span className={`inline-flex items-center ${large ? 'gap-3' : 'gap-2.5'}`}>
      <LogoMark onDark={onDark} className={large ? 'h-9 w-9' : 'h-[22px] w-[22px]'} />
      <span className={`font-bold tracking-[-0.025em] ${large ? 'text-3xl' : 'text-lg'} ${onDark ? 'text-white' : 'text-slate-900'}`}>Sliprail</span>
    </span>
  );
}
