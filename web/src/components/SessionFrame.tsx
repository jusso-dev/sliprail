import type { ReactNode, Ref } from 'react';
import { Maximize2, Minimize2 } from 'lucide-react';

export const iconButton =
  'inline-flex h-8 min-w-8 shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2 text-xs font-medium text-slate-700 hover:bg-slate-100 hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-50';

interface SessionFrameProps {
  name: string;
  /** A tooltip on the name, such as the host key. */
  nameHint?: string;
  /** What is happening. The dot is red while it records, as on a camera. */
  state: string;
  recording: boolean;
  /** Empty when the time does not matter any more. */
  timeLeft?: string;
  endingSoon?: boolean;
  /** Why it ended or failed. */
  problem?: string;
  tools?: ReactNode;
  /** The main button. It comes last, at the right. */
  action: ReactNode;
  fullscreen: boolean;
  /** The browser's own full screen, rather than the whole window. */
  native?: boolean;
  onFullscreen: () => void;
  frameRef?: Ref<HTMLDivElement>;
  children: ReactNode;
}

/** One open session: what it is and how long it lasts, with the screen of the target below. */
export function SessionFrame({ name, nameHint, state, recording, timeLeft, endingSoon, problem, tools, action, fullscreen, native, onFullscreen, frameRef, children }: SessionFrameProps) {
  const whole = fullscreen ? `flex flex-col ${native ? 'h-screen' : 'fixed inset-0 z-40'}` : 'rounded-xl border border-slate-300';
  return (
    <div ref={frameRef} className={`overflow-hidden bg-white ${whole}`}>
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1">
          <h1 title={nameHint} className="text-base font-medium text-slate-900">
            {name}
          </h1>
          <span className="inline-flex items-center gap-2 text-xs text-slate-700">
            <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${recording ? 'bg-rose-600' : 'bg-slate-300'}`} />
            <span>{state}</span>
          </span>
          {timeLeft && <span className={`text-xs tabular-nums ${endingSoon ? 'font-medium text-amber-800' : 'text-slate-700'}`}>{timeLeft} left</span>}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          {tools}
          <button type="button" aria-label={fullscreen ? 'Exit full screen' : 'Full screen'} title={fullscreen ? 'Exit full screen' : 'Full screen'} onClick={onFullscreen} className={iconButton}>
            {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </button>
          <span className="ml-2 inline-flex">{action}</span>
        </div>
      </div>
      {endingSoon && (
        <p role="status" className="shrink-0 border-t border-amber-200 bg-amber-50 px-4 py-2 text-sm text-amber-900">
          Your access ends soon. Finish what you are doing, or ask an approver for more time.
        </p>
      )}
      {problem && (
        <p role="alert" className="shrink-0 border-t border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-800">
          {problem}
        </p>
      )}
      {children}
    </div>
  );
}
