import type { ReactNode } from 'react';
import { Maximize2, Minimize2, Pause, Play } from 'lucide-react';
import { formatSeconds } from '../lib/asciicast';

interface PlayerBarProps {
  playing: boolean;
  time: number;
  duration: number;
  speed: number;
  fullscreen: boolean;
  onToggle: () => void;
  onSeek: (to: number) => void;
  onSpeed: (speed: number) => void;
  onFullscreen: () => void;
  children?: ReactNode;
}

const icon = 'inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg text-slate-700 hover:bg-slate-100 hover:text-slate-900';

/** The controls under a recording. Space plays and pauses, and the arrow keys move by five seconds. */
export function PlayerBar({ playing, time, duration, speed, fullscreen, onToggle, onSeek, onSpeed, onFullscreen, children }: PlayerBarProps) {
  const tenths = duration < 10;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 bg-white px-3 py-2.5">
      <button type="button" onClick={onToggle} title="Space" className="btn btn-primary btn-sm w-20">
        {playing ? <Pause /> : <Play />}
        {playing ? 'Pause' : 'Play'}
      </button>
      <input
        type="range"
        aria-label="Position in the recording"
        aria-valuetext={formatSeconds(time, tenths)}
        min={0}
        max={Math.max(0.1, duration)}
        step={0.05}
        value={time}
        // The slider moves in steps, so its last one can fall just short of the end.
        onChange={(e) => onSeek(Number(e.target.value) > duration - 0.05 ? duration : Number(e.target.value))}
        className="min-w-32 flex-1"
      />
      <span className="text-xs text-slate-700 tabular-nums">
        {formatSeconds(time, tenths)} of {formatSeconds(duration, tenths)}
      </span>
      <select value={speed} onChange={(e) => onSpeed(Number(e.target.value))} aria-label="Playback speed" className="field h-8 pl-2.5 text-xs">
        {[0.5, 1, 2, 4, 8, 16].map((s) => (
          <option key={s} value={s}>
            {s}x
          </option>
        ))}
      </select>
      <div className="flex items-center">
        {children}
        <button type="button" onClick={onFullscreen} aria-label={fullscreen ? 'Exit full screen' : 'Full screen'} title={fullscreen ? 'Exit full screen' : 'Full screen'} className={icon}>
          {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
        </button>
      </div>
    </div>
  );
}

/** Makes the text of a terminal smaller or larger. */
export function TextSize({ onChange }: { onChange: (step: 1 | -1) => void }) {
  return (
    <>
      <button type="button" aria-label="Smaller text" title="Smaller text" onClick={() => onChange(-1)} className={`${icon} text-2xs font-medium`}>
        A
      </button>
      <button type="button" aria-label="Larger text" title="Larger text" onClick={() => onChange(1)} className={`${icon} text-base font-medium`}>
        A
      </button>
    </>
  );
}
