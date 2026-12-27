import { useCallback, useEffect, useRef, useState } from 'react';
import { PlayerBar } from './PlayerBar';
import { GuacDisplay } from '../lib/guacDisplay';
import { framesUntil, readGuacInstruction, type GuacRecording } from '../lib/guacRecording';

interface DesktopPlayerProps {
  recording: GuacRecording;
  targetName: string;
}

/** Plays the recording of a remote desktop. */
export function DesktopPlayer({ recording, targetName }: DesktopPlayerProps) {
  const shellRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const displayRef = useRef<GuacDisplay | null>(null);
  const drawnRef = useRef(0); // how many frames are on the canvas
  const timeRef = useRef(0);
  const jobRef = useRef(0);
  const busyRef = useRef(false);

  const [playing, setPlaying] = useState(false);
  const [time, setTime] = useState(0);
  const [speed, setSpeed] = useState(1);
  const [seeking, setSeeking] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);

  // Every frame only changes a part of the picture, so going back means drawing it again from the start.
  const drawUntil = useCallback(
    async (target: number) => {
      const display = displayRef.current;
      if (!display) return;
      const job = ++jobRef.current;
      busyRef.current = true;
      const wanted = framesUntil(recording.frames, target);
      if (wanted < drawnRef.current) {
        display.reset();
        drawnRef.current = 0;
      }
      let pause = performance.now() + 30;
      while (drawnRef.current < wanted) {
        const { start, end } = recording.frames[drawnRef.current];
        for (let at = start; at < end; ) {
          const next = readGuacInstruction(recording.text, at);
          if (!next) break;
          display.handle(next.elements);
          at = next.next;
        }
        drawnRef.current++;
        if (performance.now() > pause) {
          setSeeking(true);
          await display.idle();
          await new Promise((resolve) => setTimeout(resolve, 0));
          if (job !== jobRef.current) return;
          pause = performance.now() + 30;
        }
      }
      await display.idle();
      if (job === jobRef.current) {
        busyRef.current = false;
        setSeeking(false);
      }
    },
    [recording],
  );

  const seek = useCallback(
    (to: number) => {
      const next = Math.min(recording.duration, Math.max(0, to));
      timeRef.current = next;
      setTime(next);
      void drawUntil(next);
    },
    [recording, drawUntil],
  );

  useEffect(() => {
    if (!canvasRef.current) return;
    displayRef.current = new GuacDisplay(canvasRef.current, { showPointer: true });
    drawnRef.current = 0;
    seek(0);
    return () => {
      jobRef.current++;
      displayRef.current?.reset();
      displayRef.current = null;
    };
  }, [seek]);

  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    const timer = window.setInterval(() => {
      const now = performance.now();
      const passed = ((now - last) / 1000) * speed;
      last = now;
      if (busyRef.current) return; // let the picture catch up
      seek(timeRef.current + passed);
      if (timeRef.current >= recording.duration) setPlaying(false);
    }, 50);
    return () => window.clearInterval(timer);
  }, [playing, speed, seek, recording]);

  const toggle = useCallback(() => {
    if (!playing && timeRef.current >= recording.duration) seek(0);
    setPlaying((p) => !p);
  }, [playing, recording, seek]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (e.metaKey || e.ctrlKey || e.altKey || target?.closest('input, textarea, select, button, a, [contenteditable]')) return;
      if (e.code === 'Space') toggle();
      else if (e.key === 'ArrowLeft') seek(timeRef.current - 5);
      else if (e.key === 'ArrowRight') seek(timeRef.current + 5);
      else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [toggle, seek]);

  useEffect(() => {
    const onChange = () => setIsFullscreen(document.fullscreenElement === shellRef.current);
    document.addEventListener('fullscreenchange', onChange);
    return () => document.removeEventListener('fullscreenchange', onChange);
  }, []);

  const toggleFullscreen = async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await shellRef.current?.requestFullscreen();
    } catch {
      // The browser may refuse, and the player still works.
    }
  };

  return (
    <div ref={shellRef} className={`overflow-hidden border border-slate-300 ${isFullscreen ? 'flex h-screen flex-col' : 'rounded-xl'}`}>
      <div className={`relative flex items-center justify-center bg-slate-950 ${isFullscreen ? 'min-h-0 flex-1' : ''}`}>
        <canvas
          ref={canvasRef}
          width={1280}
          height={800}
          role="img"
          aria-label={`Recording of the desktop of ${targetName}`}
          className={`block h-auto max-w-full ${isFullscreen ? 'max-h-full w-auto' : 'max-h-[70vh] w-auto'}`}
        />
        {seeking && <div className="absolute right-3 top-3 rounded-lg bg-slate-900 px-2.5 py-1 text-xs text-slate-100">Drawing...</div>}
      </div>
      <PlayerBar
        playing={playing}
        time={time}
        duration={recording.duration}
        speed={speed}
        fullscreen={isFullscreen}
        onToggle={toggle}
        onSeek={(to) => {
          setPlaying(false);
          seek(to);
        }}
        onSpeed={setSpeed}
        onFullscreen={() => void toggleFullscreen()}
      />
    </div>
  );
}
