import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { ArrowLeft, Check, Copy, Download, Link2 } from 'lucide-react';
import { api } from '../lib/api';
import { createTimerRegistry } from '../lib/asyncGuard';
import { buildPlaybackDeepLink, extractCastMarkers, formatSeconds, parseAsciicastV2, searchCastOutput, type ParsedAsciicast } from '../lib/asciicast';
import { formatDateTime } from '../lib/time';
import { buildSessionCommandsExportURL, formatDigestPreview } from '../lib/sessions';
import { TERMINAL_FONT, TERMINAL_THEME } from '../lib/terminal';
import { followCursor, parseGrid, showGrid, type Grid } from '../lib/terminalGrid';
import { parseGuacRecording, type GuacRecording } from '../lib/guacRecording';
import type { PAMSession, SessionAccess, SessionCommand, SessionNote, User } from '../types';
import { DesktopPlayer } from './DesktopPlayer';
import { Menu } from './Menu';
import { PlayerBar, TextSize } from './PlayerBar';
import { Tabs } from './Tabs';

interface PlaybackViewProps {
  sessionId: string;
  user: User;
  initialSeekSeconds?: number;
  onBack: () => void;
}

/** Why this person had access, and who allowed it. */
function WhyAccess({ access }: { access: SessionAccess }) {
  return (
    <>
      <p className="max-w-3xl break-words text-sm text-slate-700">
        For: {access.reason}
        {access.ticket_ref && ` (${access.ticket_ref})`}
      </p>
      {access.approvals.map((a) => (
        <p key={`${a.by} ${a.at}`} className="max-w-3xl break-words text-sm text-slate-700">
          Approved by {a.by}
          {a.note && `: ${a.note}`}
        </p>
      ))}
      {!access.emergency && access.approvals.length === 0 && <p className="text-sm text-slate-700">This target did not need an approval</p>}
      {access.emergency && (
        <p className="max-w-3xl break-words text-sm text-slate-700">
          <strong className="font-medium text-rose-700">Emergency access, so nobody approved it.</strong> {access.review ? `Reviewed by ${access.review.by}${access.review.note ? `: ${access.review.note}` : ''}` : 'Nobody has reviewed it yet.'}
        </p>
      )}
    </>
  );
}

export function PlaybackView({ sessionId, user, initialSeekSeconds, onBack }: PlaybackViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const playerShellRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const gridRef = useRef<Grid>({ cols: 120, rows: 34 });

  const [session, setSession] = useState<PAMSession | null>(null);
  const [access, setAccess] = useState<SessionAccess | null>(null);
  const [commands, setCommands] = useState<SessionCommand[]>([]);
  const [notes, setNotes] = useState<SessionNote[]>([]);
  const [newNote, setNewNote] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);
  const [noteError, setNoteError] = useState('');
  const [cast, setCast] = useState<ParsedAsciicast | null>(null);
  const [desktop, setDesktop] = useState<GuacRecording | null>(null);
  const [verified, setVerified] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const canReviewNotes = user.role !== 'operator';

  const [playing, setPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [speed, setSpeed] = useState(1);
  const [zoom, setZoom] = useState(1);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<'commands' | 'search' | 'markers'>('commands');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [outputQuery, setOutputQuery] = useState('');
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedDigest, setCopiedDigest] = useState(false);

  const markers = useMemo(() => (cast ? extractCastMarkers(cast) : []), [cast]);
  const outputHits = useMemo(() => (cast ? searchCastOutput(cast, outputQuery, 80) : []), [cast, outputQuery]);
  const visibleCommands = useMemo(
    () => (flaggedOnly ? commands.filter((c) => c.flagged) : commands),
    [commands, flaggedOnly]
  );
  const flaggedCount = useMemo(() => commands.filter((c) => c.flagged).length, [commands]);

  const frameIdxRef = useRef(0);
  const timeRef = useRef(0);
  const timersRef = useRef(createTimerRegistry());

  useEffect(() => {
    const timers = timersRef.current;
    return () => timers.clearAll();
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    Promise.all([
      api.getSession(sessionId),
      api.listSessionCommands(sessionId),
      api.getRecordingText(sessionId),
      canReviewNotes ? api.listSessionNotes(sessionId).catch(() => ({ notes: [] as SessionNote[] })) : Promise.resolve({ notes: [] as SessionNote[] }),
    ])
      .then(([sesRes, cmdRes, recRes, notesRes]) => {
        if (!active) return;
        setSession(sesRes.session);
        setAccess(sesRes.access ?? null);
        setCommands(cmdRes.commands);
        setNotes(notesRes.notes);
        setVerified(recRes.verified);
        if (sesRes.session.protocol === 'rdp') setDesktop(parseGuacRecording(recRes.castText));
        else setCast(parseAsciicastV2(recRes.castText));
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load session recording');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [sessionId, canReviewNotes]);

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newNote.trim()) return;
    setNoteError('');
    setNoteBusy(true);
    try {
      const res = await api.addSessionNote(sessionId, newNote.trim());
      setNotes((prev) => [...prev, res.note]);
      setNewNote('');
    } catch (err) {
      setNoteError(err instanceof Error ? err.message : 'Failed to save review note');
    } finally {
      setNoteBusy(false);
    }
  };

  const zoomRef = useRef(1);
  const draw = useCallback(() => {
    if (termRef.current && containerRef.current) showGrid(termRef.current, containerRef.current, gridRef.current, zoomRef.current, Boolean(document.fullscreenElement));
  }, []);

  const apply = useCallback(
    (frame: { code: string; data: string }) => {
      if (frame.code === 'o') termRef.current?.write(frame.data);
      else if (frame.code === 'r') {
        const grid = parseGrid(frame.data);
        if (!grid) return;
        // Text waits in a queue, so the new size must wait for it too.
        termRef.current?.write('', () => {
          gridRef.current = grid;
          draw();
        });
      }
    },
    [draw],
  );

  // The terminal draws in the background. One position is drawn at a time, and of the ones that arrive in the
  // meantime only the last counts. Otherwise the text of an earlier position could end up on the screen as well.
  const drawingRef = useRef(false);
  const nextRef = useRef<number | null>(null);
  const renderUpTo = useCallback(
    (targetTime: number) => {
      const term = termRef.current;
      if (!term || !cast) return;
      timeRef.current = targetTime;
      setCurrentTime(targetTime);
      if (drawingRef.current) {
        nextRef.current = targetTime;
        return;
      }
      drawingRef.current = true;
      // ESC c clears everything. It waits its turn behind text that is still to be drawn, which reset() does not.
      term.write('\x1bc', () => {
        gridRef.current = { cols: cast.header.width, rows: cast.header.height };
        draw();
      });
      let idx = 0;
      let text = '';
      while (idx < cast.frames.length && cast.frames[idx].time <= targetTime) {
        const frame = cast.frames[idx++];
        if (frame.code === 'o') text += frame.data;
        else if (frame.code === 'r') {
          term.write(text);
          text = '';
          apply(frame);
        }
      }
      frameIdxRef.current = idx;
      term.write(text, () => {
        drawingRef.current = false;
        const next = nextRef.current;
        nextRef.current = null;
        if (next !== null && termRef.current === term) renderUpTo(next);
      });
    },
    [cast, draw, apply]
  );

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !cast) return;

    const term = new XTerm({
      disableStdin: true,
      cursorBlink: false,
      cols: cast.header.width,
      rows: cast.header.height,
      fontFamily: TERMINAL_FONT,
      fontSize: 13,
      theme: TERMINAL_THEME,
    });
    term.open(el);
    termRef.current = term;

    // The text follows the space that there is, also in full screen.
    const watcher = new ResizeObserver(draw);
    watcher.observe(el);
    const following = term.onRender(() => followCursor(term, el));

    // Jump directly to requested forensic command timestamp when opened from command search.
    const startAt =
      initialSeekSeconds !== undefined && initialSeekSeconds > 0
        ? Math.min(initialSeekSeconds, cast.duration)
        : 0;
    renderUpTo(startAt);
    setPlaying(startAt === 0);

    return () => {
      watcher.disconnect();
      drawingRef.current = false;
      nextRef.current = null;
      following.dispose();
      termRef.current = null;
      term.dispose();
    };
  }, [cast, initialSeekSeconds, renderUpTo, draw]);

  useEffect(() => {
    zoomRef.current = zoom;
    draw();
  }, [zoom, draw]);

  useEffect(() => {
    const onFSChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener('fullscreenchange', onFSChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFSChange);
    };
  }, []);

  const toggleFullscreen = async () => {
    const el = playerShellRef.current;
    if (!el) return;
    try {
      if (document.fullscreenElement) {
        await document.exitFullscreen();
      } else {
        await el.requestFullscreen();
      }
    } catch {
      // Ignore fullscreen denial in restricted iframes.
    }
  };

  useEffect(() => {
    if (!playing || !cast) return;
    let lastTick = performance.now();
    const timer = window.setInterval(() => {
      const now = performance.now();
      const dt = ((now - lastTick) / 1000) * speed;
      lastTick = now;
      if (drawingRef.current) return; // let the picture catch up
      const nextTime = Math.min(cast.duration, timeRef.current + dt);

      let idx = frameIdxRef.current;
      while (idx < cast.frames.length && cast.frames[idx].time <= nextTime) apply(cast.frames[idx++]);
      frameIdxRef.current = idx;
      timeRef.current = nextTime;
      setCurrentTime(nextTime);

      if (nextTime >= cast.duration && idx >= cast.frames.length) {
        setPlaying(false);
      }
    }, 50);

    return () => window.clearInterval(timer);
  }, [playing, speed, cast, apply]);

  const handleSeek = useCallback(
    (t: number) => {
      setPlaying(false);
      renderUpTo(t);
    },
    [renderUpTo]
  );

  useEffect(() => {
    if (!cast) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      if (e.code === 'Space') {
        e.preventDefault();
        if (!playing && timeRef.current >= cast.duration) {
          renderUpTo(0);
        }
        setPlaying((p) => !p);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        handleSeek(Math.max(0, timeRef.current - 5));
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        handleSeek(Math.min(cast.duration, timeRef.current + 5));
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [cast, playing, handleSeek, renderUpTo]);

  const handleCopyDeepLink = async () => {
    if (!session) return;
    const url = buildPlaybackDeepLink(window.location.origin, session.id, currentTime);
    try {
      await navigator.clipboard.writeText(url);
      setCopiedLink(true);
      timersRef.current.schedule('copy-deeplink', () => setCopiedLink(false), 2000);
    } catch {
      // Ignore clipboard unavailability in headless environments.
    }
  };

  const handleCopyDigest = async () => {
    if (!session?.recording_sha256) return;
    try {
      await navigator.clipboard.writeText(session.recording_sha256);
      setCopiedDigest(true);
      timersRef.current.schedule('copy-digest', () => setCopiedDigest(false), 2000);
    } catch {
      // Ignore clipboard unavailability in headless environments.
    }
  };

  if (loading) {
    return <p className="text-sm text-slate-600">Opening the recording...</p>;
  }

  const back = (
    <button type="button" onClick={onBack} className="btn btn-sm">
      <ArrowLeft />
      Sessions
    </button>
  );

  if (error || !session || (!cast && !desktop)) {
    return (
      <div className="space-y-4">
        {back}
        <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-5 py-3.5 text-sm text-rose-800">
          {error || 'This session has no recording.'}
          {session?.has_recording && (
            <a href={`/api/v1/sessions/${encodeURIComponent(session.id)}/recording?download=1`} className="ml-2 font-medium underline">
              Download the recording
            </a>
          )}
        </div>
      </div>
    );
  }

  const address = `/api/v1/sessions/${encodeURIComponent(session.id)}`;
  const tenths = (cast?.duration ?? 0) < 10;
  const at = (time: number) => <span className="shrink-0 text-xs text-slate-500 tabular-nums">{formatSeconds(time, tenths)}</span>;
  const currentCommand = commands.filter((c) => c.elapsed_seconds <= currentTime + 0.05).at(-1)?.id;
  const row = 'flex w-full cursor-pointer items-baseline justify-between gap-3 px-4 py-2 text-left hover:bg-slate-50 focus-visible:-outline-offset-2';

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-x-8 gap-y-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-3">
            {back}
            <h1 className="text-xl font-bold text-slate-900">{session.target_name}</h1>
          </div>
          <p className="mt-2 text-sm text-slate-700">
            {session.user_email}, {formatDateTime(session.started_at)}
          </p>
          {access && <WhyAccess access={access} />}
          {session.termination_reason && (
            <p className="text-sm text-slate-700">
              {session.status === 'killed' ? 'Ended early' : 'Ended'}
              {session.terminated_by?.includes('@') ? ` by ${session.terminated_by}` : ''}: {session.termination_reason}
            </p>
          )}
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-slate-700">
            <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${verified ? 'bg-emerald-600' : 'bg-rose-600'}`} />
            {verified ? 'Recording unchanged' : <strong className="font-medium text-rose-700">This recording was changed after the session ended</strong>}
            {session.recording_sha256 && (
              <button
                type="button"
                onClick={() => void handleCopyDigest()}
                title={`Copy the SHA-256 of the recording: ${session.recording_sha256}`}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded font-mono text-xs text-slate-600 hover:text-slate-900"
              >
                {copiedDigest ? 'Copied' : formatDigestPreview(session.recording_sha256, 12)}
                <Copy className="h-3 w-3" />
              </button>
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => void handleCopyDeepLink()} title="Copy a link to this moment of the recording" className="btn">
            {copiedLink ? <Check /> : <Link2 />}
            {copiedLink ? 'Copied' : 'Copy link'}
          </button>
          <Menu
            label="Download"
            icon={<Download />}
            entries={[
              { label: 'Recording', href: `${address}/recording?download=1` },
              ...(cast ? [{ label: 'Transcript as text', href: `${address}/transcript?download=1` }] : []),
              ...(commands.length > 0 ? [{ label: 'Commands as CSV', href: buildSessionCommandsExportURL(session.id, false) }] : []),
              ...(user.role !== 'operator' ? [{ label: 'Evidence bundle', note: 'All of these, the notes, and the audit events', href: `${address}/evidence-bundle` }] : []),
            ]}
          />
        </div>
      </header>

      {desktop && <DesktopPlayer recording={desktop} targetName={session.target_name} />}

      {cast && (
        <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <div ref={playerShellRef} className={`min-w-0 overflow-hidden border border-slate-300 ${isFullscreen ? 'flex h-screen flex-col' : 'rounded-xl'}`}>
            <div className={`xterm-wrapper bg-terminal ${isFullscreen ? 'min-h-0 flex-1' : ''}`}>
              <div ref={containerRef} className={`xterm-grid w-full overflow-auto ${isFullscreen ? 'h-full' : 'max-h-[calc(100vh-17rem)] min-h-80'}`} />
            </div>
            <PlayerBar
              playing={playing}
              time={currentTime}
              duration={cast.duration}
              speed={speed}
              fullscreen={isFullscreen}
              onToggle={() => {
                if (!playing && currentTime >= cast.duration) renderUpTo(0);
                setPlaying((p) => !p);
              }}
              onSeek={handleSeek}
              onSpeed={setSpeed}
              onFullscreen={() => void toggleFullscreen()}
            >
              <TextSize onChange={(step) => setZoom((z) => Math.max(0.5, Math.min(3, z * (step > 0 ? 1.15 : 1 / 1.15))))} />
            </PlayerBar>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
            <div className="px-4 pt-1">
              <Tabs
                label="What to look through"
                tabs={[
                  { id: 'commands', label: 'Commands', count: commands.length },
                  { id: 'search', label: 'Screen output' },
                  ...(markers.length > 0 ? [{ id: 'markers' as const, label: 'Events', count: markers.length }] : []),
                ]}
                value={inspectorTab}
                onChange={setInspectorTab}
              />
            </div>

            {inspectorTab === 'commands' && (
              <>
                {flaggedCount > 0 && (
                  <label className="flex cursor-pointer items-center gap-2 border-b border-slate-100 px-4 py-2.5 text-xs text-slate-700">
                    <input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} />
                    Alerts only ({flaggedCount})
                  </label>
                )}
                {visibleCommands.length === 0 ? (
                  <p className="px-4 py-6 text-sm text-slate-600">No commands were typed.</p>
                ) : (
                  <ul className="max-h-[430px] divide-y divide-slate-100 overflow-y-auto">
                    {visibleCommands.map((cmd) => (
                      <li key={cmd.id}>
                        <button type="button" aria-current={cmd.id === currentCommand} onClick={() => handleSeek(cmd.elapsed_seconds)} className={`${row} ${cmd.id === currentCommand ? 'bg-teal-50 hover:bg-teal-50' : ''}`}>
                          <span className="min-w-0">
                            <span className={`block break-words font-mono text-xs ${cmd.redacted ? 'text-slate-500' : 'text-slate-900'}`}>{cmd.command}</span>
                            {cmd.flagged && <span className="mt-0.5 block text-xs text-rose-700">{cmd.flag_reason || 'Raised an alert'}</span>}
                          </span>
                          {at(cmd.elapsed_seconds)}
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}

            {inspectorTab === 'search' && (
              <>
                <div className="p-4">
                  <input
                    type="search"
                    aria-label="Search the screen output"
                    value={outputQuery}
                    onChange={(e) => setOutputQuery(e.target.value)}
                    placeholder="At least 2 characters"
                    className="field w-full"
                  />
                </div>
                {outputQuery.trim().length >= 2 && outputHits.length === 0 && <p className="px-4 pb-5 text-sm text-slate-600">Nothing on screen matched.</p>}
                {outputHits.length > 0 && (
                  <ul className="max-h-[390px] divide-y divide-slate-100 overflow-y-auto border-t border-slate-100">
                    {outputHits.map((hit, idx) => (
                      <li key={`${hit.time}-${idx}`}>
                        <button type="button" onClick={() => handleSeek(hit.time)} className={row}>
                          <span className="min-w-0 break-all font-mono text-xs text-slate-900">{hit.snippet}</span>
                          {at(hit.time)}
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}

            {inspectorTab === 'markers' && (
              <ul className="max-h-[430px] divide-y divide-slate-100 overflow-y-auto">
                {markers.map((m, idx) => (
                  <li key={`${m.time}-${idx}`}>
                    <button type="button" onClick={() => handleSeek(m.time)} className={row}>
                      <span className="min-w-0 break-words text-xs text-slate-900">{m.label}</span>
                      {at(m.time)}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {canReviewNotes && (
        <section aria-labelledby="review-notes" className="max-w-3xl">
          <h2 id="review-notes" className="section-title">
            Review notes
          </h2>
          {notes.length > 0 && (
            <ul className="mt-2 divide-y divide-slate-200">
              {notes.map((n) => (
                <li key={n.id} className="py-3">
                  <p className="whitespace-pre-wrap text-sm text-slate-900">{n.note}</p>
                  <p className="mt-0.5 text-xs text-slate-600">
                    {n.author_email}, {formatDateTime(n.created_at)}
                  </p>
                </li>
              ))}
            </ul>
          )}
          <form onSubmit={handleAddNote} className="mt-3 flex flex-wrap gap-2">
            <input
              aria-label="Review note"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              minLength={3}
              maxLength={2000}
              required
              placeholder="What you found. A note cannot be changed later."
              className="field min-w-56 flex-1"
            />
            <button type="submit" disabled={noteBusy} className="btn">
              {noteBusy ? 'Saving...' : 'Add note'}
            </button>
          </form>
          {noteError && (
            <p role="alert" className="mt-2 text-sm text-rose-700">
              {noteError}
            </p>
          )}
        </section>
      )}
    </div>
  );
}
