import { useCallback, useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { ArrowLeft, Check, Copy, Play } from 'lucide-react';
import { api } from '../lib/api';
import { formatRemaining } from '../lib/asciicast';
import {
  buildSpectatorWebSocketURL,
  endedBecause,
  TERMINAL_DEFAULT_FONT_SIZE,
  TERMINAL_HEARTBEAT_MS,
  TERMINAL_FONT,
  TERMINAL_THEME,
} from '../lib/terminal';
import { followCursor, showGrid, type Grid } from '../lib/terminalGrid';
import type { User } from '../types';
import { useActionDialog } from './ActionDialog';
import { TextSize } from './PlayerBar';
import { SessionFrame, iconButton } from './SessionFrame';

interface SpectatorViewProps {
  sessionId: string;
  user: User;
  onBack: () => void;
  onOpenPlayback: (sessionId: string) => void;
}

interface SpectatorFrame {
  type: 'spectator_meta' | 'output' | 'resize' | 'terminated' | 'error' | 'pong';
  data?: string;
  target_name?: string;
  operator?: string;
  expires_at?: string;
  status?: string;
  reason?: string;
  message?: string;
  cols?: number;
  rows?: number;
}

export function SpectatorView({ sessionId, user, onBack, onOpenPlayback }: SpectatorViewProps) {
  const dialog = useActionDialog();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const gridRef = useRef<Grid>({ cols: 120, rows: 34 });
  const zoomRef = useRef(1);
  const fullscreenRef = useRef(false);
  const copyTimerRef = useRef<number | null>(null);
  const [targetName, setTargetName] = useState('Open session');
  const [operatorEmail, setOperatorEmail] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [state, setState] = useState<'connecting' | 'watching' | 'ended' | 'error'>('connecting');
  const [statusMsg, setStatusMsg] = useState('Connecting...');
  const [remaining, setRemaining] = useState('n/a');
  const [killError, setKillError] = useState('');
  const [zoom, setZoom] = useState(1);
  const [fullscreen, setFullscreen] = useState(false);
  const [copiedSelection, setCopiedSelection] = useState(false);

  const canKill = user.role === 'approver' || user.role === 'admin';

  useEffect(() => {
    const t = window.setInterval(() => setRemaining(formatRemaining(expiresAt)), 1000);
    return () => window.clearInterval(t);
  }, [expiresAt]);

  const draw = useCallback(() => {
    if (termRef.current && containerRef.current) showGrid(termRef.current, containerRef.current, gridRef.current, zoomRef.current, fullscreenRef.current);
  }, []);
  useEffect(() => {
    zoomRef.current = zoom;
    fullscreenRef.current = fullscreen;
    draw();
  }, [zoom, fullscreen, draw]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    let disposed = false;

    const term = new XTerm({
      disableStdin: true,
      cursorBlink: false,
      fontFamily: TERMINAL_FONT,
      fontSize: TERMINAL_DEFAULT_FONT_SIZE,
      theme: TERMINAL_THEME,
    });
    term.open(el);
    termRef.current = term;
    const watcher = new ResizeObserver(draw);
    watcher.observe(el);
    const following = term.onRender(() => followCursor(term, el));
    // Text waits in a queue, so a new size must wait for it too.
    const resize = (cols?: number, rows?: number) => {
      if (!cols || !rows) return;
      term.write('', () => {
        gridRef.current = { cols, rows };
        draw();
      });
    };

    const wsUrl = buildSpectatorWebSocketURL(window.location, sessionId);
    const ws = new WebSocket(wsUrl);

    const heartbeat = window.setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'ping' }));
      }
    }, TERMINAL_HEARTBEAT_MS);

    ws.onmessage = (evt) => {
      if (disposed) return;
      try {
        const msg = JSON.parse(String(evt.data)) as SpectatorFrame;
        switch (msg.type) {
          case 'spectator_meta':
            setState('watching');
            if (msg.target_name) setTargetName(msg.target_name);
            if (msg.operator) setOperatorEmail(msg.operator);
            resize(msg.cols, msg.rows);
            if (msg.expires_at) {
              setExpiresAt(msg.expires_at);
              setRemaining(formatRemaining(msg.expires_at));
            }
            break;
          case 'resize':
            resize(msg.cols, msg.rows);
            break;
          case 'output':
            if (msg.data) term.write(msg.data);
            break;
          case 'terminated':
            setState('ended');
            setStatusMsg(endedBecause(msg.status, msg.reason));
            break;
          case 'error':
            setState('error');
            setStatusMsg(msg.message ?? 'The connection failed.');
            break;
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => {
      if (disposed) return;
      setState((prev) => (prev === 'error' ? prev : 'ended'));
      setStatusMsg((prev) => (prev === 'Connecting...' ? 'The connection to Sliprail was lost.' : prev));
    };

    return () => {
      disposed = true;
      window.clearInterval(heartbeat);
      watcher.disconnect();
      following.dispose();
      ws.close();
      term.dispose();
      termRef.current = null;
    };
  }, [sessionId, draw]);

  useEffect(() => {
    if (!fullscreen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setFullscreen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [fullscreen]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopySelection = async () => {
    const term = termRef.current;
    if (!term) return;
    const text = term.getSelection();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSelection(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedSelection(false), 1800);
    } catch {
      // Clipboard API unavailable on non-HTTPS origins
    }
  };

  const end = async () => {
    setKillError('');
    const reason = await dialog.prompt({
      title: `End the session on ${targetName}?`,
      description: `${operatorEmail} is disconnected at once and sees your reason. The recording is kept.`,
      label: 'Reason (optional)',
      placeholder: 'What you saw',
      maxLength: 500,
      confirmLabel: 'End session',
      tone: 'danger',
    });
    if (reason === null) return;
    try {
      await api.killSession(sessionId, reason);
    } catch (err) {
      setKillError(err instanceof Error ? err.message : 'The session could not be ended. Try again.');
    }
  };

  const watching = state === 'watching';
  return (
    <div className={fullscreen ? '' : 'space-y-4'}>
      <button type="button" onClick={onBack} className="btn btn-sm">
        <ArrowLeft />
        Sessions
      </button>
      <SessionFrame
        name={targetName}
        state={watching ? `Watching ${operatorEmail}` : statusMsg}
        recording={watching}
        timeLeft={watching && expiresAt ? remaining : undefined}
        problem={killError || (state === 'error' ? statusMsg : undefined)}
        fullscreen={fullscreen}
        onFullscreen={() => setFullscreen((v) => !v)}
        tools={
          <>
            <TextSize onChange={(step) => setZoom((z) => Math.max(0.5, Math.min(3, z * (step > 0 ? 1.15 : 1 / 1.15))))} />
            <button type="button" onClick={() => void handleCopySelection()} title="Copy the selected text" className={iconButton}>
              {copiedSelection ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copiedSelection ? 'Copied' : 'Copy'}
            </button>
          </>
        }
        action={
          state === 'ended' ? (
            <button type="button" onClick={() => onOpenPlayback(sessionId)} className="btn btn-sm btn-primary">
              <Play />
              Play recording
            </button>
          ) : watching && canKill ? (
            <button type="button" onClick={() => void end()} className="btn btn-sm btn-danger">
              End session
            </button>
          ) : null
        }
      >
        <div className={`xterm-wrapper bg-terminal ${fullscreen ? 'min-h-0 flex-1' : ''}`}>
          <div ref={containerRef} className={`xterm-grid w-full overflow-auto ${fullscreen ? 'h-full' : 'max-h-[calc(100vh-15rem)] min-h-80'}`} />
        </div>
      </SessionFrame>
    </div>
  );
}
