import { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { Check, Copy, Play } from 'lucide-react';
import { formatRemaining } from '../lib/asciicast';
import {
  buildSSHWebSocketURL,
  clampTerminalFontSize,
  endedBecause,
  isGrantExpiringSoon,
  TERMINAL_DEFAULT_FONT_SIZE,
  TERMINAL_HEARTBEAT_MS,
  TERMINAL_FONT,
  TERMINAL_THEME,
} from '../lib/terminal';
import { TextSize } from './PlayerBar';
import { SessionFrame, iconButton } from './SessionFrame';

interface TerminalViewProps {
  grantId: string;
  targetName: string;
  expiresAt?: string;
  onBack: () => void;
  /** Reports whether leaving this screen would cut off a connected session. */
  onLiveChange: (live: boolean) => void;
  onOpenPlayback: (sessionId: string) => void;
}

interface ServerFrame {
  type: 'status' | 'session' | 'output' | 'grant_extended' | 'terminated' | 'error' | 'pong';
  data?: string;
  message?: string;
  session_id?: string;
  target_name?: string;
  expires_at?: string;
  host_key_fingerprint?: string;
  status?: string;
  reason?: string;
}

export function TerminalView({ grantId, targetName, expiresAt: initialExpiry, onBack, onLiveChange, onOpenPlayback }: TerminalViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const [sessionId, setSessionId] = useState('');
  const [expiresAt, setExpiresAt] = useState(initialExpiry ?? '');
  const [hostKey, setHostKey] = useState('');
  const [connState, setConnState] = useState<'connecting' | 'connected' | 'terminated' | 'error'>('connecting');
  const [statusMessage, setStatusMessage] = useState('Connecting...');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [fontSize, setFontSize] = useState(TERMINAL_DEFAULT_FONT_SIZE);
  const [fullscreen, setFullscreen] = useState(false);
  const [copiedSelection, setCopiedSelection] = useState(false);

  useEffect(() => {
    onLiveChange(connState === 'connected');
    return () => onLiveChange(false);
  }, [connState, onLiveChange]);

  const remaining = formatRemaining(expiresAt, nowMs);
  const expiringSoon = connState === 'connected' && isGrantExpiringSoon(expiresAt, nowMs, 120);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const syncTerminalSize = () => {
    const term = termRef.current;
    const fit = fitRef.current;
    const ws = wsRef.current;
    if (!term || !fit) return;
    fit.fit();
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  };

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.options.fontSize = fontSize;
    const id = window.requestAnimationFrame(() => {
      syncTerminalSize();
      term.focus();
    });
    return () => window.cancelAnimationFrame(id);
  }, [fontSize, fullscreen]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    let disposed = false;
    let started = false;
    let explained = false;

    const term = new XTerm({
      cursorBlink: true,
      fontFamily: TERMINAL_FONT,
      fontSize: 13.5,
      theme: TERMINAL_THEME,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(el);
    fitAddon.fit();

    termRef.current = term;
    fitRef.current = fitAddon;

    const cols = Math.max(80, term.cols || 120);
    const rows = Math.max(24, term.rows || 34);
    const wsUrl = buildSSHWebSocketURL(window.location, grantId, cols, rows);

    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    // Periodic WebSocket ping keeps reverse-proxy tunnels alive without resetting ISM-0428 SSH idle timer.
    const heartbeat = window.setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'ping' }));
      }
    }, TERMINAL_HEARTBEAT_MS);

    ws.onopen = () => {
      if (disposed) return;
      setStatusMessage('Signing in to the host...');
      term.focus();
    };

    ws.onmessage = (evt) => {
      if (disposed) return;
      try {
        const msg = JSON.parse(String(evt.data)) as ServerFrame;
        switch (msg.type) {
          case 'status':
            if (msg.message) {
              setStatusMessage(msg.message);
              term.writeln(`\x1b[36m[sliprail] ${msg.message}\x1b[0m`);
            }
            break;
          case 'session':
            started = true;
            setConnState('connected');
            if (msg.session_id) setSessionId(msg.session_id);
            if (msg.expires_at) setExpiresAt(msg.expires_at);
            if (msg.host_key_fingerprint) setHostKey(msg.host_key_fingerprint);
            term.clear();
            break;
          case 'output':
            if (msg.data) term.write(msg.data);
            break;
          case 'grant_extended':
            if (msg.expires_at) setExpiresAt(msg.expires_at);
            if (msg.message) {
              setStatusMessage(msg.message);
              term.writeln(`\r\n\x1b[1;36m[sliprail] ${msg.message}\x1b[0m`);
            }
            break;
          case 'terminated':
            explained = true;
            setConnState('terminated');
            setStatusMessage(endedBecause(msg.status, msg.reason));
            break;
          case 'error':
            explained = true;
            setConnState('error');
            setStatusMessage(msg.message ?? 'The connection failed.');
            break;
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => {
      if (disposed) return;
      if (explained) return;
      // The server says why it ends a session or refuses to start one. Without that, the connection itself was cut.
      setConnState('error');
      setStatusMessage(started ? 'The connection to Sliprail was lost, so the session has ended. Connect again from Requests.' : 'Sliprail did not answer. Check your network, and try again from Requests.');
    };

    const dataDisp = term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    });

    const handleResize = () => {
      fitAddon.fit();
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      }
    };
    window.addEventListener('resize', handleResize);

    return () => {
      disposed = true;
      window.clearInterval(heartbeat);
      window.removeEventListener('resize', handleResize);
      dataDisp.dispose();
      ws.close();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      wsRef.current = null;
    };
  }, [grantId]);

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
    term.focus();
  };

  const connected = connState === 'connected';
  return (
    <SessionFrame
      name={targetName}
      nameHint={hostKey ? `Host key ${hostKey}` : undefined}
      state={connected ? 'Recording' : connState === 'connecting' ? statusMessage : 'Ended'}
      recording={connected}
      timeLeft={connected ? remaining : undefined}
      endingSoon={expiringSoon}
      problem={connState === 'terminated' || connState === 'error' ? statusMessage : undefined}
      fullscreen={fullscreen}
      onFullscreen={() => setFullscreen((v) => !v)}
      tools={
        <>
          <TextSize onChange={(step) => setFontSize((s) => clampTerminalFontSize(s + step * 1.5))} />
          <button type="button" onClick={() => void handleCopySelection()} title="Copy the selected text" className={iconButton}>
            {copiedSelection ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            {copiedSelection ? 'Copied' : 'Copy'}
          </button>
        </>
      }
      action={
        connected ? (
          <button type="button" onClick={onBack} className="btn btn-sm btn-danger">
            End session
          </button>
        ) : (
          <span className="flex gap-2">
            <button type="button" onClick={onBack} className="btn btn-sm">
              Close
            </button>
            {sessionId && (
              <button type="button" onClick={() => onOpenPlayback(sessionId)} className="btn btn-sm btn-primary">
                <Play />
                Play recording
              </button>
            )}
          </span>
        )
      }
    >
      <div className={`xterm-wrapper bg-terminal ${fullscreen ? 'min-h-0 flex-1' : ''}`}>
        <div ref={containerRef} className={fullscreen ? 'h-full w-full' : 'h-[calc(100vh-13rem)] min-h-80 w-full'} />
      </div>
    </SessionFrame>
  );
}
