import { useEffect, useRef, useState } from 'react';
import { formatRemaining } from '../lib/asciicast';
import {
  GuacParser,
  RDP_HEARTBEAT_MS,
  buildRDPWebSocketURL,
  domKeyToX11Keysym,
  domMouseButtonsToGuacMask,
  encodeGuacInstruction,
} from '../lib/guacamole';
import { GuacDisplay } from '../lib/guacDisplay';
import { isGrantExpiringSoon } from '../lib/terminal';
import { SessionFrame, iconButton } from './SessionFrame';

interface RDPConsoleViewProps {
  grantId: string;
  targetName: string;
  eamTier: 0 | 1 | 2;
  expiresAt?: string;
  onBack: () => void;
  /** Reports whether leaving this screen would cut off a connected session. */
  onLiveChange: (live: boolean) => void;
}

export function RDPConsoleView({ grantId, targetName, eamTier, expiresAt, onBack, onLiveChange }: RDPConsoleViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const [status, setStatus] = useState<'connecting' | 'connected' | 'terminated' | 'disconnected'>('connecting');
  const [statusNote, setStatusNote] = useState('Connecting...');
  const [liveExpiresAt, setLiveExpiresAt] = useState(expiresAt ?? '');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    onLiveChange(status === 'connected');
    return () => onLiveChange(false);
  }, [status, onLiveChange]);

  useEffect(() => {
    setLiveExpiresAt(expiresAt ?? '');
  }, [expiresAt]);

  useEffect(() => {
    const onFsChange = () => setIsFullscreen(document.fullscreenElement === containerRef.current);
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let disposed = false;
    let endedWithReason = false;
    let over = false; // the note says why
    const wsURL = buildRDPWebSocketURL(window.location, grantId, 1280, 800, 96);

    const parser = new GuacParser();
    const screen = canvasRef.current;
    const display =
      screen &&
      new GuacDisplay(screen, {
        onPointer: (picture, x, y) => {
          screen.style.cursor = picture.width > 0 && picture.height > 0 ? `url(${picture.toDataURL()}) ${x} ${y}, default` : 'none';
        },
      });

    const ws = new WebSocket(wsURL, ['guacamole']);
    wsRef.current = ws;

    const sendGuac = (...elements: (string | number)[]) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(encodeGuacInstruction(...elements));
      }
    };

    const heartbeatTimer = window.setInterval(() => {
      sendGuac('nop');
    }, RDP_HEARTBEAT_MS);

    ws.onopen = () => {
      if (disposed) return;
      setStatusNote('Starting the desktop...');
      canvasRef.current?.focus();
    };

    ws.onmessage = (ev) => {
      if (disposed || typeof ev.data !== 'string') return;
      const instructions = parser.feed(ev.data);
      for (const instr of instructions) {
        const op = instr[0];
        switch (op) {
          case 'sync': {
            display?.handle(instr);
            // The answer tells guacd how fast this browser draws, so that it does not send more than fits.
            void (display?.idle() ?? Promise.resolve()).then(() => instr[1] && sendGuac('sync', instr[1]));
            break;
          }
          case 'nop': {
            sendGuac('nop');
            break;
          }
          case 'sliprail_session': {
            // The server sends this once the session is being recorded.
            setStatus('connected');
            if (instr[2]) {
              setLiveExpiresAt(instr[2]);
            }
            break;
          }
          case 'sliprail_extended': {
            if (instr[1]) {
              setLiveExpiresAt(instr[1]);
            }
            break;
          }
          case 'error': {
            endedWithReason = over = true;
            setStatus('terminated');
            setStatusNote(instr[1] || 'Sliprail ended the session.');
            break;
          }
          case 'disconnect': {
            over = true;
            setStatus((prev) => (prev === 'terminated' ? 'terminated' : 'disconnected'));
            if (!endedWithReason) setStatusNote('The session has ended.');
            break;
          }
          default:
            display?.handle(instr);
        }
      }
    };

    ws.onerror = () => {
      if (disposed) return;
      over = true;
      setStatus('disconnected');
      setStatusNote('Sliprail did not answer. Check your network, and try again from Requests.');
    };

    ws.onclose = () => {
      if (disposed) return;
      // Without a reason from the server, the last note would still say that the desktop starts.
      if (!over) setStatusNote('The connection to Sliprail was lost. Open the desktop again from Requests.');
      setStatus((prev) => (prev === 'terminated' ? 'terminated' : 'disconnected'));
    };

    return () => {
      disposed = true;
      window.clearInterval(heartbeatTimer);
      try {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(encodeGuacInstruction('disconnect'));
        }
        ws.close();
      } catch {
        // ignore close errors during unmount
      }
      wsRef.current = null;
      display?.reset();
    };
  }, [grantId]);

  const sendMouse = (e: React.MouseEvent<HTMLCanvasElement>, wheelDelta?: number) => {
    const ws = wsRef.current;
    const canvas = canvasRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !canvas) return;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / Math.max(1, rect.width);
    const scaleY = canvas.height / Math.max(1, rect.height);
    const x = Math.max(0, Math.min(canvas.width, Math.round((e.clientX - rect.left) * scaleX)));
    const y = Math.max(0, Math.min(canvas.height, Math.round((e.clientY - rect.top) * scaleY)));
    let mask = domMouseButtonsToGuacMask(e.buttons);
    if (wheelDelta !== undefined) {
      if (wheelDelta < 0) mask |= 8; // Guacamole scroll up
      if (wheelDelta > 0) mask |= 16; // Guacamole scroll down
    }
    ws.send(encodeGuacInstruction('mouse', x, y, mask));
  };

  const handleKey = (e: React.KeyboardEvent<HTMLCanvasElement>, pressed: 0 | 1) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const keysym = domKeyToX11Keysym(e.key);
    if (keysym === null) return;
    e.preventDefault();
    ws.send(encodeGuacInstruction('key', keysym, pressed));
  };

  const sendCtrlAltDel = () => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const keys = [0xffe3, 0xffe9, 0xffff]; // Ctrl, Alt, Delete
    for (const k of keys) ws.send(encodeGuacInstruction('key', k, 1));
    for (const k of [...keys].reverse()) ws.send(encodeGuacInstruction('key', k, 0));
    canvasRef.current?.focus();
  };

  const toggleFullscreen = async () => {
    try {
      if (document.fullscreenElement === containerRef.current) {
        await document.exitFullscreen();
      } else if (containerRef.current?.requestFullscreen) {
        await containerRef.current.requestFullscreen();
      }
    } catch {
      // ignore browser fullscreen rejection
    }
  };

  const connected = status === 'connected';

  return (
    <SessionFrame
      frameRef={containerRef}
      native
      name={targetName}
      state={connected ? 'Recording' : status === 'connecting' ? statusNote : 'Ended'}
      recording={connected}
      timeLeft={connected && liveExpiresAt ? formatRemaining(liveExpiresAt, nowMs) : undefined}
      endingSoon={connected && isGrantExpiringSoon(liveExpiresAt, nowMs)}
      problem={status === 'terminated' || status === 'disconnected' ? statusNote : undefined}
      fullscreen={isFullscreen}
      onFullscreen={() => void toggleFullscreen()}
      tools={
        <>
          {eamTier === 0 && <span className="px-2 text-xs text-slate-600">Copy and paste are off on Tier 0</span>}
          <button type="button" disabled={!connected} onClick={sendCtrlAltDel} className={iconButton}>
            Send Ctrl+Alt+Del
          </button>
        </>
      }
      action={
        <button type="button" onClick={onBack} className={connected ? 'btn btn-sm btn-danger' : 'btn btn-sm'}>
          {connected ? 'End session' : 'Close'}
        </button>
      }
    >
      <div className={`flex items-center justify-center bg-slate-950 ${isFullscreen ? 'min-h-0 flex-1' : ''}`}>
        <canvas
          ref={canvasRef}
          width={1280}
          height={800}
          tabIndex={0}
          aria-label={`Remote desktop of ${targetName}`}
          onMouseMove={(e) => sendMouse(e)}
          onMouseDown={(e) => {
            canvasRef.current?.focus();
            sendMouse(e);
          }}
          onMouseUp={(e) => sendMouse(e)}
          onWheel={(e) => {
            e.preventDefault();
            sendMouse(e, e.deltaY);
          }}
          onContextMenu={(e) => e.preventDefault()}
          onKeyDown={(e) => handleKey(e, 1)}
          onKeyUp={(e) => handleKey(e, 0)}
          className={`block bg-black ${isFullscreen ? 'max-h-full max-w-full' : 'h-auto w-full max-w-[1280px]'}`}
        />
      </div>
    </SessionFrame>
  );
}
