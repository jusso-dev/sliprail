// Pure TypeScript Apache Guacamole wire-protocol encoder, streaming parser,
// and DOM-to-X11 input translator used by Sliprail's browser RDP console.

/**
 * Encodes a Guacamole protocol instruction using Unicode code-point lengths:
 * `<len>.<elem>,<len>.<elem>;`
 */
export function encodeGuacInstruction(...elements: (string | number)[]): string {
  return (
    elements
      .map((el) => {
        const s = String(el);
        const codePoints = Array.from(s).length;
        return `${codePoints}.${s}`;
      })
      .join(',') + ';'
  );
}

const MAX_GUAC_BUFFER_CHARS = 4 * 1024 * 1024;
const MAX_GUAC_ELEMENTS = 256;
const SAFE_GUAC_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp']);

export const RDP_HEARTBEAT_MS = 25_000;

/**
 * Strictly allowlists safe raster image MIME types for Guacamole `img` data URIs,
 * rejecting active formats such as `image/svg+xml`.
 */
export function isSafeGuacImageMime(mime: string | undefined): boolean {
  if (!mime) return false;
  return SAFE_GUAC_IMAGE_MIMES.has(mime.trim().toLowerCase());
}

/**
 * Builds the same-origin WebSocket URL for Sliprail's guacd HTML5 RDP bridge.
 */
export function buildRDPWebSocketURL(
  loc: Pick<Location, 'protocol' | 'host'>,
  grantId: string,
  width = 1280,
  height = 800,
  dpi = 96
): string {
  const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${loc.host}/api/v1/sessions/connect/rdp?grant_id=${encodeURIComponent(
    grantId
  )}&width=${Math.round(width)}&height=${Math.round(height)}&dpi=${Math.round(dpi)}`;
}

/**
 * Stateful streaming parser for Guacamole protocol frames arriving over WebSocket.
 * Handles partial chunks, multiple instructions per message, and multi-byte UTF-8 runes.
 */
export class GuacParser {
  private buffer = '';

  feed(chunk: string): string[][] {
    if (chunk) {
      this.buffer += chunk;
    }
    if (this.buffer.length > MAX_GUAC_BUFFER_CHARS) {
      // Drop corrupt/unterminated frames to protect browser tab memory.
      this.buffer = '';
      return [];
    }
    const instructions: string[][] = [];
    const chars = Array.from(this.buffer);
    let pos = 0;

    while (pos < chars.length) {
      const startPos = pos;
      const elements: string[] = [];
      let complete = false;

      while (pos < chars.length) {
        let dotIdx = -1;
        for (let i = pos; i < chars.length; i++) {
          if (chars[i] === '.') {
            dotIdx = i;
            break;
          }
        }
        if (dotIdx === -1) {
          pos = startPos;
          break;
        }
        const lenStr = chars.slice(pos, dotIdx).join('');
        const elemLen = /^\d{1,7}$/.test(lenStr) ? Number.parseInt(lenStr, 10) : -1;
        if (!Number.isFinite(elemLen) || elemLen < 0) {
          // Skip malformed prefix up to next ';' to resynchronise safely.
          const semi = chars.indexOf(';', pos);
          if (semi === -1) {
            this.buffer = '';
            return instructions;
          }
          pos = semi + 1;
          break;
        }

        const elemStart = dotIdx + 1;
        const elemEnd = elemStart + elemLen;
        if (elemEnd >= chars.length) {
          // Need element data + delimiter (',' or ';').
          pos = startPos;
          break;
        }

        const elem = chars.slice(elemStart, elemEnd).join('');
        const delim = chars[elemEnd];
        elements.push(elem);
        pos = elemEnd + 1;

        if (elements.length > MAX_GUAC_ELEMENTS) {
          const semi = delim === ';' ? elemEnd : chars.indexOf(';', pos);
          if (semi === -1) {
            this.buffer = '';
            return instructions;
          }
          pos = semi + 1;
          break;
        }

        if (delim === ';') {
          instructions.push(elements);
          complete = true;
          break;
        }
        if (delim !== ',') {
          // Unexpected delimiter; drop until next ';'.
          const semi = chars.indexOf(';', pos);
          if (semi === -1) {
            this.buffer = '';
            return instructions;
          }
          pos = semi + 1;
          break;
        }
      }

      if (!complete && pos === startPos) {
        break;
      }
    }

    this.buffer = chars.slice(pos).join('');
    return instructions;
  }

  pendingLength(): number {
    return this.buffer.length;
  }
}

const NAMED_KEYSYMS: Record<string, number> = {
  Backspace: 0xff08,
  Tab: 0xff09,
  Enter: 0xff0d,
  Pause: 0xff13,
  ScrollLock: 0xff14,
  Escape: 0xff1b,
  Home: 0xff50,
  ArrowLeft: 0xff51,
  ArrowUp: 0xff52,
  ArrowRight: 0xff53,
  ArrowDown: 0xff54,
  PageUp: 0xff55,
  PageDown: 0xff56,
  End: 0xff57,
  Insert: 0xff63,
  Delete: 0xffff,
  F1: 0xffbe,
  F2: 0xffbf,
  F3: 0xffc0,
  F4: 0xffc1,
  F5: 0xffc2,
  F6: 0xffc3,
  F7: 0xffc4,
  F8: 0xffc5,
  F9: 0xffc6,
  F10: 0xffc7,
  F11: 0xffc8,
  F12: 0xffc9,
  Shift: 0xffe1,
  Control: 0xffe3,
  CapsLock: 0xffe5,
  Meta: 0xffe7,
  Alt: 0xffe9,
};

/**
 * Translates a browser DOM `KeyboardEvent.key` string into the X11 keysym
 * expected by Apache Guacamole's `key` instruction.
 */
export function domKeyToX11Keysym(key: string): number | null {
  if (!key) return null;
  if (key in NAMED_KEYSYMS) {
    return NAMED_KEYSYMS[key];
  }
  const chars = Array.from(key);
  if (chars.length === 1) {
    const cp = chars[0].codePointAt(0);
    if (cp === undefined) return null;
    if (cp >= 0x0020 && cp <= 0x00ff) {
      return cp;
    }
    return 0x01000000 | cp;
  }
  return null;
}

/**
 * Converts DOM `MouseEvent.buttons` bitmask (1=left, 2=right, 4=middle)
 * into Guacamole's mouse button bitmask (1=left, 2=middle, 4=right).
 */
export function domMouseButtonsToGuacMask(domButtons: number): number {
  let mask = 0;
  if (domButtons & 1) mask |= 1; // left
  if (domButtons & 4) mask |= 2; // middle
  if (domButtons & 2) mask |= 4; // right
  return mask;
}
