// Reads the recordings that guacd makes of remote desktops. A recording holds the same instructions that a browser
// gets, one after another. Each "sync" ends a frame and says when it was drawn.

export interface GuacFrame {
  /** Seconds since the first frame. */
  time: number;
  /** Where the frame's instructions start and end in the text. */
  start: number;
  end: number;
}

export interface GuacRecording {
  text: string;
  frames: GuacFrame[];
  /** Seconds. */
  duration: number;
}

const MAX_ELEMENTS = 256;

/**
 * Reads one instruction, such as "4.sync,4.1000;". Each element starts with its length in characters. Returns null
 * at the end, or if the rest is damaged or cut short.
 */
export function readGuacInstruction(text: string, at: number): { elements: string[]; next: number } | null {
  const elements: string[] = [];
  let pos = at;
  while (elements.length < MAX_ELEMENTS) {
    const dot = text.indexOf('.', pos);
    if (dot < 0 || dot === pos || dot - pos > 9) return null;
    const length = Number(text.slice(pos, dot));
    if (!Number.isInteger(length) || length < 0) return null;
    const start = dot + 1;
    let end = start + length;
    // Characters such as emoji take two places in a JavaScript string. Only short elements can have them.
    if (length <= 8192) {
      for (let i = start; i < end && i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code >= 0xd800 && code < 0xdc00) {
          end++;
          i++;
        }
      }
    }
    const after = text[end];
    if (after !== ',' && after !== ';') return null;
    elements.push(text.slice(start, end));
    pos = end + 1;
    if (after === ';') return { elements, next: pos };
  }
  return null;
}

/** Finds the frames of a recording. A recording that was cut short is read up to its last whole frame. */
export function parseGuacRecording(text: string): GuacRecording {
  const frames: GuacFrame[] = [];
  let start = 0;
  let first = Number.NaN;
  for (let next = readGuacInstruction(text, 0); next; next = readGuacInstruction(text, next.next)) {
    if (next.elements[0] !== 'sync') continue;
    const stamp = Number(next.elements[1]);
    if (!Number.isFinite(stamp)) continue;
    if (Number.isNaN(first)) first = stamp;
    const last = frames.length > 0 ? frames[frames.length - 1].time : 0;
    frames.push({ time: Math.max(last, (stamp - first) / 1000), start, end: next.next });
    start = next.next;
  }
  if (frames.length === 0) {
    throw new Error('This recording has no pictures in it. The desktop may not have opened.');
  }
  return { text, frames, duration: frames[frames.length - 1].time };
}

/** Returns the number of frames that have been drawn by a given time. */
export function framesUntil(frames: GuacFrame[], time: number): number {
  let low = 0;
  let high = frames.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (frames[middle].time <= time) low = middle + 1;
    else high = middle;
  }
  return low;
}
