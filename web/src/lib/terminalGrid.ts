import type { Terminal } from '@xterm/xterm';
import { TERMINAL_DEFAULT_FONT_SIZE } from './terminal';

/** The size of a terminal in characters. */
export interface Grid {
  cols: number;
  rows: number;
}

/** Reads the size in an asciicast resize event, such as "120x40". */
export function parseGrid(text: string): Grid | null {
  const found = /^(\d{1,4})x(\d{1,4})$/.exec(text.trim());
  if (!found) return null;
  const grid = { cols: Number(found[1]), rows: Number(found[2]) };
  return grid.cols >= 1 && grid.rows >= 1 && grid.cols <= 1000 && grid.rows <= 1000 ? grid : null;
}

const SMALLEST = 10;
const LARGEST = 16;

/**
 * The text size at which a grid fills the width, and also fits the height if one is given. It stays readable:
 * a very wide terminal scrolls instead. A character is as wide as `ratio` times the text size, and a line is
 * about 1.2 times as high.
 */
export function fontSizeFor(grid: Grid, width: number, height: number | null, ratio: number): number {
  const fits = Math.min(width / (grid.cols * ratio), height === null ? Infinity : height / (grid.rows * 1.2));
  if (!Number.isFinite(fits)) return TERMINAL_DEFAULT_FONT_SIZE;
  return Math.max(SMALLEST, Math.min(height === null ? LARGEST : 2 * LARGEST, Math.floor(fits * 4) / 4));
}

let measured = 0;
/** How wide a character is, compared with the text size, in the font that terminals use. */
function characterRatio(fontFamily: string): number {
  if (measured) return measured;
  const ctx = document.createElement('canvas').getContext('2d');
  if (!ctx) return 0.6;
  ctx.font = `100px ${fontFamily}`;
  measured = ctx.measureText('W').width / 100 || 0.6;
  return measured;
}

/**
 * Draws somebody else's terminal: it keeps their size in characters, and changes the size of the text to fit.
 * With its own size, long lines would wrap in other places, and programs such as vim would fall apart.
 */
export function showGrid(term: Terminal, box: HTMLElement, grid: Grid, zoom = 1, fitHeight = false): void {
  const padding = 20;
  const height = fitHeight ? box.clientHeight - padding : null;
  const size = fontSizeFor(grid, box.clientWidth - padding - 2, height, characterRatio(term.options.fontFamily ?? 'monospace')) * zoom;
  if (term.options.fontSize !== size) term.options.fontSize = size;
  if (term.cols !== grid.cols || term.rows !== grid.rows) term.resize(grid.cols, grid.rows);
}

/** Scrolls the box so that the line with the cursor can be seen, if the whole terminal does not fit. */
export function followCursor(term: Terminal, box: HTMLElement): void {
  if (box.scrollHeight <= box.clientHeight + 1) return;
  const line = (box.scrollHeight - 20) / term.rows;
  const top = 10 + term.buffer.active.cursorY * line;
  if (top + 2 * line > box.scrollTop + box.clientHeight) box.scrollTop = top + 2 * line - box.clientHeight;
  else if (top < box.scrollTop) box.scrollTop = top - line;
}

/**
 * Calls draw when the size of the box changes, until the returned function is called. It waits for the next frame, because draw can change
 * the size of the box again, and browsers report that as an error when it happens at once.
 */
export function watchSize(box: HTMLElement, draw: () => void): () => void {
  let frame = 0;
  const watcher = new ResizeObserver(() => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(draw);
  });
  watcher.observe(box);
  return () => {
    watcher.disconnect();
    cancelAnimationFrame(frame);
  };
}
