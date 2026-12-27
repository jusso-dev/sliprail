import { isSafeGuacImageMime } from './guacamole';

// Draws the instructions that guacd sends for a remote desktop. Layer 0 is the desktop, layers above it are shown on
// top, and negative ones are buffers that are never shown, for example to keep a part of the screen for later.

type Picture = CanvasImageSource & { width: number; height: number; close?: () => void };

interface Layer {
  canvas: HTMLCanvasElement;
  ctx: CanvasRenderingContext2D;
  parent: number;
  x: number;
  y: number;
  z: number;
  opacity: number;
  path: [number, number, number, number][];
}

export interface GuacDisplayOptions {
  /** Draw the pointer into the picture. A recording needs it, but a live desktop has the browser's own. */
  showPointer?: boolean;
  /** Called when the desktop changes the shape of the pointer. */
  onPointer?: (picture: HTMLCanvasElement, x: number, y: number) => void;
  createCanvas?: () => HTMLCanvasElement;
  decode?: (mime: string, chunks: string[]) => Promise<Picture>;
}

/** How a drawing is combined with what is already there, by the numbers that the protocol uses. */
const OPERATIONS: Record<number, GlobalCompositeOperation> = {
  0x1: 'destination-in',
  0x2: 'destination-out',
  0x4: 'source-in',
  0x6: 'source-atop',
  0x8: 'source-out',
  0x9: 'destination-atop',
  0xa: 'xor',
  0xb: 'destination-over',
  0xc: 'copy',
  0xe: 'source-over',
  0xf: 'lighter',
};

const MAX_SIDE = 8192;
const MAX_LAYERS = 512;
const MAX_CHUNKS = 4096;
const MAX_RECTANGLES = 1024;

/** One instruction that cannot be drawn must not stop the rest of the desktop. */
function attempt(draw: () => void) {
  try {
    draw();
  } catch {
    // The next full picture puts it right.
  }
}

async function decodePicture(mime: string, chunks: string[]): Promise<Picture> {
  const parts = chunks.map((chunk) => Uint8Array.from(atob(chunk), (c) => c.charCodeAt(0)));
  return createImageBitmap(new Blob(parts, { type: mime }));
}

export class GuacDisplay {
  private layers = new Map<number, Layer>();
  private streams = new Map<string, { op: string; layer: number; mime: string; x: number; y: number; chunks: string[] }>();
  private queue: { draw: (picture?: Picture) => void; picture?: Promise<Picture | undefined> }[] = [];
  private waiting = false;
  private idlers: (() => void)[] = [];
  private pointer: { canvas: HTMLCanvasElement; hotX: number; hotY: number } | null = null;
  private pointerAt: [number, number] | null = null;
  private generation = 0;

  constructor(
    private readonly output: HTMLCanvasElement,
    private readonly options: GuacDisplayOptions = {},
  ) {}

  /** Forgets everything, to draw a recording from its start again. */
  reset() {
    this.generation++;
    this.layers.clear();
    this.streams.clear();
    this.queue = [];
    this.waiting = false;
    this.pointer = null;
    this.pointerAt = null;
    this.idlers.splice(0).forEach((done) => done());
  }

  /** Resolves once everything so far has been drawn. */
  idle(): Promise<void> {
    if (this.queue.length === 0) return Promise.resolve();
    return new Promise((resolve) => this.idlers.push(resolve));
  }

  /** Draws one instruction. Pictures take a moment to decode, and later instructions wait for them. */
  handle(instruction: string[]) {
    const [op, ...args] = instruction;
    const n = args.map(Number);
    switch (op) {
      case 'size':
        this.enqueue(() => this.resize(this.layer(n[0]), n[1], n[2]));
        break;
      case 'img':
        if (isSafeGuacImageMime(args[3]) && this.streams.size < MAX_LAYERS) {
          this.streams.set(args[0], { op: args[1], layer: n[2], mime: args[3].trim().toLowerCase(), x: n[4], y: n[5], chunks: [] });
        }
        break;
      case 'blob': {
        const stream = this.streams.get(args[0]);
        if (stream && stream.chunks.length < MAX_CHUNKS) stream.chunks.push(args[1] ?? '');
        break;
      }
      case 'end': {
        const stream = this.streams.get(args[0]);
        this.streams.delete(args[0]);
        if (!stream || stream.chunks.length === 0) break;
        const picture = (this.options.decode ?? decodePicture)(stream.mime, stream.chunks).catch(() => undefined);
        this.enqueue((image) => {
          if (!image) return;
          this.draw(this.layer(stream.layer), Number(stream.op), stream.x, stream.y, image.width, image.height, (ctx) => ctx.drawImage(image, stream.x, stream.y));
          image.close?.();
        }, picture);
        break;
      }
      case 'copy':
        this.enqueue(() => this.copy(n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8]));
        break;
      case 'transfer': // the functions other than a plain copy are hardly used
        this.enqueue(() => this.copy(n[0], n[1], n[2], n[3], n[4], n[5] === 0x3 ? 0xc : 0xe, n[6], n[7], n[8]));
        break;
      case 'rect':
        this.enqueue(() => {
          const { path } = this.layer(n[0]);
          if (path.length < MAX_RECTANGLES) path.push([n[1], n[2], n[3], n[4]]);
        });
        break;
      case 'cfill':
        this.enqueue(() => this.fill(n[0], this.layer(n[1]), `rgba(${n[2] | 0},${n[3] | 0},${n[4] | 0},${(n[5] | 0) / 255})`));
        break;
      case 'move':
        this.enqueue(() => Object.assign(this.layer(n[0]), { parent: n[1], x: n[2], y: n[3], z: n[4] }));
        break;
      case 'shade':
        this.enqueue(() => (this.layer(n[0]).opacity = Math.min(1, Math.max(0, n[1] / 255))));
        break;
      case 'dispose':
        this.enqueue(() => this.layers.delete(n[0]));
        break;
      case 'cursor':
        this.enqueue(() => this.setPointer(n[0], n[1], n[2], n[3], n[4], n[5], n[6]));
        break;
      case 'mouse':
        this.enqueue(() => (this.pointerAt = [n[0], n[1]]));
        break;
      case 'sync':
        this.enqueue(() => this.show());
        break;
    }
  }

  private enqueue(draw: (picture?: Picture) => void, picture?: Promise<Picture | undefined>) {
    this.queue.push({ draw, picture });
    this.drain();
  }

  private drain() {
    while (!this.waiting && this.queue.length > 0) {
      const { draw, picture } = this.queue[0];
      if (picture) {
        const generation = this.generation;
        this.waiting = true;
        void picture.then((image) => {
          if (generation !== this.generation) {
            image?.close?.();
            return;
          }
          this.waiting = false;
          this.queue.shift();
          attempt(() => draw(image));
          this.drain();
        });
        return;
      }
      this.queue.shift();
      attempt(draw);
    }
    if (this.queue.length === 0) this.idlers.splice(0).forEach((done) => done());
  }

  private newCanvas(): HTMLCanvasElement {
    const canvas = this.options.createCanvas?.() ?? document.createElement('canvas');
    canvas.width = 0;
    canvas.height = 0;
    return canvas;
  }

  private layer(index: number): Layer {
    const known = this.layers.get(index);
    if (known) return known;
    if (this.layers.size >= MAX_LAYERS) throw new Error('The desktop uses too many layers.');
    const canvas = this.newCanvas();
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('This browser cannot draw the desktop.');
    const layer: Layer = { canvas, ctx, parent: 0, x: 0, y: 0, z: 0, opacity: 1, path: [] };
    this.layers.set(index, layer);
    return layer;
  }

  /** Changes the size of a layer and keeps what is on it. */
  private resize(layer: Layer, width: number, height: number) {
    const [w, h] = [Math.min(MAX_SIDE, Math.max(0, width | 0)), Math.min(MAX_SIDE, Math.max(0, height | 0))];
    if (layer.canvas.width === w && layer.canvas.height === h) return;
    const { canvas } = layer;
    let old: HTMLCanvasElement | null = null;
    if (canvas.width > 0 && canvas.height > 0) {
      old = this.newCanvas();
      old.width = canvas.width;
      old.height = canvas.height;
      old.getContext('2d')?.drawImage(canvas, 0, 0);
    }
    canvas.width = w;
    canvas.height = h;
    if (old && w > 0 && h > 0) layer.ctx.drawImage(old, 0, 0);
  }

  /** Makes room first, because buffers have no size of their own. */
  private draw(layer: Layer, operation: number, x: number, y: number, width: number, height: number, paint: (ctx: CanvasRenderingContext2D) => void) {
    if (!(width > 0 && height > 0)) return;
    if (layer !== this.layers.get(0) || layer.canvas.width === 0) {
      this.resize(layer, Math.max(layer.canvas.width, x + width), Math.max(layer.canvas.height, y + height));
    }
    const { ctx } = layer;
    ctx.save();
    // Some operations also change what is outside the drawing, so keep them to its own rectangle.
    ctx.beginPath();
    ctx.rect(x, y, width, height);
    ctx.clip();
    ctx.globalCompositeOperation = OPERATIONS[operation] ?? 'source-over';
    paint(ctx);
    ctx.restore();
  }

  private copy(from: number, sx: number, sy: number, width: number, height: number, operation: number, to: number, x: number, y: number) {
    const source = this.layer(from).canvas;
    const w = Math.min(width, source.width - sx);
    const h = Math.min(height, source.height - sy);
    if (!(w > 0 && h > 0)) return;
    this.draw(this.layer(to), operation, x, y, w, h, (ctx) => ctx.drawImage(source, sx, sy, w, h, x, y, w, h));
  }

  private fill(operation: number, layer: Layer, colour: string) {
    for (const [x, y, width, height] of layer.path) {
      this.draw(layer, operation, x, y, width, height, (ctx) => {
        ctx.fillStyle = colour;
        ctx.fillRect(x, y, width, height);
      });
    }
    layer.path = [];
  }

  private setPointer(hotX: number, hotY: number, from: number, sx: number, sy: number, width: number, height: number) {
    const canvas = this.newCanvas();
    canvas.width = Math.min(256, Math.max(0, width | 0));
    canvas.height = Math.min(256, Math.max(0, height | 0));
    const source = this.layer(from).canvas;
    if (canvas.width > 0 && canvas.height > 0 && source.width > 0 && source.height > 0) {
      canvas.getContext('2d')?.drawImage(source, sx, sy, canvas.width, canvas.height, 0, 0, canvas.width, canvas.height);
    }
    this.pointer = { canvas, hotX, hotY };
    this.options.onPointer?.(canvas, hotX, hotY);
  }

  /** Puts the layers together, once a frame is complete. */
  private show() {
    const desktop = this.layers.get(0);
    if (!desktop || desktop.canvas.width === 0 || desktop.canvas.height === 0) return;
    const { output } = this;
    if (output.width !== desktop.canvas.width || output.height !== desktop.canvas.height) {
      output.width = desktop.canvas.width;
      output.height = desktop.canvas.height;
    }
    const ctx = output.getContext('2d');
    if (!ctx) return;
    ctx.globalAlpha = 1;
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, output.width, output.height);
    ctx.drawImage(desktop.canvas, 0, 0);
    const above = [...this.layers].filter(([index, l]) => index > 0 && l.canvas.width > 0 && l.canvas.height > 0).sort((a, b) => a[1].z - b[1].z);
    for (const [, layer] of above) {
      let [x, y, opacity] = [layer.x, layer.y, layer.opacity];
      for (let up = layer.parent, depth = 0; up > 0 && depth < 16; depth++) {
        const parent = this.layers.get(up);
        if (!parent) break;
        [x, y, opacity, up] = [x + parent.x, y + parent.y, opacity * parent.opacity, parent.parent];
      }
      ctx.globalAlpha = opacity;
      ctx.drawImage(layer.canvas, x, y);
    }
    ctx.globalAlpha = 1;
    if (this.options.showPointer && this.pointerAt) this.drawPointer(ctx, ...this.pointerAt);
  }

  private drawPointer(ctx: CanvasRenderingContext2D, x: number, y: number) {
    if (this.pointer && this.pointer.canvas.width > 0 && this.pointer.canvas.height > 0) {
      ctx.drawImage(this.pointer.canvas, x - this.pointer.hotX, y - this.pointer.hotY);
      return;
    }
    ctx.beginPath(); // a plain arrow, until the desktop says what its pointer looks like
    for (const [dx, dy] of [[0, 0], [0, 16], [4, 12], [7, 18], [10, 17], [7, 11], [12, 11]]) ctx.lineTo(x + dx, y + dy);
    ctx.closePath();
    ctx.fillStyle = '#fff';
    ctx.strokeStyle = '#000';
    ctx.fill();
    ctx.stroke();
  }
}
