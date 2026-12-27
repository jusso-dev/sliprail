import { describe, expect, it } from 'vitest';
import { GuacDisplay } from './guacDisplay';

/** A canvas that notes what is drawn on it. */
function fakeCanvas(name: string, log: string[]): HTMLCanvasElement {
  const ctx = new Proxy({} as Record<string, unknown>, {
    get: (state, key: string) =>
      key in state
        ? state[key]
        : (...args: unknown[]) => {
            if (key === 'drawImage') log.push(`${name} < ${(args[0] as { name: string }).name} at ${args.slice(1).join(',')}`);
            if (key === 'fillRect') log.push(`${name} fill ${state.fillStyle as string} ${args.join(',')} ${(state.globalCompositeOperation as string | undefined) ?? ''}`.trim());
          },
    set: (state, key: string, value) => {
      state[key] = value;
      return true;
    },
  });
  return { name, width: 0, height: 0, getContext: () => ctx } as unknown as HTMLCanvasElement;
}

function setUp(decode?: (mime: string, chunks: string[]) => Promise<never>) {
  const log: string[] = [];
  let count = 0;
  const output = fakeCanvas('output', log);
  const display = new GuacDisplay(output, {
    showPointer: true,
    createCanvas: () => fakeCanvas(`c${++count}`, log),
    decode: decode ?? (async (_mime, chunks) => ({ name: chunks.join('+'), width: 20, height: 10 }) as never),
  });
  return { log, output, display };
}

describe('GuacDisplay', () => {
  it('draws in order, even while a picture is being decoded', async () => {
    const { log, output, display } = setUp();
    for (const instruction of [
      ['size', '0', '100', '50'],
      ['img', '1', '14', '0', 'image/png', '5', '6'],
      ['blob', '1', 'one'],
      ['blob', '1', 'two'],
      ['end', '1'],
      ['rect', '0', '1', '2', '3', '4'],
      ['cfill', '12', '0', '255', '0', '10', '255'],
      ['sync', '1'],
    ]) {
      display.handle(instruction);
    }
    expect(log).toEqual([]); // the picture is not ready yet
    await display.idle();
    expect(log).toEqual(['c1 < one+two at 5,6', 'c1 fill rgba(255,0,10,1) 1,2,3,4 copy', 'output fill #000 0,0,100,50', 'output < c1 at 0,0', expect.any(String)].slice(0, 4));
    expect([output.width, output.height]).toEqual([100, 50]);
  });

  it('keeps parts of the screen in buffers, and shows layers and the pointer on top', async () => {
    const { log, display } = setUp();
    for (const instruction of [
      ['size', '0', '100', '50'],
      ['rect', '-1', '0', '0', '8', '8'],
      ['cfill', '14', '-1', '1', '2', '3', '255'],
      ['copy', '-1', '0', '0', '8', '8', '14', '0', '30', '20'],
      ['size', '2', '10', '10'],
      ['move', '2', '0', '7', '9', '1'],
      ['cursor', '1', '2', '-1', '0', '0', '8', '8'],
      ['mouse', '40', '30'],
    ]) {
      display.handle(instruction);
    }
    await display.idle();
    log.length = 0;
    display.handle(['sync', '1']);
    expect(log).toEqual(['output fill #000 0,0,100,50', 'output < c1 at 0,0', 'output < c3 at 7,9', 'output < c4 at 39,28']);
  });

  it('carries on after a picture or an instruction that it cannot use', async () => {
    const { log, display } = setUp(async () => Promise.reject(new Error('damaged')));
    for (const instruction of [
      ['size', '0', '100', '50'],
      ['img', '1', '14', '0', 'image/svg+xml', '0', '0'], // could hold a script
      ['blob', '1', 'x'],
      ['end', '1'],
      ['img', '2', '14', '0', 'image/png', '0', '0'],
      ['blob', '2', 'x'],
      ['end', '2'],
      ['copy', '-9', '0', '0', '8', '8', '14', '0', '0', '0'],
      ['unknown'],
      ['sync', '1'],
    ]) {
      display.handle(instruction);
    }
    await display.idle();
    expect(log).toEqual(['output fill #000 0,0,100,50', 'output < c1 at 0,0']);
  });

  it('starts again from nothing', async () => {
    const { log, display } = setUp();
    display.handle(['size', '0', '100', '50']);
    display.handle(['img', '1', '14', '0', 'image/png', '0', '0']);
    display.handle(['blob', '1', 'old']);
    display.handle(['end', '1']);
    display.reset();
    await display.idle();
    await new Promise((resolve) => setTimeout(resolve, 0));
    display.handle(['sync', '1']);
    expect(log).toEqual([]);
  });
});
