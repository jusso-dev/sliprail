import { describe, expect, it } from 'vitest';
import { encodeGuacInstruction as encode } from './guacamole';
import { framesUntil, parseGuacRecording, readGuacInstruction } from './guacRecording';

describe('readGuacInstruction', () => {
  it('reads one instruction after another', () => {
    const text = encode('size', 0, 1024, 768) + encode('log', 'a,b;c. ✓ 🙂', 'x') + encode('nop');
    const first = readGuacInstruction(text, 0);
    expect(first?.elements).toEqual(['size', '0', '1024', '768']);
    const second = readGuacInstruction(text, first!.next);
    expect(second?.elements).toEqual(['log', 'a,b;c. ✓ 🙂', 'x']);
    const third = readGuacInstruction(text, second!.next);
    expect(third?.elements).toEqual(['nop']);
    expect(readGuacInstruction(text, third!.next)).toBeNull();
  });

  it('stops at anything damaged or cut short', () => {
    for (const text of ['', '4.sync', '4.sync,9.12;', 'x.sync;', '-1.a;', '4.sync!', '99999999999.a;', '1.a,'.repeat(300)]) {
      expect(readGuacInstruction(text, 0)).toBeNull();
    }
  });
});

describe('parseGuacRecording', () => {
  const text = encode('size', 0, 10, 10) + encode('sync', 5000) + encode('rect', 0, 0, 0, 1, 1) + encode('sync', 6500) + encode('sync', 6400) + encode('sync', 9000);

  it('finds each frame and when it was drawn', () => {
    const { frames, duration } = parseGuacRecording(text + '5.blob,1.1,99.cut');
    expect(frames.map((f) => f.time)).toEqual([0, 1.5, 1.5, 4]); // never backwards
    expect(duration).toBe(4);
    expect(text.slice(frames[1].start, frames[1].end)).toBe(encode('rect', 0, 0, 0, 1, 1) + encode('sync', 6500));
    expect([-1, 0, 1.4, 1.5, 3, 4, 99].map((t) => framesUntil(frames, t))).toEqual([0, 1, 1, 3, 3, 4, 4]);
  });

  it('says so if nothing was drawn', () => {
    expect(() => parseGuacRecording('')).toThrow('no pictures');
  });

  it('reads a long recording quickly', () => {
    const frame = encode('img', 1, 14, 0, 'image/png', 0, 0) + encode('blob', 1, 'A'.repeat(8000)) + encode('end', 1);
    const long = Array.from({ length: 5000 }, (_, i) => frame + encode('sync', i * 40)).join('');
    const started = performance.now();
    expect(parseGuacRecording(long).frames).toHaveLength(5000);
    expect(performance.now() - started).toBeLessThan(3000);
  });
});
