import { describe, expect, it } from 'vitest';
import {
  GuacParser,
  buildRDPWebSocketURL,
  domKeyToX11Keysym,
  domMouseButtonsToGuacMask,
  encodeGuacInstruction,
  isSafeGuacImageMime,
} from './guacamole';

describe('guacamole wire protocol helpers', () => {
  it('encodes ASCII and multi-byte UTF-8 instructions using code-point lengths', () => {
    expect(encodeGuacInstruction('sync', 1735100000)).toBe('4.sync,10.1735100000;');
    expect(encodeGuacInstruction('key', 65, 1)).toBe('3.key,2.65,1.1;');
    // Multi-byte UTF-8 rune: Sydney check mark counts as 1 code point, not 3 UTF-8 bytes
    expect(encodeGuacInstruction('error', 'OK ✓', '519')).toBe('5.error,4.OK ✓,3.519;');
  });

  it('parses multi-instruction and chunked streaming frames accurately', () => {
    const parser = new GuacParser();
    const batch1 = parser.feed('4.size,1.0,4.1280,3.800;4.rect,1.0,1.0,1.0,2.50,2.50;5.er');
    expect(batch1).toEqual([
      ['size', '0', '1280', '800'],
      ['rect', '0', '0', '0', '50', '50'],
    ]);
    expect(parser.pendingLength()).toBeGreaterThan(0);

    const batch2 = parser.feed('ror,14.Session killed,3.519;10.disconnect;');
    expect(batch2).toEqual([
      ['error', 'Session killed', '519'],
      ['disconnect'],
    ]);
    expect(parser.pendingLength()).toBe(0);
  });

  it('maps DOM keys to X11 keysyms for Guacamole keyboard forwarding', () => {
    expect(domKeyToX11Keysym('Enter')).toBe(0xff0d);
    expect(domKeyToX11Keysym('Backspace')).toBe(0xff08);
    expect(domKeyToX11Keysym('Delete')).toBe(0xffff);
    expect(domKeyToX11Keysym('a')).toBe(0x61);
    expect(domKeyToX11Keysym('A')).toBe(0x41);
    expect(domKeyToX11Keysym('€')).toBe(0x01000000 | 0x20ac);
    expect(domKeyToX11Keysym('Unidentified')).toBeNull();
  });

  it('converts DOM MouseEvent.buttons bitmask to Guacamole button bitmask', () => {
    expect(domMouseButtonsToGuacMask(0)).toBe(0);
    expect(domMouseButtonsToGuacMask(1)).toBe(1); // left -> bit 0
    expect(domMouseButtonsToGuacMask(2)).toBe(4); // right -> bit 2
    expect(domMouseButtonsToGuacMask(4)).toBe(2); // middle -> bit 1
    expect(domMouseButtonsToGuacMask(3)).toBe(5); // left + right
  });

  it('strictly allowlists raster image MIME types and rejects SVG/scriptable MIME types', () => {
    expect(isSafeGuacImageMime('image/png')).toBe(true);
    expect(isSafeGuacImageMime('IMAGE/JPEG')).toBe(true);
    expect(isSafeGuacImageMime('image/webp')).toBe(true);
    expect(isSafeGuacImageMime('image/svg+xml')).toBe(false);
    expect(isSafeGuacImageMime('text/html')).toBe(false);
    expect(isSafeGuacImageMime('')).toBe(false);
    expect(isSafeGuacImageMime(undefined)).toBe(false);
  });

  it('builds encoded same-origin RDP WebSocket URLs cleanly', () => {
    expect(
      buildRDPWebSocketURL({ protocol: 'https:', host: 'pam.acme.au' }, 'grant/1+2', 1440, 900, 96)
    ).toBe('wss://pam.acme.au/api/v1/sessions/connect/rdp?grant_id=grant%2F1%2B2&width=1440&height=900&dpi=96');
  });

  it('drops malformed non-digit length prefixes and excessive element counts safely and resynchronises', () => {
    const parser = new GuacParser();
    // "4abc.test;" has a non-digit length suffix and must be discarded before parsing the valid sync frame.
    expect(parser.feed('4abc.test;4.sync,1.1;')).toEqual([['sync', '1']]);

    // Frame exceeding 256 elements must be dropped cleanly without halting subsequent valid frames.
    const oversized = `3.nop,${Array.from({ length: 260 }, () => '1.a').join(',')};4.sync,1.9;`;
    expect(parser.feed(oversized)).toEqual([['sync', '9']]);
  });
});
