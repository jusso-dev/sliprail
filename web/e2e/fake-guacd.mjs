// Stands in for guacd in the browser test. It speaks the same protocol, draws a few shapes, and records what it sends.
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import path from 'node:path';
import { crc32, deflateSync } from 'node:zlib';

const encode = (...elements) => elements.map((e) => `${[...String(e)].length}.${e}`).join(',') + ';';

/** A picture in one colour. */
function png(width, height, [r, g, b]) {
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type), data]);
    const [size, sum] = [Buffer.alloc(4), Buffer.alloc(4)];
    size.writeUInt32BE(data.length);
    sum.writeUInt32BE(crc32(body));
    return Buffer.concat([size, body, sum]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header.set([8, 2], 8); // 8 bits for each of red, green, and blue
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(width * 3, Buffer.from([r, g, b]))]);
  const pixels = Buffer.concat(Array.from({ length: height }, () => row));
  return Buffer.concat([Buffer.from('\x89PNG\r\n\x1a\n', 'latin1'), chunk('IHDR', header), chunk('IDAT', deflateSync(pixels)), chunk('IEND', Buffer.alloc(0))]);
}

const box = (layer, x, y, w, h, r, g, b) => encode('rect', layer, x, y, w, h) + encode('cfill', 0xe, layer, r, g, b, 255);

function picture(stream, layer, x, y, data) {
  const text = [];
  for (let at = 0; at < data.length; at += 6048) text.push(encode('blob', stream, data.subarray(at, at + 6048).toString('base64')));
  return encode('img', stream, 0xe, layer, 'image/png', x, y) + text.join('') + encode('end', stream);
}

/** The desktop as it opens: blue, with a green picture, and a red box that is copied from a buffer. */
const opening =
  encode('size', 0, 1024, 768) +
  box(0, 0, 0, 1024, 768, 0, 0, 200) +
  picture(1, 0, 100, 100, png(200, 100, [0, 160, 0])) +
  box(-1, 0, 0, 64, 64, 200, 0, 0) +
  encode('copy', -1, 0, 0, 64, 64, 0xe, 0, 500, 100) +
  box(-2, 0, 0, 12, 12, 255, 255, 255) +
  encode('cursor', 0, 0, -2, 0, 0, 12, 12) +
  encode('sync', 1_000_000);

export async function startFakeGuacd(port) {
  const server = createServer((socket) => {
    let [buffer, args, file, clicked] = ['', null, null, false];
    const names = ['VERSION_1_5_0', 'hostname', 'port', 'username', 'password', 'recording-path', 'recording-name'];
    const draw = (text) => {
      appendFileSync(file, text);
      socket.write(text);
    };
    const handle = ([op, ...rest]) => {
      if (op === 'select') socket.write(encode('args', ...names));
      if (op === 'connect') {
        args = Object.fromEntries(names.map((name, i) => [name, rest[i]]));
        mkdirSync(args['recording-path'], { recursive: true });
        file = path.join(args['recording-path'], args['recording-name']);
        writeFileSync(file, '');
        socket.write(encode('ready', '$fake'));
        draw(opening);
      }
      if (op === 'mouse' && rest[2] === '1' && !clicked) {
        clicked = true;
        draw(encode('mouse', rest[0], rest[1]) + box(0, 700, 500, 50, 50, 250, 250, 0) + encode('sync', 1_005_000));
      }
      if (op === 'disconnect') socket.end();
    };
    socket.on('error', () => {});
    socket.on('data', (data) => {
      buffer += data;
      for (let end; (end = buffer.indexOf(';')) >= 0; buffer = buffer.slice(end + 1)) {
        handle(buffer.slice(0, end).split(',').map((e) => e.slice(e.indexOf('.') + 1)));
      }
    });
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return server;
}
