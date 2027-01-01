import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { createSocket, type Socket } from 'node:dgram';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';

import { afterEach, describe, expect, test } from 'vitest';

import { broadcastAddresses, locateOnNetwork } from './local_locator.js';

const TOKEN = '00112233445566778899aabbccddeeff';
const md5 = (...parts: Buffer[]) => createHash('md5').update(Buffer.concat(parts)).digest();

describe('locateOnNetwork', () => {
  const sockets: Socket[] = [];

  afterEach(() => sockets.splice(0).forEach((socket) => socket.close()));

  // A robot on loopback: answers the hello, and the requests signed with its token
  async function robot(tokenHex: string, { signWith = tokenHex } = {}) {
    const token = Buffer.from(tokenHex, 'hex');
    const seen = { hellos: 0, requests: 0, accepted: 0 };
    const answered = new Set<number>();
    const socket = createSocket('udp4');
    sockets.push(socket);
    socket.on('message', (packet, from) => {
      const header = Buffer.alloc(16);
      header.writeUInt16BE(0x2131, 0);
      header.writeUInt32BE(1234, 8);
      header.writeUInt32BE(99, 12);
      if (packet.length === 32) {
        seen.hellos += 1;
        header.writeUInt16BE(32, 2);
        socket.send(Buffer.concat([header, Buffer.alloc(16, 0xff)]), from.port, from.address);
        return;
      }
      seen.requests += 1;
      if (!packet.subarray(16, 32).equals(md5(packet.subarray(0, 16), token, packet.subarray(32)))) return;
      const requestKey = md5(token);
      const decipher = createDecipheriv('aes-128-cbc', requestKey, md5(requestKey, token));
      const { id } = JSON.parse(Buffer.concat([decipher.update(packet.subarray(32)), decipher.final()]).toString()) as { id: number };
      // Like the S5: a repeated ID gets no answer
      if (answered.has(id)) return;
      answered.add(id);
      seen.accepted += 1;
      const replyToken = Buffer.from(signWith, 'hex');
      const key = md5(replyToken);
      const cipher = createCipheriv('aes-128-cbc', key, md5(key, replyToken));
      const body = Buffer.concat([cipher.update('{"id":1,"result":{}}'), cipher.final()]);
      header.writeUInt16BE(32 + body.length, 2);
      socket.send(Buffer.concat([header, md5(header, replyToken, body), body]), from.port, from.address);
    });
    socket.bind(0, '127.0.0.1');
    await once(socket, 'listening');
    return { port: (socket.address() as AddressInfo).port, seen };
  }

  const search = (port: number, token = TOKEN) => locateOnNetwork({ ip: '192.168.0.1', token }, { targets: ['127.0.0.1'], port, timeoutMs: 300 });

  test('finds the robot that has the token', async () => {
    const { port, seen } = await robot(TOKEN);
    await expect(search(port)).resolves.toEqual({ ip: '127.0.0.1', token: TOKEN });
    expect(seen).toEqual({ hellos: 1, requests: 1, accepted: 1 });
  });

  test('finds it again in a later search', async () => {
    const { port } = await robot(TOKEN);
    await expect(search(port)).resolves.toBeDefined();
    await expect(search(port)).resolves.toBeDefined();
  });

  test('ignores a robot with another token', async () => {
    const { port, seen } = await robot('ffeeddccbbaa99887766554433221100');
    await expect(search(port)).resolves.toBeUndefined();
    expect(seen).toMatchObject({ requests: 1, accepted: 0 });
  });

  test('ignores an answer that is not signed with the token', async () => {
    const { port, seen } = await robot(TOKEN, { signWith: 'ffeeddccbbaa99887766554433221100' });
    await expect(search(port)).resolves.toBeUndefined();
    expect(seen.accepted).toBe(1);
  });

  test('gives up when nothing answers, or the token is not valid', async () => {
    const { port } = await robot(TOKEN);
    sockets.splice(0).forEach((socket) => socket.close());
    await expect(search(port)).resolves.toBeUndefined();
    await expect(search(port, 'token')).resolves.toBeUndefined();
  });
});

describe('broadcastAddresses', () => {
  test('lists IPv4 addresses, without duplicates', () => {
    const addresses = broadcastAddresses();
    expect(new Set(addresses).size).toBe(addresses.length);
    addresses.forEach((address) => expect(address).toMatch(/^(\d{1,3}\.){3}\d{1,3}$/));
  });
});
