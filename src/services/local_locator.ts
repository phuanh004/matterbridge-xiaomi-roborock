import { createCipheriv, createHash, randomInt } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { networkInterfaces } from 'node:os';

import type { DeviceLocation } from './device_manager.js';

const MIIO_PORT = 54321;
const HEADER_LENGTH = 32;
const SEARCH_TIMEOUT_MS = 5000;
/** UDP may drop packets: ask again while searching */
const HELLO_INTERVAL_MS = 1000;

export interface LocalSearchOptions {
  /** Where to send the hello. Defaults to the broadcast address of every IPv4 network. */
  targets?: string[];
  port?: number;
  timeoutMs?: number;
}

const md5 = (...parts: Buffer[]) => parts.reduce((hash, part) => hash.update(part), createHash('md5')).digest();

/** Asks a robot to identify itself. It answers with its ID and clock, in a packet with only a header. */
const HELLO = Buffer.concat([Buffer.from('21310020', 'hex'), Buffer.alloc(28, 0xff)]);

/**
 * Builds a `miIO.info` request, encrypted with the token. Robots with another token ignore it.
 * Each request needs a new ID: robots don't answer one they have seen recently.
 *
 * @param {Buffer} hello The robot's answer to the hello
 * @param {Buffer} token The token
 * @returns {Buffer} The packet to send
 */
function infoRequest(hello: Buffer, token: Buffer): Buffer {
  const key = md5(token);
  const cipher = createCipheriv('aes-128-cbc', key, md5(key, token));
  const body = Buffer.concat([cipher.update(JSON.stringify({ id: randomInt(1, 10000), method: 'miIO.info', params: [] })), cipher.final()]);
  const header = Buffer.alloc(16);
  header.writeUInt16BE(0x2131, 0);
  header.writeUInt16BE(HEADER_LENGTH + body.length, 2);
  hello.copy(header, 8, 8, 16);
  return Buffer.concat([header, md5(header, token, body), body]);
}

const isSignedWith = (packet: Buffer, token: Buffer) => packet.subarray(16, HEADER_LENGTH).equals(md5(packet.subarray(0, 16), token, packet.subarray(HEADER_LENGTH)));

/**
 * Lists the broadcast address of every IPv4 network this host is in.
 *
 * @returns {string[]} The addresses
 */
export function broadcastAddresses(): string[] {
  const addresses = Object.values(networkInterfaces())
    .flatMap((addresses) => addresses ?? [])
    .filter(({ family, internal }) => family === 'IPv4' && !internal)
    .map(({ address, netmask }) => {
      const mask = netmask.split('.').map(Number);
      return address
        .split('.')
        .map((byte, i) => Number(byte) | (~mask[i] & 0xff))
        .join('.');
    });
  return [...new Set(addresses)];
}

/**
 * Looks for a robot on the local network by its token, e.g. when the router gave it a new IP.
 *
 * @param {DeviceLocation} current Where the robot was
 * @param {LocalSearchOptions} [options] Options
 * @returns {Promise<DeviceLocation | undefined>} Where it is now, or `undefined` if it doesn't answer
 */
export async function locateOnNetwork(current: DeviceLocation, options: LocalSearchOptions = {}): Promise<DeviceLocation | undefined> {
  const { targets = broadcastAddresses(), port = MIIO_PORT, timeoutMs = SEARCH_TIMEOUT_MS } = options;
  const token = Buffer.from(current.token, 'hex');
  if (token.length !== 16) return undefined;

  const socket = createSocket('udp4');
  let hello: NodeJS.Timeout | undefined;
  let deadline: NodeJS.Timeout | undefined;
  try {
    return await new Promise<DeviceLocation | undefined>((resolve, reject) => {
      socket.on('error', reject);
      socket.on('message', (packet, { address, port: from }) => {
        if (packet.length < HEADER_LENGTH || packet.readUInt16BE(0) !== 0x2131) return;
        if (packet.length === HEADER_LENGTH) {
          socket.send(infoRequest(packet, token), from, address, () => {});
        } else if (isSignedWith(packet, token)) {
          resolve({ ip: address, token: current.token });
        }
      });
      socket.bind(() => {
        socket.setBroadcast(true);
        // A network may refuse the broadcast (e.g. a bridge that is down): the others still count
        const search = () => targets.forEach((target) => socket.send(HELLO, port, target, () => {}));
        search();
        hello = setInterval(search, HELLO_INTERVAL_MS);
        deadline = setTimeout(() => resolve(undefined), timeoutMs);
      });
    });
  } finally {
    clearInterval(hello);
    clearTimeout(deadline);
    socket.close();
  }
}
