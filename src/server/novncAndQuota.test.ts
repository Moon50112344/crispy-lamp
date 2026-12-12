import { describe, it, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import express from 'express';
import { apiRouter } from './api';
import { vmManager } from './vmManager';
import { normalizeClientIp, extractClientIp, checkIpMachineQuota } from './ipQuota';
import { computeWebSocketAccept, encodeWsFrame, decodeWsFrame, attachNovncWsUpgrade } from './novncWsProxy';

describe('IP Single-Machine Quota Utilities', () => {
  it('normalizes IPv6-mapped IPv4, ports, brackets, and loopback', () => {
    assert.equal(normalizeClientIp('::ffff:66.96.19.1'), '66.96.19.1');
    assert.equal(normalizeClientIp('66.96.19.1:51234'), '66.96.19.1');
    assert.equal(normalizeClientIp('[::1]:3000'), '127.0.0.1');
    assert.equal(normalizeClientIp('::1'), '127.0.0.1');
    assert.equal(normalizeClientIp(''), '127.0.0.1');
  });

  it('extracts first hop client IP from proxy headers accurately', () => {
    assert.equal(
      extractClientIp({
        headers: { 'x-forwarded-for': '66.96.19.1, 10.128.0.2' },
        ip: '127.0.0.1',
      }),
      '66.96.19.1'
    );
    assert.equal(
      extractClientIp({
        headers: {
          'cf-connecting-ip': '198.51.100.77',
          'x-forwarded-for': '66.96.19.1',
        },
      }),
      '198.51.100.77'
    );
    assert.equal(
      extractClientIp({
        headers: { 'x-real-ip': '203.0.113.5' },
      }),
      '203.0.113.5'
    );
  });

  it('enforces max 1 active VM per IP until deleted and keeps other IPs independent', () => {
    const vms = [
      { id: 'vm-default', name: 'Primary', osId: 'debian-12', status: 'Ready' },
      { id: 'vm-user-1', name: 'User1', osId: 'windows-7', status: 'Running', ownerIp: '66.96.19.1' },
    ];

    const blocked = checkIpMachineQuota(vms, '::ffff:66.96.19.1', 1);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.activeCount, 1);
    assert.equal(blocked.clientIp, '66.96.19.1');
    assert.equal(blocked.existingVm?.id, 'vm-user-1');

    const otherIp = checkIpMachineQuota(vms, '203.0.113.9', 1);
    assert.equal(otherIp.allowed, true);
    assert.equal(otherIp.activeCount, 0);

    // After deletion, quota opens back up
    const afterDelete = checkIpMachineQuota([vms[0]], '66.96.19.1', 1);
    assert.equal(afterDelete.allowed, true);
    assert.equal(afterDelete.activeCount, 0);
  });
});

describe('noVNC RFC 6455 WebSocket-to-TCP RFB Proxy', () => {
  it('computes canonical RFC 6455 Sec-WebSocket-Accept', () => {
    assert.equal(
      computeWebSocketAccept('dGhlIHNhbXBsZSBub25jZQ=='),
      's3pPLMBiTxaQ9kYGzzhZRbK+xOo='
    );
  });

  it('encodes and decodes unmasked and masked WebSocket frames across sizes', () => {
    const small = Buffer.from('RFB 003.008\n', 'ascii');
    const encodedSmall = encodeWsFrame(0x2, small);
    const decodedSmall = decodeWsFrame(encodedSmall);
    assert.ok(decodedSmall);
    assert.equal(decodedSmall.opcode, 0x2);
    assert.equal(decodedSmall.payload.toString('ascii'), 'RFB 003.008\n');

    // 16-bit extended length payload (>125 bytes)
    const medium = Buffer.alloc(300, 0xab);
    const encodedMed = encodeWsFrame(0x2, medium);
    const decodedMed = decodeWsFrame(encodedMed);
    assert.ok(decodedMed);
    assert.equal(decodedMed.payload.length, 300);
    assert.ok(decodedMed.payload.equals(medium));

    // Masked client->server frame
    const rawText = Buffer.from('hello-rfb');
    const mask = Buffer.from([0x12, 0x34, 0x56, 0x78]);
    const maskedPayload = Buffer.alloc(rawText.length);
    for (let i = 0; i < rawText.length; i++) {
      maskedPayload[i] = rawText[i] ^ mask[i % 4];
    }
    const clientFrame = Buffer.concat([
      Buffer.from([0x82, 0x80 | rawText.length]),
      mask,
      maskedPayload,
    ]);
    const parsedClient = decodeWsFrame(clientFrame);
    assert.ok(parsedClient);
    assert.equal(parsedClient.payload.toString('utf8'), 'hello-rfb');
  });

  it('relays binary RFB handshake between WebSocket client and local VNC TCP socket', async () => {
    let tcpServerReceived = Buffer.alloc(0);
    const mockSockets = new Set<net.Socket>();
    const rfbMockServer = net.createServer((socket) => {
      mockSockets.add(socket);
      socket.once('close', () => mockSockets.delete(socket));
      socket.write(Buffer.from('RFB 003.008\n', 'ascii'));
      socket.on('data', (chunk) => {
        tcpServerReceived = Buffer.concat([tcpServerReceived, chunk]);
        if (tcpServerReceived.length >= 12) {
          socket.write(Buffer.from([1, 1])); // 1 security type: None
        }
      });
    });

    await new Promise<void>((resolve) => rfbMockServer.listen(0, '127.0.0.1', resolve));
    const tcpAddr = rfbMockServer.address() as net.AddressInfo;

    const httpServer = http.createServer((_req, res) => {
      res.statusCode = 200;
      res.end('ok');
    });
    attachNovncWsUpgrade(httpServer, (vmId) => {
      if (vmId === 'vm-rfb-test') {
        return { vmId, host: '127.0.0.1', port: tcpAddr.port };
      }
      return null;
    });

    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const httpAddr = httpServer.address() as net.AddressInfo;

    try {
      // Unknown vmId should return HTTP 404 before upgrade
      const rejectStatus = await new Promise<number>((resolve, reject) => {
        const sock = net.connect(httpAddr.port, '127.0.0.1', () => {
          const key = crypto.randomBytes(16).toString('base64');
          sock.write(
            `GET /ws/novnc?vmId=missing HTTP/1.1\r\nHost: 127.0.0.1:${httpAddr.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
          );
        });
        sock.once('data', (chunk) => {
          const line = chunk.toString('utf8').split('\r\n')[0];
          const code = Number(line.split(' ')[1]);
          sock.destroy();
          resolve(code);
        });
        sock.once('error', reject);
      });
      assert.equal(rejectStatus, 404);

      // Valid vmId should upgrade to 101 and proxy RFB bytes bidirectionally
      const receivedFromServer = await new Promise<Buffer>((resolve, reject) => {
        const key = crypto.randomBytes(16).toString('base64');
        const expectedAccept = computeWebSocketAccept(key);
        const sock = net.connect(httpAddr.port, '127.0.0.1', () => {
          sock.write(
            `GET /ws/novnc?vmId=vm-rfb-test HTTP/1.1\r\nHost: 127.0.0.1:${httpAddr.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Protocol: binary\r\nSec-WebSocket-Version: 13\r\n\r\n`
          );
        });

        let upgraded = false;
        let wsBuf = Buffer.alloc(0);
        let collectedRfb = Buffer.alloc(0);
        let sentClientReply = false;

        sock.on('data', (chunk) => {
          wsBuf = Buffer.concat([wsBuf, chunk]);
          if (!upgraded) {
            const headerEnd = wsBuf.indexOf('\r\n\r\n');
            if (headerEnd === -1) return;
            const headerText = wsBuf.subarray(0, headerEnd).toString('utf8');
            assert.ok(headerText.includes('101 Switching Protocols'));
            assert.ok(headerText.includes(`Sec-WebSocket-Accept: ${expectedAccept}`));
            upgraded = true;
            wsBuf = wsBuf.subarray(headerEnd + 4);
          }

          while (wsBuf.length > 0) {
            const frame = decodeWsFrame(wsBuf);
            if (!frame) break;
            wsBuf = wsBuf.subarray(frame.bytesConsumed);
            if (frame.opcode === 0x2) {
              collectedRfb = Buffer.concat([collectedRfb, frame.payload]);
              if (!sentClientReply && collectedRfb.toString('ascii').includes('RFB 003.008\n')) {
                sentClientReply = true;
                // Send masked client RFB version reply
                const msg = Buffer.from('RFB 003.008\n', 'ascii');
                const mask = Buffer.from([1, 2, 3, 4]);
                const masked = Buffer.alloc(msg.length);
                for (let i = 0; i < msg.length; i++) masked[i] = msg[i] ^ mask[i % 4];
                sock.write(Buffer.concat([Buffer.from([0x82, 0x80 | msg.length]), mask, masked]));
              }
              if (collectedRfb.length >= 14) {
                sock.destroy();
                resolve(collectedRfb);
                return;
              }
            }
          }
        });
        sock.once('error', reject);
      });

      assert.equal(receivedFromServer.subarray(0, 12).toString('ascii'), 'RFB 003.008\n');
      assert.deepEqual(Array.from(receivedFromServer.subarray(12, 14)), [1, 1]);
      assert.equal(tcpServerReceived.toString('ascii'), 'RFB 003.008\n');
    } finally {
      for (const s of mockSockets) {
        s.destroy();
      }
      httpServer.closeAllConnections?.();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      await new Promise<void>((resolve) => rfbMockServer.close(() => resolve()));
    }
  });
});

describe('REST API Per-IP Single-VM Enforcement & novnc-info', () => {
  let server: http.Server;
  let baseUrl: string;
  const createdVmIds: string[] = [];

  beforeEach(async () => {
    if (!server) {
      const app = express();
      app.set('trust proxy', true);
      app.use(express.json());
      app.use('/api/v1', apiRouter);
      server = http.createServer(app);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address() as net.AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
    }
  });

  after(async () => {
    for (const id of createdVmIds) {
      try {
        await vmManager.deleteVm(id);
      } catch {
        // ignore
      }
    }
    vmManager.setPrimaryVm('vm-moon-win-01');
    server?.closeAllConnections?.();
    await new Promise<void>((resolve) => server?.close(() => resolve()));
    await new Promise((r) => setTimeout(r, 400));
  });

  it('allows 1 VM for IP 66.96.19.1, rejects 2nd with 409, and unlocks after DELETE', async () => {
    const testIp = '66.96.19.1';

    // Ensure test IP starts with clean 0/1 quota even if a previous run was interrupted
    const preCheck = await (await fetch(`${baseUrl}/ip-quota`, { headers: { 'X-Forwarded-For': testIp } })).json();
    if (preCheck?.existingVm?.id) {
      await fetch(`${baseUrl}/vms/${preCheck.existingVm.id}`, {
        method: 'DELETE',
        headers: { 'X-Forwarded-For': testIp },
      });
    }

    // 1. Initial quota is 0/1
    const q0Res = await fetch(`${baseUrl}/ip-quota`, {
      headers: { 'X-Forwarded-For': testIp },
    });
    assert.equal(q0Res.status, 200);
    const q0 = await q0Res.json();
    assert.equal(q0.allowed, true);
    assert.equal(q0.clientIp, testIp);
    assert.equal(q0.activeCount, 0);

    // 2. First VM creation succeeds
    const c1Res = await fetch(`${baseUrl}/vms`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': testIp,
      },
      body: JSON.stringify({ osId: 'debian-12', name: 'Quota Test VM 1' }),
    });
    assert.equal(c1Res.status, 201);
    const c1 = await c1Res.json();
    assert.equal(c1.success, true);
    assert.equal(c1.clientIp, testIp);
    assert.equal(c1.vm.ownerIp, testIp);
    createdVmIds.push(c1.vm.id);

    // 3. Second VM creation from same IP fails with 409 IP_MACHINE_LIMIT_REACHED
    const c2Res = await fetch(`${baseUrl}/vms`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': testIp,
      },
      body: JSON.stringify({ osId: 'debian-12', name: 'Quota Test VM 2' }),
    });
    assert.equal(c2Res.status, 409);
    const c2 = await c2Res.json();
    assert.equal(c2.code, 'IP_MACHINE_LIMIT_REACHED');
    assert.equal(c2.existingVm.id, c1.vm.id);

    // 4. novnc-info returns real TigerVNC XFCE4 metadata, HTTPS/WS paths, and ownerIp metadata
    const novncRes = await fetch(`${baseUrl}/vms/${c1.vm.id}/novnc-info`, {
      headers: { 'X-Forwarded-For': testIp },
    });
    assert.equal(novncRes.status, 200);
    const novnc = await novncRes.json();
    assert.equal(novnc.success, true);
    assert.equal(novnc.vncAvailable, true);
    assert.equal(novnc.vncSource, 'tigervnc-xfce4');
    assert.equal(novnc.vncPort, 5901);
    assert.equal(novnc.wsPath, `/ws/novnc?vmId=${encodeURIComponent(c1.vm.id)}`);
    assert.equal(novnc.novncUrl, `/novnc.html?vmId=${encodeURIComponent(c1.vm.id)}`);
    assert.equal(novnc.clientIp, testIp);
    assert.equal(novnc.ownerIp, testIp);

    const rfbBanner = await new Promise<string>((resolve, reject) => {
      const sock = net.connect(5901, '127.0.0.1');
      sock.setTimeout(2000);
      sock.once('data', (chunk) => {
        const text = chunk.toString('ascii');
        sock.destroy();
        resolve(text);
      });
      sock.once('timeout', () => {
        sock.destroy();
        reject(new Error('Timed out reading RFB banner from 127.0.0.1:5901'));
      });
      sock.once('error', reject);
    });
    assert.ok(rfbBanner.startsWith('RFB 003.'), `Expected RFB banner, got: ${rfbBanner}`);

    // 5. Deleting the VM unlocks quota back to 0/1
    const delRes = await fetch(`${baseUrl}/vms/${c1.vm.id}`, {
      method: 'DELETE',
      headers: { 'X-Forwarded-For': testIp },
    });
    assert.equal(delRes.status, 200);

    const qAfterDelRes = await fetch(`${baseUrl}/ip-quota`, {
      headers: { 'X-Forwarded-For': testIp },
    });
    const qAfterDel = await qAfterDelRes.json();
    assert.equal(qAfterDel.allowed, true);
    assert.equal(qAfterDel.activeCount, 0);

    // 6. Can now create a replacement VM on that IP
    const c3Res = await fetch(`${baseUrl}/vms`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': testIp,
      },
      body: JSON.stringify({ osId: 'debian-12', name: 'Quota Replacement VM' }),
    });
    assert.equal(c3Res.status, 201);
    const c3 = await c3Res.json();
    createdVmIds.push(c3.vm.id);
    await fetch(`${baseUrl}/vms/${c3.vm.id}`, { method: 'DELETE' });
  });
});
