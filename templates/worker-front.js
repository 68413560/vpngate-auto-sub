// vpngate-front：形态四（Worker 前置）用的 Cloudflare Worker。
// 作用：接受 VLESS over WebSocket 连接，用 cloudflare:sockets 把流量转出去，
// 让 OpenVPN 握手从 Cloudflare 的境外网络发起，最终出口仍是家宽节点。
// 只支持 TCP（VLESS cmd=1）；cloudflare:sockets 没有出站 UDP，
// 所以这条链上的家宽节点必须用 proto: tcp 的（见 SKILL.md 形态四）。
//
// 部署前把下面的 UUID 换成你自己生成的（任意 UUID 生成器都行），
// 客户端配置里的 uuid 必须与这里完全一致。UUID 就是这条链的密码，
// 泄露出去等于开放代理，不要把带真实 UUID 的配置发给任何人。
import { connect } from 'cloudflare:sockets';
const UUID = 'REPLACE-WITH-YOUR-OWN-UUID';
export default {
  async fetch(request, env, ctx) {
    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response('ok', { status: 200 });
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();
    let writer = null;
    let remote = null;
    let chain = Promise.resolve();
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      const w = writer;
      writer = null;
      // Close the writer too: dropping the reference alone leaves the
      // socket's writable side locked/open until GC, leaking sockets.
      if (w) { try { w.close().catch(() => {}); } catch (e) {} }
      try { if (remote) Promise.resolve(remote.close()).catch(() => {}); } catch (e) {}
      try { server.close(); } catch (e) {}
    };
    // Backpressure: if the socket's write queue is full (desiredSize<=0),
    // wait for drain instead of queueing unboundedly in memory.
    const writeAll = async (w, buf) => {
      if (closed) return;
      if (w.desiredSize !== null && w.desiredSize <= 0) await w.ready;
      if (!closed) await w.write(buf);
    };
    server.addEventListener('message', (event) => {
      // 注意：这里不要加 await。消息处理里一 await，长连接的流转发会被运行时掐掉，
      // 表现是握手能过、数据不走。转发链用 ctx.waitUntil 注册保活。
      if (closed) return;
      const buf = new Uint8Array(event.data);
      if (writer) {
        const w = writer;
        chain = chain.then(() => writeAll(w, buf)).catch(() => cleanup());
        ctx.waitUntil(chain);
        return;
      }
      try {
        if (buf.length < 24 || buf[0] !== 0) { cleanup(); return; }
        const hb = [...buf.slice(1, 17)].map(b => b.toString(16).padStart(2, '0')).join('');
        const uuid = hb.slice(0, 8) + '-' + hb.slice(8, 12) + '-' + hb.slice(12, 16) + '-' + hb.slice(16, 20) + '-' + hb.slice(20);
        if (uuid.toLowerCase() !== UUID.toLowerCase()) { cleanup(); return; }
        let idx = 17;
        const addonLen = buf[idx]; idx += 1 + addonLen;
        const cmd = buf[idx]; idx += 1;
        const port = (buf[idx] << 8) | buf[idx + 1]; idx += 2;
        const atype = buf[idx]; idx += 1;
        let host = '';
        if (atype === 1) { host = [...buf.slice(idx, idx + 4)].join('.'); idx += 4; }
        else if (atype === 2) { const l = buf[idx]; idx += 1; host = new TextDecoder().decode(buf.slice(idx, idx + l)); idx += l; }
        else if (atype === 3) { const parts = []; for (let i = 0; i < 8; i++) { parts.push(((buf[idx + i * 2] << 8) | buf[idx + i * 2 + 1]).toString(16)); } host = parts.join(':'); idx += 16; }
        else { cleanup(); return; }
        if (cmd !== 1 || idx > buf.length) { cleanup(); return; }
        const socket = connect({ hostname: host, port: port });
        remote = socket;
        const w = socket.writable.getWriter();
        writer = w;
        const payload = buf.slice(idx);
        server.send(new Uint8Array([buf[0], 0]));
        if (payload.length > 0) {
          chain = chain.then(() => writeAll(w, payload)).catch(() => cleanup());
        }
        const pump = socket.readable.pipeTo(new WritableStream({
          async write(chunk) {
            // Downstream backpressure: don't outrun the WebSocket send
            // buffer; pipeTo awaits this, which pauses the socket read.
            while (!closed && server.bufferedAmount > 1048576) {
              await new Promise(r => setTimeout(r, 10));
            }
            if (!closed) server.send(chunk);
          },
          close() { cleanup(); },
          abort() { cleanup(); }
        })).catch(() => cleanup());
        ctx.waitUntil(pump);
        ctx.waitUntil(chain);
      } catch (e) { cleanup(); }
    });
    server.addEventListener('close', cleanup);
    server.addEventListener('error', cleanup);
    return new Response(null, { status: 101, webSocket: client });
  }
};
