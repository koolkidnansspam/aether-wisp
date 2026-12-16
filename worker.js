import { connect } from 'cloudflare:sockets';

export default {
  async fetch(request, env, ctx) {
    const upgradeHeader = request.headers.get('Upgrade');
    const url = new URL(request.url);

    // Health check endpoint
    if (url.pathname === '/' || url.pathname === '/health') {
      return new Response('Wisp Server is active', {
        status: 200,
        headers: { 'Content-Type': 'text/plain' },
      });
    }

    // Wisp WebSocket endpoint
    if (upgradeHeader === 'websocket') {
      const webSocketPair = new WebSocketPair();
      const [client, server] = Object.values(webSocketPair);

      server.accept();
      handleWispConnection(server);

      return new Response(null, {
        status: 101,
        webSocket: client,
      });
    }

    return new Response('Expected WebSocket Upgrade', { status: 400 });
  },
};

// Handles packet forwarding via Cloudflare Sockets
function handleWispConnection(ws) {
  const activeSockets = new Map();

  ws.addEventListener('message', async (event) => {
    try {
      const buffer = new Uint8Array(event.data);
      if (buffer.length < 5) return;

      const streamId = (buffer[0] << 24) | (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];
      const packetType = buffer[4];

      // 0x01 = CONNECT
      if (packetType === 0x01) {
        const port = (buffer[5] << 8) | buffer[6];
        const hostnameLen = buffer[7];
        const hostname = new TextDecoder().decode(buffer.slice(8, 8 + hostnameLen));

        try {
          const socket = connect({ hostname, port });
          activeSockets.set(streamId, socket);

          const writer = socket.writable.getWriter();
          const reader = socket.readable.getReader();

          // Acknowledge connection
          ws.send(new Uint8Array([buffer[0], buffer[1], buffer[2], buffer[3], 0x01]));

          // Pump incoming data from target to WebSocket
          (async () => {
            try {
              while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                const out = new Uint8Array(5 + value.length);
                out.set(buffer.slice(0, 4), 0);
                out[4] = 0x02; // DATA
                out.set(value, 5);
                ws.send(out);
              }
            } catch (_) {}
          })();
        } catch (err) {
          // Connection error packet
          ws.send(new Uint8Array([buffer[0], buffer[1], buffer[2], buffer[3], 0x03]));
        }
      } 
      // 0x02 = DATA
      else if (packetType === 0x02) {
        const socket = activeSockets.get(streamId);
        if (socket) {
          const writer = socket.writable.getWriter();
          await writer.write(buffer.slice(5));
          writer.releaseLock();
        }
      } 
      // 0x03 = CLOSE
      else if (packetType === 0x03) {
        const socket = activeSockets.get(streamId);
        if (socket) {
          socket.close();
          activeSockets.delete(streamId);
        }
      }
    } catch (_) {}
  });

  ws.addEventListener('close', () => {
    for (const socket of activeSockets.values()) {
      try { socket.close(); } catch (_) {}
    }
    activeSockets.clear();
  });
}
