// خادمُ `TCP` محلّيٌّ يعدُّ الاتّصالاتِ ثمّ يقطعُها (‏`EGRESS-R8`، `WL-697`): «مِقبسٌ فُتِحَ» مقيسٌ عندَ الخادمِ
// لا عندَ دالّةٍ يكتبُها الاختبار. لا شبكةَ خارجيّة: `127.0.0.1` وحدَه.
import net from 'node:net';

/** @returns {Promise<{ uri: string, connections: () => number, close: () => Promise<void> }>} */
export async function startCountServer() {
  let count = 0;
  const server = net.createServer((socket) => {
    count++;
    socket.destroy();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  return {
    uri: `https://127.0.0.1:${port}/r8`,
    connections: () => count,
    close: () => new Promise((resolve) => server.close(() => resolve(undefined))),
  };
}
