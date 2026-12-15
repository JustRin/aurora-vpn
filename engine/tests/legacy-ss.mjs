// Локальный эталон для старых методов, которые sing-box не принимает на входе.
// Только тестовый HTTP-сервер стенда и UDP-эхо, без произвольного проксирования.
// OpenSSL legacy provider нужен для RC4 лишь в этом дочернем процессе.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";

const origin = Number(process.argv[2]);
const methods = JSON.parse(process.argv[3]);
const loopback = "127.0.0.1";
const addr = Buffer.from([1, 127, 0, 0, 1, origin >> 8, origin & 255]);
const md5 = (data) => createHash("md5").update(data).digest();

for (const { method, password, port } of methods) {
  const first = md5(password);
  const key = Buffer.concat([first, md5(Buffer.concat([first, Buffer.from(password)]))]);
  const keyLen = method.includes("-128-") || method === "rc4-md5" ? 16 : method.includes("-192-") ? 24 : 32;
  const ivSize = method === "chacha20-ietf" ? 12 : 16;
  function cipher(make, iv) {
    if (method === "rc4-md5") return make("rc4", md5(Buffer.concat([first, iv])), null);
    if (method === "chacha20-ietf") return make("chacha20", key, Buffer.concat([Buffer.alloc(4), iv]));
    return make(method, key.subarray(0, keyLen), iv);
  }

  net.createServer((client) => {
    let head = Buffer.alloc(0);
    client.on("error", () => client.destroy());
    function readHead(data) {
      head = Buffer.concat([head, data]);
      if (head.length < ivSize + addr.length) return;
      client.off("data", readHead);
      const rx = cipher(createDecipheriv, head.subarray(0, ivSize));
      const plain = rx.update(head.subarray(ivSize));
      if (!plain.subarray(0, addr.length).equals(addr)) return client.destroy();
      const http = net.connect(origin, loopback);
      http.on("error", () => client.destroy());
      client.on("close", () => http.destroy());
      http.write(plain.subarray(addr.length));
      client.pipe(rx).pipe(http);
      const iv = randomBytes(ivSize);
      client.write(iv);
      http.pipe(cipher(createCipheriv, iv)).pipe(client);
    }
    client.on("data", readHead);
  }).listen(port, loopback);

  const udp = dgram.createSocket("udp4");
  udp.on("message", (packet, peer) => {
    if (packet.length < ivSize + 7) return;
    const rx = cipher(createDecipheriv, packet.subarray(0, ivSize));
    const plain = rx.update(packet.subarray(ivSize));
    if (!plain.subarray(0, 5).equals(addr.subarray(0, 5))) return;
    const iv = randomBytes(ivSize);
    const tx = cipher(createCipheriv, iv);
    udp.send(Buffer.concat([iv, tx.update(plain)]), peer.port, peer.address);
  });
  udp.bind(port, loopback);
}
