// A server in between that can go away, for ConflictUITests (the app offline, the test still online):
//
//     node offline-proxy.mjs 8092 http://127.0.0.1:8091
//
// GET /__down closes every connection and refuses new ones, GET /__up lets them through again.
// GET /__lose/<status>: the server gets the next change to an item, but its answer is dropped: the
// app sees <status> instead, or for 0 a connection that broke.
// GET /__cut: the next change to an existing item never arrives, and the proxy is down from then on.
import http from "node:http";
import net from "node:net";

const port = Number(process.argv[2]);
const target = new URL(process.argv[3]);
let down = false;
let lose = null;
let cut = false;
const open = new Set();

const server = http.createServer((req, res) => {
  if (req.url === "/__down" || req.url === "/__up") {
    down = req.url === "/__down";
    cut = false;
    res.end("ok");
    if (down) for (const s of open) if (s !== req.socket) s.destroy();
    return;
  }
  if (req.url === "/__cut") {
    cut = true;
    return res.end("ok");
  }
  if (cut && req.method === "PUT" && /^\/api\/items\/[^/]+$/.test(req.url)) {
    down = true;
    cut = false;
    for (const s of open) s.destroy();
    return;
  }
  if (req.url.startsWith("/__lose/")) {
    lose = Number(req.url.slice(8));
    return res.end("ok");
  }
  if (down) return req.socket.destroy();
  const lost = lose !== null && req.method !== "GET" && req.url.startsWith("/api/items") ? lose : null;
  if (lost !== null) lose = null;
  const out = http.request({ host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers }, (answer) => {
    if (lost !== null) {
      console.log(`${req.method} ${req.url.split("?")[0]}: ${answer.statusCode}, answered ${lost}`);
      answer.resume();
      return answer.on("end", () => (lost ? res.writeHead(lost).end() : req.socket.destroy()));
    }
    res.writeHead(answer.statusCode, answer.headers);
    answer.pipe(res);
  });
  out.on("error", () => req.socket.destroy());
  req.pipe(out);
});
server.on("connection", (s) => {
  open.add(s);
  s.on("close", () => open.delete(s));
  s.on("error", () => {});
});
// Live sync (WebSocket).
server.on("upgrade", (req, s, head) => {
  if (down) return s.destroy();
  const out = net.connect(Number(target.port), target.hostname, () => {
    let text = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) text += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    out.write(text + "\r\n");
    out.write(head);
    out.pipe(s);
    s.pipe(out);
  });
  out.on("error", () => s.destroy());
  out.on("close", () => s.destroy());
  s.on("close", () => out.destroy());
});
server.listen(port, "127.0.0.1");
