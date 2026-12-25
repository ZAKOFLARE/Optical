// One persistent HTTP/1.1 connection per worker; validate every upstream byte.
const http = require('node:http');
const [mode, portArg, concurrencyArg, secondsArg] = process.argv.slice(2);
const payload = Buffer.alloc(1024, 120);
if (mode === 'upstream') {
  let active = 0, total = 0, peak = 0;
  const server = http.createServer((req, res) => {
    setTimeout(() => {
      res.writeHead(200, {'Content-Type': 'application/octet-stream', 'Content-Length': payload.length});
      res.end(payload);
    }, 5);
  });
  server.on('connection', socket => {
    total++;
    active++;
    peak = Math.max(peak, active);
    socket.once('close', () => active--);
  });
  require('node:readline').createInterface({input: process.stdin}).on('line', line => {
    if (line === 'stats') console.log(JSON.stringify({total_connections: total, peak_connections: peak}));
  });
  server.keepAliveTimeout = 120000;
  server.listen(Number(portArg), '127.0.0.1', () => console.log('ready'));
} else {
  const concurrency = Number(concurrencyArg), seconds = Number(secondsArg);
  const start = performance.now(), deadline = start + seconds * 1000;
  let requests = 0, errors = 0, maxEstablished = 0;
  const agent = new http.Agent({keepAlive: true, maxSockets: concurrency, maxFreeSockets: concurrency});
  const interval = setInterval(() => {
    const sockets = Object.values(agent.sockets).flat();
    maxEstablished = Math.max(maxEstablished, sockets.filter(s => !s.connecting && !s.destroyed).length);
  }, 10);
  async function worker() {
    while (performance.now() < deadline) {
      await new Promise(resolve => {
        const req = http.get({host: '127.0.0.1', port: Number(portArg), path: '/bench', agent,
          headers: {'User-Agent': 'optical-memory-bench', 'Accept-Encoding': 'identity'}}, res => {
          const chunks = [];
          res.on('data', c => chunks.push(c));
          res.on('end', () => {
            if (res.statusCode !== 200 || !Buffer.concat(chunks).equals(payload)) errors++;
            else requests++;
            resolve();
          });
          res.on('error', () => {errors++; resolve();});
        });
        req.setTimeout(10000, () => req.destroy(new Error('request timeout')));
        req.on('error', () => {errors++; resolve();});
      });
    }
  }
  Promise.all(Array.from({length: concurrency}, worker)).then(() => {
    clearInterval(interval);
    agent.destroy();
    const elapsed = (performance.now() - start) / 1000;
    console.log(JSON.stringify({requests, errors, max_established_connections: maxEstablished,
      elapsed_seconds: elapsed, requests_per_second: requests / elapsed}));
    process.exitCode = errors || maxEstablished !== concurrency ? 1 : 0;
  });
}
