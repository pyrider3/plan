// 本地开发：静态文件 + 把 /api、/mcp 转到后端（默认 8787），模拟线上的 nginx
// 用法：node tools/devproxy.js [web 目录，默认 ./web]   然后打开 http://127.0.0.1:8765
const http = require('http'), fs = require('fs'), path = require('path');
const root = path.resolve(process.argv[2] || path.join(__dirname, '..', 'web'));
const PORT = +process.env.DEV_PORT || 8765, API = +process.env.PLAN_PORT || 8787;
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json', '.json': 'application/json' };
http.createServer((req, res) => {
  if (/^\/(api|mcp)(\/|$)/.test(req.url)) {
    const up = http.request({ host: '127.0.0.1', port: API, path: req.url, method: req.method, headers: Object.assign({}, req.headers, { 'x-real-ip': '127.0.0.1' }) }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    up.on('error', () => { res.writeHead(502); res.end(); }); req.pipe(up); return;
  }
  let f = path.join(root, path.normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)));
  if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(root, 'index.html');
  res.writeHead(200, { 'Content-Type': types[path.extname(f)] || 'application/octet-stream', 'Cache-Control': 'no-cache' }); fs.createReadStream(f).pipe(res);
}).listen(PORT, '127.0.0.1', () => console.log('http://127.0.0.1:' + PORT));
