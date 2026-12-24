// Two endpoints on one target.
//   /decode -- batch brotliDecompress. Used for sensor reachability tests
//              (outcomes 1 and 3). Errors are caught; Node survives.
//   /crash  -- streaming createBrotliDecompress piped from req with NO
//              error handler, matching syrex1013's server-crash.js shape.
//              Used for the CVE-driven crash test (outcome 2). An OOB
//              write that lands on ringbuffer dereferences on the next
//              chunk and SIGSEGVs the worker.
const http = require('http');
const zlib = require('zlib');
const PORT = Number(process.env.PORT) || 3000;

// Handler kept so the exit code reports exactly what killed the worker.
//   139 = native SIGSEGV (what we'd see if ringbuffer OOB-deref ever fires)
//   137 = brotli stream emitted an error that nothing handled
process.on('uncaughtException', (err) => {
  console.error('[!] uncaughtException:', err && err.message);
  process.exit(137);
});

http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    res.setHeader('content-type', 'application/json');
    return res.end(JSON.stringify({node: process.version, pid: process.pid}));
  }

  if (req.method === 'POST' && req.url === '/decode') {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      zlib.brotliDecompress(body, { maxOutputLength: 64 * 1024 * 1024 },
        (err, out) => {
          if (err) {
            res.statusCode = 400;
            return res.end(JSON.stringify({ok:false, err: err.code||err.message}));
          }
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ok:true, decoded_len: out.length}));
        });
    });
    return;
  }

  if (req.method === 'POST' && req.url === '/crash') {
    // Matches syrex1013/CVE-2026-111497-node2shell server-crash.js shape:
    // streaming brotli decoder with NO 'error' handler. A format error from
    // the CVE-adjacent state corruption propagates as a stream error that
    // Node turns into an uncaughtException, our handler above terminates
    // the process. On brotli 1.2.0 bundles this path can reach an actual
    // SIGSEGV via ringbuffer OOB; on 1.1.0 (Node 22.22.0) the decoder
    // format-errors at BLOCK_LENGTH_2 before the OOB write lands, and the
    // crash is purely via the unhandled stream error.
    const decomp = zlib.createBrotliDecompress();
    decomp.on('data', () => {});
    decomp.on('end', () => { try { res.end('{"ok":true}'); } catch(_){} });
    req.pipe(decomp);
    return;
  }

  res.statusCode = 404; res.end('nope\n');
}).listen(PORT, () => console.log(`node2shell-lab listening ${PORT}`));
