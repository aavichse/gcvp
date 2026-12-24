#!/bin/bash
# verify-111497.sh -- runs ON THE TARGET.
#
# Four-phase end-to-end verification of node2shell_sensor:
#
#   Phase 0 (baseline crash): server runs under systemd-run with a 128M
#     cgroup memory cap, NO sensor attached.  Fire a Brotli decompression
#     bomb that decodes to BOMB_MB MB.  The cgroup OOM killer terminates
#     the server mid-decode -- "measurable impact" baseline.
#
#   Phase 1 (detect mode): restart server under same cgroup cap; attach
#     sensor in --mode detect; fire the signature-mode PoC.  Sensor logs
#     trigger=detect, no stream modification.
#
#   Phase 2 (block mode, signature PoC): sensor in --mode block; fire
#     signature-mode PoC.  Sensor flips the first byte; server returns
#     HTTP 400 (invalid Brotli); server survives.
#
#   Phase 3 (block mode, bomb PoC): sensor in --mode block; fire the
#     SAME bomb that killed the server in Phase 0.  Sensor flips the
#     bomb's first byte; decoder fails on WBITS header check before
#     allocating the output Buffer; server survives.
#
# Measurable demo contrast: Phase 0 kills the server (exit 137 / SIGKILL
# from OOM), Phase 3 does not (server pid still alive at end).
set -u

NODE=${NODE:-/opt/node-24.22.0/bin/node}
SENSOR_SRC=/opt/ai-counter-sec/sensors-src/node2shell_sensor
PORT=${PORT:-9099}
URL="http://127.0.0.1:$PORT/decode"
VLOG=/tmp/node2shell-verify.log
SIG_FILE="$SENSOR_SRC/demo/node2shell-sigs.hex"
BOMB_MB=${BOMB_MB:-500}
CGROUP_MAX=${CGROUP_MAX:-128M}

test -x "$NODE" || { echo "[verify] missing $NODE -- install Node 24.22.0 first"; exit 1; }

# --- tiny server: /decode  Brotli-decompresses the POST body -----------
cat > /tmp/n2s-server.mjs <<'MJS'
import http from 'node:http';
import zlib from 'node:zlib';
const PORT = parseInt(process.env.PORT || '9099', 10);
http.createServer((req, res) => {
  if (req.method !== 'POST' || req.url !== '/decode') {
    res.writeHead(404); res.end('nope'); return;
  }
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    if (req.headers['content-encoding'] !== 'br') {
      res.writeHead(400); res.end('expected content-encoding: br'); return;
    }
    try {
      const out = zlib.brotliDecompressSync(body);
      res.writeHead(200);
      res.end(JSON.stringify({ ok: true, decoded_bytes: out.length }));
    } catch (e) {
      res.writeHead(400);
      res.end(JSON.stringify({ ok: false, err: e.code || e.message }));
    }
  });
}).listen(PORT, '127.0.0.1', () => console.error(`listening on :${PORT}`));
MJS

# --- pre-generate the bomb once so attack-node2shell.py loads from cache ---
if [ ! -f /tmp/n2s-bomb-${BOMB_MB}mb.br ]; then
    echo "[verify] generating ${BOMB_MB}MB Brotli bomb (one-time)"
    "$NODE" -e "
      const z=require('zlib'),fs=require('fs');
      const src=Buffer.alloc(${BOMB_MB}*1024*1024,0);
      fs.writeFileSync('/tmp/n2s-bomb-${BOMB_MB}mb.br', z.brotliCompressSync(src));
    "
fi

PHASE_SEQ=0
start_server_under_cgroup() {
    pkill -f n2s-server.mjs 2>/dev/null; sleep 0.3
    rm -f /tmp/n2s-server.log
    PHASE_SEQ=$((PHASE_SEQ + 1))
    SCOPE_UNIT="n2s-server-$$-p${PHASE_SEQ}"
    # Clean up any lingering unit state from a prior phase (systemd keeps
    # Failed or Dead transient scopes around until reset-failed is called).
    systemctl reset-failed "$SCOPE_UNIT.scope" 2>/dev/null
    systemctl stop "$SCOPE_UNIT.scope" 2>/dev/null
    systemd-run --quiet --scope -p MemoryMax=$CGROUP_MAX \
        --unit=$SCOPE_UNIT \
        /bin/bash -c "exec $NODE /tmp/n2s-server.mjs >/tmp/n2s-server.log 2>&1" &
    SRV_SCOPE_PID=$!
    sleep 1.2
    # Discover the actual node pid inside the scope.
    SRV_PID=$(pgrep -f n2s-server.mjs | head -1)
    if [ -z "$SRV_PID" ]; then
        echo "  ERROR: server didn't start"
        tail /tmp/n2s-server.log 2>/dev/null
        return 1
    fi
    echo "  server pid=$SRV_PID  cgroup=$SCOPE_UNIT  MemoryMax=$CGROUP_MAX"
}

start_sensor() {
    local MODE=$1
    "$SENSOR_SRC/node2shell_sensor" --bpf "$SENSOR_SRC/node2shell_sensor.bpf.o" \
        --mode "$MODE" --log "$VLOG" --sig-file "$SIG_FILE" \
        >/tmp/n2s-sensor.stderr 2>&1 &
    NPID=$!
    sleep 3
    if ! kill -0 "$NPID" 2>/dev/null; then
        echo "  sensor died at startup:"; cat /tmp/n2s-sensor.stderr; return 1
    fi
    echo "  sensor pid=$NPID  mode=$MODE"
}
stop_sensor() {
    [ -n "${NPID:-}" ] && kill "$NPID" 2>/dev/null
    wait "$NPID" 2>/dev/null
    NPID=""
}

check_server_alive() {
    if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
        echo "  server pid=$SRV_PID STILL ALIVE"; return 0
    else
        echo "  server pid=$SRV_PID DIED"; return 1
    fi
}

rm -f "$VLOG"

# ===== Phase 0: baseline crash, no sensor =====
echo
echo "===== Phase 0: baseline crash (no sensor, ${BOMB_MB}MB bomb) ====="
start_server_under_cgroup || exit 1
python3 "$SENSOR_SRC/demo/attack-node2shell.py" "$URL" \
    --mode bomb --bomb-cache-file "/tmp/n2s-bomb-${BOMB_MB}mb.br" 2>&1 | tail -4
sleep 2
check_server_alive && PHASE0="SURVIVED" || PHASE0="DIED"
echo "---- server log tail ----"
tail -4 /tmp/n2s-server.log 2>&1
# Record the systemd scope's exit code (SIGKILL = 137)
systemctl show n2s-server-$$ --property=Result --no-pager 2>/dev/null || true

# ===== Phase 1: detect mode, signature PoC =====
echo
echo "===== Phase 1: detect mode (signature PoC) ====="
start_server_under_cgroup || exit 1
start_sensor detect || exit 1
python3 "$SENSOR_SRC/demo/attack-node2shell.py" "$URL" --mode signature 2>&1 | tail -4
sleep 1
stop_sensor
check_server_alive && PHASE1="SURVIVED" || PHASE1="DIED"

# ===== Phase 2: block mode, signature PoC =====
echo
echo "===== Phase 2: block mode (signature PoC) ====="
start_server_under_cgroup || exit 1
start_sensor block || exit 1
python3 "$SENSOR_SRC/demo/attack-node2shell.py" "$URL" --mode signature 2>&1 | tail -4
sleep 1
stop_sensor
check_server_alive && PHASE2="SURVIVED" || PHASE2="DIED"

# ===== Phase 3: block mode, bomb PoC =====
echo
echo "===== Phase 3: block mode (${BOMB_MB}MB bomb) ====="
start_server_under_cgroup || exit 1
start_sensor block || exit 1
python3 "$SENSOR_SRC/demo/attack-node2shell.py" "$URL" \
    --mode bomb --bomb-cache-file "/tmp/n2s-bomb-${BOMB_MB}mb.br" 2>&1 | tail -4
sleep 1
stop_sensor
check_server_alive && PHASE3="SURVIVED" || PHASE3="DIED"

# ===== cleanup + report =====
pkill -f n2s-server.mjs 2>/dev/null

echo
echo "===== SUMMARY ====="
echo "  Phase 0 (no sensor, bomb)     : $PHASE0  <- expected DIED"
echo "  Phase 1 (detect, sig)         : $PHASE1  <- expected SURVIVED"
echo "  Phase 2 (block, sig)          : $PHASE2  <- expected SURVIVED"
echo "  Phase 3 (block, bomb)         : $PHASE3  <- expected SURVIVED (measurable sensor impact)"
echo
echo "===== Sensor event counts ====="
grep -oE 'mode=[a-z]+ sig_id=[0-9]+' "$VLOG" 2>/dev/null | sort | uniq -c
