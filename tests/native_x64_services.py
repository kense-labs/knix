"""Exercise the same Debian x86-64 daemons on Linux (bwrap) and Knix.

Use a disposable port on the local loopback interface. No existing database,
nginx configuration, or user data is read. PostgreSQL 15 creates a fresh
cluster. A service must answer requests AND terminate cleanly to pass.
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import platform
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from native_x64_host import identify

PROGRAMS = {
    "postgres": "usr/lib/postgresql/15/bin/postgres",
    "nginx": "usr/sbin/nginx",
    "node": "usr/bin/node",
    "redis": "usr/bin/redis-server",
}
PG = r"""
set -eu
export PATH=/usr/lib/postgresql/15/bin:/usr/bin:/bin
export PGHOST=127.0.0.1 PGPORT=$1 PGUSER=knix PGDATABASE=postgres
query() { psql -X -qAt -v ON_ERROR_STOP=1 -c "$1"; }
start() {
    postgres -D /work/pg -h 127.0.0.1 -p "$PGPORT" -k "" &
    server=$!
    for i in {1..45}; do
        if query 'SELECT 17+25;' 2>/work/client.err; then echo READY; return 0; fi
        kill -0 "$server" || break
        sleep 0.5
    done
    cat /work/client.err >&2
    return 1
}
stop() { kill -INT "$server"; wait "$server"; echo STOPPED; }
start
psql -X -qAt -v ON_ERROR_STOP=1 -c 'CREATE TABLE trial(v int);' \
    -c 'BEGIN; INSERT INTO trial VALUES (6); ROLLBACK;' -c 'SELECT count(*) FROM trial;'
echo ROLLBACK
query 'BEGIN; INSERT INTO trial VALUES(17); SELECT pg_sleep(1); SELECT pg_backend_pid(); COMMIT;' >/work/one &
first=$!
query 'BEGIN; INSERT INTO trial VALUES(25); SELECT pg_sleep(1); SELECT pg_backend_pid(); COMMIT;' >/work/two &
second=$!
wait "$first"
wait "$second"
query 'SELECT count(*),sum(v) FROM trial;'
stop
start
query 'SELECT count(*),sum(v) FROM trial;'
stop
"""

NGINX = """
/usr/sbin/nginx -e stderr -c /work/n.conf -p /work/ &
master=$!
while [ ! -e /work/done ] && kill -0 "$master" 2>/dev/null; do sleep 0.4; done
kill -QUIT "$master"
wait "$master"
"""
CONFIG = """daemon off;
worker_processes 2;
error_log stderr;
pid /work/nginx.pid;
events { worker_connections 64; }
http {
    log_format id "$pid";
    access_log /work/log id;
    client_body_temp_path /work/client;
    proxy_temp_path /work/proxy;
    fastcgi_temp_path /work/fast;
    scgi_temp_path /work/scgi;
    uwsgi_temp_path /work/uwsgi;
    server { listen 127.0.0.1:PORT; location / { return 200 "knix-ok"; } }
}
"""
NODE = """
const http = require('http');
let count = 0;
const server = http.createServer((req,res) => {
  res.end('knix-ok');
  if (++count === 41) server.close();
});
server.listen(PORT, '127.0.0.1');
"""


def command(args, w, shm, path, params, timeout, *, network=True, extra_env=()):
    env = ["PATH=/usr/bin:/bin:/usr/sbin", "HOME=/work", "TMPDIR=/work",
           "LC_ALL=C", "TZ=UTC", "USER=knix", *extra_env]
    if args.native:
        cmd = ["bwrap", "--die-with-parent", "--clearenv", "--ro-bind", args.rootfs / "usr", "/usr",
               "--ro-bind", args.rootfs / "etc", "/etc", "--ro-bind", args.rootfs / "lib64", "/lib64",
               "--symlink", "usr/lib", "/lib", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/sbin", "/sbin", "--proc", "/proc", "--dev", "/dev",
               "--tmpfs", "/tmp", "--bind", w, "/work", "--bind", shm, "/dev/shm", "--chdir", "/work"]
        for item in env:
            cmd.extend(["--setenv", *item.split("=", 1)])
        binary = "/work/" + path.name if isinstance(path, Path) else "/" + path
        return cmd + [binary, *params]
    cmd = [args.knix, "run", "--timeout", str(timeout * 1000), "--max-procs", "64",
           "--max-fds", "256", "--mem-limit", "1024", "--net", "loopback" if network else "offline",
           "--cwd", "/work", "--rw-dir", "/work", w, "--rw-dir", "/dev/shm", shm]
    for dest, src in [("usr", "usr"), ("bin", "usr/bin"), ("sbin", "usr/sbin"),
                      ("lib", "usr/lib"), ("lib64", "lib64"), ("etc", "etc")]:
        cmd.extend(["--ro-dir", "/" + dest, args.rootfs / src])
    for item in env:
        cmd.extend(["--env", item])
    binary = path if isinstance(path, Path) else args.rootfs / path
    return cmd + ["--", binary, *params]


def postgres(args, w, shm, port, result):
    cmd = command(args, w, shm, "usr/lib/postgresql/15/bin/initdb",
                  ["--no-locale", "-U", "knix", "-E", "UTF8", "-D", "/work/pg",
                   "-L", "/usr/share/postgresql/15"], 240)
    start = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, timeout=255)
    version = w / "pg/PG_VERSION"
    result.update(init_seconds=round(time.monotonic() - start, 3), init_rc=proc.returncode,
                  initialized=proc.returncode == 0 and version.is_file() and version.read_bytes().strip() == b"15")
    if not result["initialized"]:
        result["stderr"] = proc.stderr.decode(errors="replace")[-900:]
        return False
    cmd = command(args, w, shm, "usr/bin/bash", ["--noprofile", "--norc", "-c", PG, "test", port], 600)
    proc = subprocess.run(cmd, capture_output=True, timeout=615)
    ids = [(w / name).read_text().strip() if (w / name).exists() else "" for name in ("one", "two")]
    lines = proc.stdout.decode(errors="replace").splitlines()
    result.update(rc=proc.returncode, backend_pids=ids, stages=lines, stderr=proc.stderr.decode(errors="replace")[-1100:])
    return (proc.returncode == 0 and all(pid.isdigit() for pid in ids) and len(set(ids)) == 2
            and lines == ["42", "READY", "0", "ROLLBACK", "2|42", "STOPPED", "42", "READY", "2|42", "STOPPED"])


def http_request(port):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", "/")
        response = client.getresponse()
        if response.status != 200 or response.read() != b"knix-ok":
            raise ValueError("unexpected HTTP response")
    finally:
        client.close()


def redis_request(port, line, expected):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(line + b"\r\n")
        with conn.makefile("rb") as stream:
            if expected:
                actual = stream.read(len(expected))
                if actual != expected:
                    raise ValueError(repr(actual))
            elif stream.read(1):
                raise ValueError("Redis rejected shutdown")


def exercise(args, w, shm, port, result, restart=False):
    name = result["service"]
    binary = PROGRAMS[name]
    if name == "nginx":
        (w / "n.conf").write_text(CONFIG.replace("PORT", port))
        binary = "usr/bin/bash"
        params = ["--noprofile", "--norc", "-c", NGINX]
    elif name == "node":
        params = ["-e", NODE.replace("PORT", port)]
    else:
        params = ["--bind", "127.0.0.1", "--port", port, "--dir", "/work",
                  "--dbfilename", "data.rdb", "--logfile", "/work/redis.log", "--daemonize", "no"]
    cmd = command(args, w, shm, binary, params, 75)
    start = time.monotonic()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            while proc.poll() is None and time.monotonic() - start < 45:
                try:
                    if name == "redis":
                        redis_request(port, b"PING", b"+PONG\r\n")
                    else:
                        http_request(port)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.12)
            else:
                raise RuntimeError("daemon did not become ready")
            if name == "redis":
                if not restart:
                    redis_request(port, b"SET knix val", b"+OK\r\n")
                redis_request(port, b"GET knix", b"$3\r\nval\r\n")
                redis_request(port, b"SHUTDOWN NOSAVE" if restart else b"SHUTDOWN SAVE", b"")
            else:
                result["requests"] = 1
                time.sleep(1.5)
                with concurrent.futures.ThreadPoolExecutor(4) as pool:
                    for _ in range(5):
                        for _ in pool.map(http_request, [port] * 8):
                            result["requests"] += 1
                        time.sleep(0.3)
        except (OSError, RuntimeError, ValueError, http.client.HTTPException) as exc:
            result["error"] = str(exc)
            if proc.poll() is None and name != "nginx":
                proc.kill()
        finally:
            if name == "nginx":
                (w / "done").touch()
            try:
                _, err = proc.communicate(timeout=85)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, err = proc.communicate()
                result["error"] = "daemon shutdown timed out"
    result.update(rc=proc.returncode, stderr=err.decode(errors="replace")[-800:])
    if proc.returncode != 0 or "error" in result:
        return False
    if name == "redis":
        if restart:
            return True
        result["saved"] = (w / "data.rdb").read_bytes().startswith(b"REDIS")
        result["reloaded"] = exercise(args, w, shm, port, result, True)
        return result["saved"] and result["reloaded"]
    if name == "nginx":
        pids = (w / "log").read_text().splitlines()
        result["workers"] = {pid: pids.count(pid) for pid in set(pids)}
        if len(pids) != 41 or len(set(pids)) != 2 or not all(pid.isdigit() for pid in pids):
            return False
    return result["requests"] == 41


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--native", action="store_true")
    backend.add_argument("--knix", type=Path)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--service", choices=PROGRAMS, action="append")
    args = parser.parse_args()
    if args.native and (sys.platform != "linux" or platform.machine() != "x86_64"):
        parser.error("--native requires x86-64 Linux")
    args.rootfs = args.rootfs.resolve()
    identity = identify(args.knix)
    failed = False
    for name in args.service or PROGRAMS:
        result = dict(**identity, service=name, host=platform.system(), backend="native" if args.native else "knix", passed=False)
        start = time.monotonic()
        try:
            result["sha256"] = hashlib.sha256((args.rootfs / PROGRAMS[name]).read_bytes()).hexdigest()
            with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as shm:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = str(sock.getsockname()[1])
                test = postgres if name == "postgres" else exercise
                result["passed"] = test(args, Path(work), Path(shm), port, result)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            result["error"] = str(exc)[:350]
        result["seconds"] = round(time.monotonic() - start, 3)
        print(json.dumps(result), flush=True)
        failed |= not result["passed"]
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
