"""Measure only the release gateway; clients/upstream run in separate processes."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Counters(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_ulong), ('faults', ctypes.c_ulong)] + [
        (name, ctypes.c_size_t) for name in
        ['peak_ws', 'ws', 'peak_paged', 'paged', 'peak_nonpaged', 'nonpaged', 'private', 'peak_private']]


def memory(proc):
    if os.name == 'nt':
        data = Counters()
        data.cb = ctypes.sizeof(data)
        fn = ctypes.windll.psapi.GetProcessMemoryInfo
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_ulong]
        if not fn(int(proc._handle), ctypes.byref(data), data.cb):
            raise ctypes.WinError()
        return data.ws, data.peak_ws, data.peak_private
    fields = dict(line.split(':', 1) for line in Path(f'/proc/{proc.pid}/status').read_text().splitlines())
    return int(fields['VmRSS'].split()[0]) * 1024, int(fields['VmHWM'].split()[0]) * 1024, 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--concurrency', type=int, default=450)
    parser.add_argument('--limit-mib', type=float, default=25)
    parser.add_argument('--check-peak', action='store_true',
                        help='check lifetime peak RSS instead of mean RSS during load')
    parser.add_argument('--upstream-pool-max-idle', type=int, default=32)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.concurrency <= 0 or args.seconds <= 0 or args.limit_mib <= 0:
        parser.error('concurrency, seconds, and limit-mib must be positive')
    if args.upstream_pool_max_idle is not None and args.upstream_pool_max_idle < 0:
        parser.error('upstream-pool-max-idle must not be negative')
    helper = Path(__file__).with_name('bench_load.cjs')
    # Provision authentication before starting the measured gateway, as in an
    # existing deployment. First-time password hashing is not proxy traffic.
    password_hash = subprocess.check_output(
        [str(args.binary.resolve()), 'passwd', 'optical-benchmark-password', '--print'],
        text=True).strip()
    upstream_port, gateway_port, admin_port = port(), port(), port()
    pool_setting = (f'upstream_pool_max_idle = {args.upstream_pool_max_idle}\n'
                    if args.upstream_pool_max_idle is not None else '')
    with tempfile.TemporaryDirectory(prefix='optical-bench-', dir=helper.parent) as tmp:
        config = Path(tmp) / 'optical.toml'
        config.write_text(f'''[server]
listen = "127.0.0.1:{gateway_port}"
admin_listen = "127.0.0.1:{admin_port}"
default_upstream = "http://127.0.0.1:{upstream_port}"
log_level = "error"
{pool_setting}[admin]
enabled = true
password_hash = {json.dumps(password_hash)}
[backpressure]
max_in_flight_per_ip = {args.concurrency * 2}
conn_per_ip = {args.concurrency * 2}
conn_burst_per_sec = {args.concurrency * 4}
''', encoding='utf-8')
        processes = []
        try:
            upstream = subprocess.Popen(['node', str(helper), 'upstream', str(upstream_port)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True)
            processes.append(upstream)
            assert upstream.stdout.readline().strip() == 'ready'
            with (Path(tmp) / 'gateway.log').open('w', encoding='utf-8') as log:
                gateway_env = os.environ.copy()
                gateway_env['RUST_LOG'] = 'error'
                gateway = subprocess.Popen([str(args.binary.resolve()), '-c', str(config), 'run'],
                                           stdout=log, stderr=log, env=gateway_env)
                processes.append(gateway)
                peak = private_peak = 0
                for _ in range(200):
                    if gateway.poll() is not None:
                        raise RuntimeError((Path(tmp) / 'gateway.log').read_text(encoding='utf-8'))
                    try:
                        with socket.create_connection(('127.0.0.1', gateway_port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError('Gateway did not become ready')
                baseline, peak, private_peak = memory(gateway)
                load = subprocess.Popen(['node', str(helper), 'load', str(gateway_port),
                                         str(args.concurrency), str(args.seconds)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                processes.append(load)
                rss_sum = sample_count = 0
                while load.poll() is None:
                    current, high, private = memory(gateway)
                    rss_sum += current
                    sample_count += 1
                    peak = max(peak, high)
                    private_peak = max(private_peak, private)
                    time.sleep(.01)
                stdout, stderr = load.communicate()
                if stderr:
                    print(stderr)
                _, high, private = memory(gateway)
                peak = max(peak, high)
                private_peak = max(private_peak, private)
                result = json.loads(stdout)
                upstream.stdin.write('stats\n')
                upstream.stdin.flush()
                result['upstream_connection_stats'] = json.loads(upstream.stdout.readline())
                mean_rss = rss_sum / max(sample_count, 1)
                checked_memory = peak if args.check_peak else mean_rss
                result.update(concurrency=args.concurrency, response_bytes=1024,
                              upstream_pool_max_idle=args.upstream_pool_max_idle,
                              admin_auth_enabled=True,
                              requested_seconds=args.seconds, baseline_rss_mib=baseline / 2**20,
                              mean_rss_mib=mean_rss / 2**20,
                              peak_rss_mib=peak / 2**20,
                              peak_private_mib=private_peak / 2**20 if os.name == 'nt' else None,
                              limit_mib=args.limit_mib, platform=os.name,
                              checked_memory_metric='peak_rss' if args.check_peak else 'mean_rss',
                              passed=load.returncode == 0 and sample_count > 0
                              and checked_memory <= args.limit_mib * 2**20)
                args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
                print(json.dumps(result, indent=2), flush=True)
                return 0 if result['passed'] else 1
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=10)


if __name__ == '__main__':
    raise SystemExit(main())
