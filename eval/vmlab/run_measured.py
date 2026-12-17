#!/usr/bin/env python3
"""Run a single command inside a lab VM and record accurate monotonic timing and Peak RSS."""
import json
import os
import resource
import re
import subprocess
import sys
import time


def main():
    if len(sys.argv) < 5:
        print("Usage: run_measured.py <ready_regex_or_empty> <timeout_s> <log_path> -- <cmd...>", file=sys.stderr)
        sys.exit(2)

    ready_pat = sys.argv[1]
    timeout_s = float(sys.argv[2])
    log_path = sys.argv[3]
    try:
        sep_idx = sys.argv.index("--")
    except ValueError:
        print("Missing '--' separator before command", file=sys.stderr)
        sys.exit(2)

    cmd = sys.argv[sep_idx + 1:]
    ready_re = re.compile(ready_pat, re.IGNORECASE) if ready_pat else None

    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    log_f = open(log_path, "wb")

    # Wait on usage before/after so ru_maxrss belongs to the child
    t0_ns = time.monotonic_ns()
    ready_ns = None
    timed_out = False

    if ready_re is not None:
        # Use stdbuf -oL via pipe so ready marker is caught immediately when flushed
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        deadline = time.monotonic() + timeout_s
        # Non-blocking read loop so partial lines flush immediately
        import selectors
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        buf = b""
        eof = False
        while not eof:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                proc.kill()
                break
            events = sel.select(timeout=min(0.1, rem))
            if not events:
                if proc.poll() is not None:
                    # Drain any trailing bytes before exiting
                    try:
                        tail = os.read(fd, 65536)
                        if tail:
                            log_f.write(tail)
                            log_f.flush()
                            if ready_ns is None:
                                buf += tail
                    except BlockingIOError:
                        pass
                    break
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                eof = True
                break
            log_f.write(chunk)
            log_f.flush()
            if ready_ns is None:
                buf += chunk
                text = buf.decode("utf-8", errors="replace")
                if ready_re.search(text):
                    ready_ns = time.monotonic_ns()
                    for line in text.splitlines():
                        if ready_re.search(line):
                            print(f"READY_LINE:{line}", flush=True)
                            break
        if ready_ns is None and buf:
            text = buf.decode("utf-8", errors="replace")
            if ready_re.search(text):
                ready_ns = time.monotonic_ns()
                for line in text.splitlines():
                    if ready_re.search(line):
                        print(f"READY_LINE:{line}", flush=True)
                        break
        sel.close()
        proc.wait()
    else:
        proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait()

    t1_ns = time.monotonic_ns()
    log_f.close()

    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    peak_rss_kib = int(ru.ru_maxrss)

    startup_ms = (ready_ns - t0_ns) / 1e6 if ready_ns is not None else None
    total_ms = (t1_ns - t0_ns) / 1e6
    out = {
        "exit_code": int(proc.returncode if proc.returncode is not None else -1),
        "timed_out": timed_out,
        "startup_ms": round(startup_ms, 3) if startup_ms is not None else None,
        "total_ms": round(total_ms, 3),
        "peak_rss_kib": peak_rss_kib,
    }
    print("METRICS_JSON:" + json.dumps(out), flush=True)
    if timed_out or proc.returncode != 0:
        sys.exit(proc.returncode if (proc.returncode and proc.returncode != 0) else 124)


if __name__ == "__main__":
    main()
