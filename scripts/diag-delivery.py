"""Diagnosis for #155, not for merging: where does eslogger's output wait?

diag-delivery.py record <folder> <event>...   (root) runs its own eslogger with
    Trapline's events, notes when each piece of output arrived, and samples the
    CPU use of eslogger and Trapline. Ends on SIGTERM.
diag-delivery.py report <folder> <trial folder>...   prints what happened in
    each trial. No paths or names, only counts and times.
"""
import ctypes, datetime, json, os, re, signal, struct, subprocess, sys, threading, time

lib = ctypes.CDLL("/usr/lib/libproc.dylib")
class TB(ctypes.Structure):
    _fields_ = [("n", ctypes.c_uint32), ("d", ctypes.c_uint32)]
tb = TB(); ctypes.CDLL(None).mach_timebase_info(ctypes.byref(tb))
NAMES = {"user": 0, "system": 1, "q_default": 18, "q_maint": 19, "q_background": 20, "q_utility": 21,
         "q_initiated": 23, "q_interactive": 24, "runnable": 34}

def usage(pid):
    """Milliseconds of CPU time so far, in all, by QoS, and runnable: running or waiting for a CPU."""
    buf = ctypes.create_string_buffer(512)
    if lib.proc_pid_rusage(pid, 4, buf):
        return None
    v = struct.unpack_from("<35Q", buf.raw, 16)
    return {k: v[i] * tb.n / tb.d / 1e6 for k, i in NAMES.items()}

def pids(pattern):
    out = subprocess.run(["/usr/bin/pgrep", "-f", pattern], capture_output=True, text=True).stdout
    return [int(x) for x in out.split()]

def record(folder, events):
    p = subprocess.Popen(["/usr/bin/eslogger", *events], stdout=subprocess.PIPE, start_new_session=True)
    time.sleep(2)
    watch = {"ours": p.pid}
    for pid in pids("^/usr/bin/eslogger"):
        if pid != p.pid: watch["traplines"] = pid
    for pid in pids("trapline daemon"): watch["trapline"] = pid
    print("watching", sorted(watch), flush=True)
    stop = threading.Event()
    def stopper(*_):
        stop.set(); os.killpg(p.pid, signal.SIGTERM)
    signal.signal(signal.SIGTERM, stopper)
    def sample():
        with open(f"{folder}/usage.jsonl", "w") as f:
            while not stop.is_set():
                f.write(json.dumps({"t": time.time(), **{k: usage(v) for k, v in watch.items()}}) + "\n")
                time.sleep(0.02)
    threading.Thread(target=sample, daemon=True).start()
    fd = p.stdout.fileno()
    with open(f"{folder}/raw.jsonl", "wb") as raw, open(f"{folder}/reads.txt", "w") as idx:
        while True:
            b = os.read(fd, 1 << 20)
            if not b: break
            raw.write(b); idx.write(f"{time.time():.6f} {len(b)}\n")
    p.wait()

TIME = re.compile(rb'"time":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d+)Z"')
TYPE = re.compile(rb'"event":\{"(\w+)"')
secs = {}
def when(line):
    m = TIME.search(line)
    if not m: return None
    s = m.group(1)
    if s not in secs:
        secs[s] = datetime.datetime.fromisoformat(s.decode() + "+00:00").timestamp()
    return secs[s] + float(b"0." + m.group(2))

def lines(folder):
    """(read at, event time, size, type) of every line."""
    out = []; rest = b""
    with open(f"{folder}/raw.jsonl", "rb") as raw, open(f"{folder}/reads.txt") as idx:
        for l in idx:
            t, n = l.split()
            parts = (rest + raw.read(int(n))).split(b"\n"); rest = parts.pop()
            for p in parts:
                e = when(p); m = TYPE.search(p)
                if e: out.append((float(t), e, len(p), m.group(1).decode() if m else "?"))
    return out

def report(folder, trials):
    all_lines = lines(folder)
    use = [json.loads(l) for l in open(f"{folder}/usage.jsonl")]
    print(len(all_lines), "lines,", len(use), "samples")
    for d in trials:
        name = os.path.basename(d.rstrip("/"))
        r = next(json.loads(l) for l in open(os.path.join(os.path.dirname(d.rstrip("/")), "results.jsonl")) if json.loads(l)["trial"] == name)
        start = os.stat(f"{d}/steps/start").st_mtime
        touch = start + (r["first_touch_ms"] or 0) / 1000
        end = touch + (r["latency_ms"] or 500) / 1000
        print(f'\n== {name}: Trapline got it after {r["delivery_ms"]} ms, frozen {r["stealer_frozen_ms"]} ms after the start')
        here = [x for x in all_lines if start - 0.3 <= x[1] <= end + 0.3]
        mine = min((x for x in here if x[1] >= touch - 0.0005), key=lambda x: x[1], default=None)
        if mine: print(f"   the second eslogger delivered an event of that moment after {(mine[0]-mine[1])*1000:.1f} ms")
        types = {}
        for x in here: types[x[3]] = types.get(x[3], 0) + 1
        print("   events:", dict(sorted(types.items(), key=lambda kv: -kv[1])[:6]))
        step = max(0.05, (end - start + 0.4) / 24)
        print("   ms since start | happened | delivered  KB | delivered ones' age ms, min..max")
        t = start - 0.2
        while t < end + 0.2:
            hap = sum(t <= x[1] < t + step for x in here)
            got = [x for x in here if t <= x[0] < t + step]
            age = f"{min((x[0]-x[1])*1000 for x in got):.0f}..{max((x[0]-x[1])*1000 for x in got):.0f}" if got else "-"
            print(f"   {(t-start)*1000:14.0f} | {hap:8} | {len(got):9} {sum(x[2] for x in got)/1000:5.0f} | {age}")
            t += step
        span = [u for u in use if touch <= u["t"] <= end]
        if len(span) > 1:
            a, b = span[0], span[-1]; ms = (b["t"] - a["t"]) * 1000
            gap = max(y["t"] - x["t"] for x, y in zip(span, span[1:])) * 1000
            print(f"   from touch to freeze, {ms:.0f} ms of samples (longest gap {gap:.0f}):")
            for who in ("traplines", "ours", "trapline"):
                if a.get(who) and b.get(who):
                    print(f"     {who:10}", {k: round(b[who][k] - a[who][k], 1) for k in NAMES if b[who][k] - a[who][k] >= 0.05})
    ages = sorted((x[0] - x[1]) * 1000 for x in all_lines)
    if ages: print("\nall lines' age ms: p50 %.1f p90 %.1f p99 %.1f max %.1f" % tuple(ages[min(len(ages) - 1, int(len(ages) * q))] for q in (.5, .9, .99, 1)))

if __name__ == "__main__":
    {"record": record, "report": report}[sys.argv[1]](sys.argv[2], sys.argv[3:])
