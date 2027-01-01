"""Diagnosis for #155, not for merging: does eslogger keep up better without
close events? Runs either or both (WHICH) with trivial readers, all: Trapline's
events, noclose: the same without close, and prints how old each one's lines are.
usage: (root) diag-compare.py record <folder> <seconds> <event>... | report <folder>"""
import importlib, json, os, re, signal, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(__file__))
d = importlib.import_module("diag-delivery")
EXE = re.compile(rb'"executable":\{.*?"path":"([^"]+)"')

def run(folder, name, events, stop):
    os.makedirs(f"{folder}/{name}")
    p = subprocess.Popen(["/usr/bin/eslogger", *events], stdout=subprocess.PIPE, start_new_session=True)
    def read():
        fd = p.stdout.fileno()
        with open(f"{folder}/{name}/raw.jsonl", "wb") as raw, open(f"{folder}/{name}/reads.txt", "w") as idx:
            while b := os.read(fd, 1 << 20):
                raw.write(b); idx.write(f"{time.time():.6f} {len(b)}\n")
    t = threading.Thread(target=read); t.start()
    return p, t

def record(folder, seconds, events):
    stop = threading.Event()
    both = {"all": events, "noclose": [e for e in events if e != "close"]}
    both = {n: both[n] for n in os.environ["WHICH"].split()}
    ps = {n: run(folder, n, e, stop) for n, e in both.items()}
    end = time.time() + float(seconds)
    with open(f"{folder}/usage.jsonl", "w") as f:
        while time.time() < end:
            f.write(json.dumps({"t": time.time(), **{n: d.usage(p.pid) for n, (p, _) in ps.items()}}) + "\n")
            time.sleep(0.05)
    for p, t in ps.values():
        os.killpg(p.pid, signal.SIGTERM); t.join(); p.wait()

def report(folder):
    use = [json.loads(l) for l in open(f"{folder}/usage.jsonl")]
    print(f'{"":9}{"lines":>9}{"lines/s":>9}{"MB":>7}{"p50":>8}{"p90":>8}{"p99":>8}{"max":>8}  opens only: p50 p90 p99 max (age in ms)   CPU ms: used, waited for')
    have = [n for n in ("all", "noclose") if os.path.isdir(f"{folder}/{n}")]
    for n in have:
        L = d.lines(f"{folder}/{n}")
        span = max(x[1] for x in L) - min(x[1] for x in L)
        q = lambda a: [round(a[min(len(a) - 1, int(len(a) * p))], 1) for p in (.5, .9, .99, 1)]
        ages = q(sorted((x[0] - x[1]) * 1000 for x in L)); opens = q(sorted((x[0] - x[1]) * 1000 for x in L if x[3] == "open"))
        a, b = use[0][n], use[-1][n]; cpu = b["user"] + b["system"] - a["user"] - a["system"]
        print(f'{n:9}{len(L):>9}{len(L)/span:>9.0f}{sum(x[2] for x in L)/1e6:>7.0f}' + "".join(f"{x:>8}" for x in ages), " ", opens, f'  {cpu:.0f}, {b["runnable"]-a["runnable"]-cpu:.0f}',
              {k: round(b[k] - a[k]) for k in d.NAMES if k.startswith("q_") and b[k] - a[k] > 1})
    who = {}
    for l in open(f"{folder}/{have[0]}/raw.jsonl", "rb"):
        m = EXE.search(l)
        if m:
            k = os.path.basename(m.group(1).decode(errors="replace").replace("\\/", "/")); who[k] = who.get(k, 0) + 1
    total = sum(who.values())
    print("busiest programs, % of lines:", ", ".join(f"{k} {v*100/total:.0f}" for k, v in sorted(who.items(), key=lambda kv: -kv[1])[:10]))

if __name__ == "__main__":
    if sys.argv[1] == "record": record(sys.argv[2], sys.argv[3], sys.argv[4:])
    else: report(sys.argv[2])
