"""Measure fresh CLI processes against synthetic local data, without model calls."""
import argparse
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter_ns

CASES = (
    ("--version",),
    ("--help",),
    ("-h",),
    ("auth", "--help"),
    ("security", "status"),
    ("security", "network"),
    ("security", "diagnose"),
    ("security", "audit-log"),
)


def fixture(root):
    profile = root / "profile"
    profile.mkdir(mode=0o700)
    path = profile / "network-audit.jsonl"
    with path.open("xb") as log:
        path.chmod(0o600)
        for i in range(8000):
            log.write((f'{{"timestamp":{1700000000+i},"host":"api{i%8}.example.org",'
                       '"purpose":"model","kib":10,"decision":"allowed",'
                       '"authenticated":false}\n').encode("ascii"))
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("Synthetic log exceeds the 1 MiB limit")
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH", "COMSPEC", "LANG") if k in os.environ}
    env.update(HOME=str(root), USERPROFILE=str(root), CLAUDE_CONFIG_DIR=str(profile),
               XDG_CONFIG_HOME=str(root), TEMP=str(root), TMP=str(root), TMPDIR=str(root),
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    return {"env": env, "cwd": root, "stdin": subprocess.DEVNULL}


if sys.platform == "win32":
    import ctypes as ct
    from ctypes import wintypes as wt

    class MemoryCounters(ct.Structure):
        _fields_ = [("cb", wt.DWORD), ("faults", wt.DWORD), ("peak", ct.c_size_t),
                    ("remaining", ct.c_size_t * 7)]

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
    kernel.OpenProcess.restype = wt.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = (wt.HANDLE, ct.POINTER(MemoryCounters), wt.DWORD)
    kernel.CloseHandle.argtypes = (wt.HANDLE,)

    def wait_and_measure(child):
        # Popen retains the process object after exit. Read the OS high-water
        # mark so even a command that exits between samples is counted.
        child.wait(timeout=30)
        end = perf_counter_ns()
        handle = kernel.OpenProcess(0x1000, False, child.pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            raise ct.WinError(ct.get_last_error())
        try:
            mem = MemoryCounters()
            mem.cb = ct.sizeof(mem)
            if not kernel.K32GetProcessMemoryInfo(handle, ct.byref(mem), mem.cb):
                raise ct.WinError(ct.get_last_error())
            return end, mem.peak
        finally:
            kernel.CloseHandle(handle)
else:
    import signal

    def timed_out(*_):
        raise subprocess.TimeoutExpired("benchmark", 30)

    def wait_and_measure(child):
        signal.alarm(30)
        try:
            _, status, usage = os.wait4(child.pid, 0)
            end = perf_counter_ns()
        finally:
            signal.alarm(0)
        child.returncode = os.waitstatus_to_exitcode(status)
        return end, usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def measure(command, options):
    start = perf_counter_ns()
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, **options) as child:
        try:
            end, peak = wait_and_measure(child)
        except BaseException:
            if child.returncode is None:
                child.kill()
            raise
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, command)
    if not peak:
        raise RuntimeError("Peak memory counters unavailable")
    return (end - start) / 1_000_000, peak / 1024**2


def benchmark(binaries, runs, options):
    print("command\tbinary\tmedian ms\tmedian peak MiB")
    for args in CASES:
        commands = [[str(binary), *args] for binary in binaries]
        # Warm the file cache and check observable behavior outside timing.
        outputs = [subprocess.run(cmd, **options, capture_output=True, timeout=30, check=True)
                   for cmd in commands]
        if not outputs[0].stdout or any((r.stdout, r.stderr) != (outputs[0].stdout, outputs[0].stderr)
                                        for r in outputs):
            raise ValueError(f"Missing or changed output for {args}")
        if args == ("security", "audit-log") and len(outputs[0].stdout.splitlines()) != 8000:
            raise ValueError("Benchmark log was not read in full")
        samples = [[] for _ in commands]
        for i in range(runs):
            for j in range(len(commands)):
                index = (i + j) % len(commands)
                samples[index].append(measure(commands[index], options))
        for binary, rows in zip(binaries, samples):
            elapsed, memory = zip(*rows)
            print(f"{' '.join(args)}\t{binary.name}\t{median(elapsed):.2f}\t{median(memory):.2f}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, nargs="+")
    parser.add_argument("--runs", type=int, default=20)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    if sys.platform != "win32":
        signal.signal(signal.SIGALRM, timed_out)
    with tempfile.TemporaryDirectory(prefix="dario-bench-") as directory:
        benchmark([p.resolve(strict=True) for p in args.binaries], args.runs, fixture(Path(directory).resolve()))
