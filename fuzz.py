import contextlib
import copy
import io
import json
import logging
import os
import random
import reprlib
import shutil
import signal
import subprocess
import sys

import constants
import parser
import scanner
import graphtaint

random.seed(2026)
logging.disable(logging.CRITICAL)      # keep fuzz inputs out of forensics.log
CALLS = 500

with open("fuzz_data/blns.json") as fh:
    NAUGHTY = json.load(fh)


# Part 1: run main.py on bad files

def generate_test_cases(seed_path="TEST_ARTIFACTS/helm.values.yaml", out_dir="fuzz_testcases"):
    with open(seed_path, "rb") as fh:
        seed = fh.read()
    naughty_yaml = "\n".join(f"user{i}:\n  password: {json.dumps(s)}" for i, s in enumerate(NAUGHTY))

    cases = {
        "tc1_invalid_utf8.yaml":     seed + b"\xff\xfe\xfd" * 100,
        "tc2_empty.yaml":            b"",
        "tc3_huge.yaml":             seed * 100,
        "tc4_nulls.yaml":            seed + b"\x00" * 1000,
        "tc5_binary.yaml":           bytes(range(256)) * 100,
        "tc6_empty_list.yaml":       b"[]\n",
        "tc7_recursive_anchor.yaml": b"--- &x\n- *x\n",                          # points to itself
        "tc8_complex_key.yaml":      b"apiVersion: v1\nkind: Pod\n? [a, b]\n: 1\n",  # non-string key
        "tc9_naughty_strings.yaml":  naughty_yaml.encode("utf-8", "surrogatepass"),
    }

    paths = []
    for name, data in cases.items():
        folder = os.path.join(out_dir, name[:-5])     # main.py takes a folder
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, name)
        with open(path, "wb") as fh:
            fh.write(data)
        paths.append(path)
        print(f"[+] wrote {path} ({len(data)} bytes)")
    return paths


def run_and_test(path):
    try:
        result = subprocess.run([sys.executable, "main.py", os.path.dirname(path)],
                                capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return ("Hang", "no exit within 60s")

    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        return ("Crash", stderr.splitlines()[-1] if stderr else f"exit {result.returncode}")
    return ("Ok", "exit 0")


# Part 2: fuzz 10 methods

with contextlib.redirect_stdout(io.StringIO()):       # parser prints a lot
    SEED = parser.getSingleDict4MultiDocs(parser.loadMultiYAML("TEST_ARTIFACTS/helm.values.yaml"))

EDGE_VALUES = [None, 0, -1, 2**64, 1.5, float("nan"), "", "A" * 100000, "\x00" * 1000,
               b"\xff\xfe\xfd" * 10, bytes(range(256)), [], {}, (), [[]], "http://example.com"]


def self_ref():
    d = {"kind": "Pod"}
    d["spec"] = d
    return d


def nested(levels):
    d = {"password": "hunter22"}
    for i in range(levels):
        d = {f"level{i}": d}
    return d


def mutate(d):
    d = copy.deepcopy(d)
    key = random.choice(list(d.keys()))
    change = random.randint(1, 4)
    if change == 1:
        d[key] = random.choice(EDGE_VALUES)
    elif change == 2:
        d[random.choice([0, None, (1, "a")])] = d.pop(key)    # non-string key
    elif change == 3:
        del d[key]
    else:
        d[key] = random.choice(NAUGHTY)
    return d


def fuzz_value():
    pick = random.randint(1, 6)
    if pick == 1:
        return random.choice(EDGE_VALUES)
    if pick == 2:
        return random.choice(NAUGHTY)
    if pick == 3:
        return mutate(SEED)
    if pick == 4:
        return {random.choice(NAUGHTY): random.choice(NAUGHTY)}
    if pick == 5:
        return random.choice([self_ref(), nested(3000)] * 5 + [{f"k{i}": i for i in range(20000)}])
    return random.choice([random.randint(-1000, 1000), {"password": "abc123"}, ("a", "b", "c"), ("a", "a", "c"),
                          {"user": (["admin"], [], [])}, "repo/" + random.choice(constants.WEIRD_PATHS),
                          {"spec": {"containers": [{"password": "hunter22"}]}}])


TARGETS = {
    "parser.checkIfWeirdYAML":        lambda v: parser.checkIfWeirdYAML(v),
    "parser.keyMiner":                lambda v: parser.keyMiner(v, "hunter22"),
    "parser.getKeyRecursively":       lambda v: parser.getKeyRecursively(v, []),
    "parser.getValuesRecursively":    lambda v: list(parser.getValuesRecursively(v)),
    "parser.getValsFromKey":          lambda v: parser.getValsFromKey(v, "password", []),
    "parser.getSingleDict4MultiDocs": lambda v: parser.getSingleDict4MultiDocs(random.choice([v, [v, v]])),
    "scanner.getItemFromSecret":      lambda v: scanner.getItemFromSecret(v, random.randint(0, 3)),
    "scanner.scanForSecrets":         lambda v: scanner.scanForSecrets(v),
    "graphtaint.constructHelmString": lambda v: graphtaint.constructHelmString(v),
    "scanner.checkIfValidSecret":     lambda v: scanner.checkIfValidSecret(v),
}


class Hang(Exception):
    pass


def on_alarm(signum, frame):
    raise Hang()


def fuzz_method(func):
    crashes = {}
    hangs = 0
    for i in range(CALLS):
        value = fuzz_value()
        signal.setitimer(signal.ITIMER_REAL, 1, 0.5)    # keeps firing in case one alarm gets ignored
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                func(value)
        except Hang:
            hangs += 1
        except Exception as e:
            msg = f"{type(e).__name__}: {str(e)[:80]}"
            if msg not in crashes:
                crashes[msg] = reprlib.repr(value)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return crashes, hangs


def main():
    os.makedirs("crashes", exist_ok=True)
    signal.signal(signal.SIGALRM, on_alarm)

    with open("crashes/report.txt", "w") as log:
        print("Part 1: running main.py on bad files")
        log.write("Part 1: running main.py on bad files\n")
        for path in generate_test_cases():
            verdict, reason = run_and_test(path)
            line = f"{verdict:6} {path}  ->  {reason}"
            print(line)
            log.write(line + "\n")
            if verdict != "Ok":
                shutil.copy(path, "crashes/")

        print(f"\nPart 2: fuzzing 10 methods, {CALLS} calls each")
        log.write(f"\nPart 2: fuzzing 10 methods, {CALLS} calls each\n")
        for name, func in TARGETS.items():
            crashes, hangs = fuzz_method(func)
            verdict = "Crash" if crashes else ("Hang" if hangs else "Ok")
            line = f"{verdict:6} {name}  ->  {len(crashes)} crash types, {hangs} hangs"
            print(line)
            log.write(line + "\n")
            for msg, example in crashes.items():
                log.write(f"         {msg}\n             input: {example}\n")

    print("\nDone. Results in crashes/report.txt")


if __name__ == "__main__":
    main()
