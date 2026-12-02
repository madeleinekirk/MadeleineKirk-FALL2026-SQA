# SQA Project Report

**Team:** MadeleineKirk (Madeleine Kirk, mfk0012@auburn.edu)
**Repo:** https://github.com/madeleinekirk/MadeleineKirk-FALL2026-SQA
**Project:** Adding software quality assurance activities to SLI-KUBE (KubeSec), a static security scanner for Kubernetes YAML manifests.

---
## 1. Tasks completed

Yes. All tasks are done.

1. Unpacked the project. Commit `d8b09e3` is the original code, unmodified.
2. Team in the course spreadsheet: Team `MadeleineKirk`
3. GitHub repo `MadeleineKirk-FALL2026-SQA` is this repo.
4. `README.md` with team name and members:[README.md](./README.md).
5.a. Fuzzing: `fuzz.py` fuzzes 10 methods, reports bugs and runs from GitHub Actions. See `fuzz.py`, `crashes/report.txt`, `screenshots/fuzz_*.png` and `screenshots/ci_fuzz.png`.
5.b. Forensics: See `myLogger.py`, `main.py`, `parser.py`, `scanner.py`, `forensics_sample.log` and `screenshots/forensics_*.png`.
5.c. Continuous integration with GitHub Actions:see `.github/workflows/python.build.yml` and `screenshots/ci_*.png`.
6. This report:`SQA-REPO.md`.

Before any of this could be done, the tool had to be made runnable. It crashed on startup and its `requirements.txt` could not be installed. Those fixes are described in section 2.1.

---

## 2. Implementation

### 2.1 Setup fixes

The tool didn't run when I first unpacked it, so I had to fix a few things before I could start on the QA tasks:

**`main.py` crashed on startup** (`335bd71`). 
- It was missing the `typer` and `Path` imports and called `main()` directly, so I added the imports and changed it to `typer.run(main)`.
**`requirements.txt` wouldn't install** (`1e3f265`).
- It was a UTF-16 `pip freeze` of 120 packages, some Windows-only. I replaced it with just the 8 packages the code imports, plus `coverage`. The original is still in `requirements-original.txt`.
**The scan crashed on `cap.sys.yaml`** (`94e5d3c`) with `KeyError: '2'`. 
- I changed `key_jsonpath_mapping[key]` to `.get(key)` in `parser.py`.
**`.gitignore`** (`6edb417`, `62f7162`). 
- I added `.DS_Store`, my venv and generated files like `forensics.log`, `htmlcov/` and `fuzz_testcases/`.

Apart from these, the logging, and the test updates in section 2.4, I didn't change the original code.

### 2.2 Fuzzing (4.a)

The fuzzer is in `fuzz.py`. It uses the Big List of Naughty Strings (`fuzz_data/blns.json`, MIT license) for some of its inputs, and anything that crashes gets saved to `crashes/`. The main commits are `b99fd26` (Add fuzzer), `ee9a286` (Add fuzz results), `6842bad` (Add screenshots) and `e96f188` (Update fuzz results for Python 3.11).

`fuzz.py` has two parts. Part 1 tests the whole tool. It writes 9 bad input files (invalid UTF-8, empty, huge, NULL bytes, binary, an empty list, a self-referencing YAML anchor, a complex key and naughty strings) and runs `python main.py` on each one with a 60 second timeout. A non-zero exit counts as a crash, a timeout counts as a hang, and any file that crashes is copied to `crashes/`.

Part 2 calls 10 methods 500 times each with random inputs. These include edge-case values, naughty strings, a real manifest with one random change, self-referencing and deeply nested dicts, a 20,000-key dict, and inputs shaped like what each method normally gets. A call that takes more than 1 second counts as a hang. The methods I fuzzed are `checkIfWeirdYAML`, `keyMiner`, `getKeyRecursively`, `getValuesRecursively`, `getValsFromKey` and `getSingleDict4MultiDocs` from `parser.py`, `getItemFromSecret`, `scanForSecrets` and `checkIfValidSecret` from `scanner.py`, and `constructHelmString` from `graphtaint.py`.

I set `random.seed(2026)` so every run gives the same results, and a full run takes about 15 seconds. I also turned logging off while fuzzing so the 5,000 junk inputs don't end up in `forensics.log`.

All 9 bad files in Part 1 crashed `main.py`. In Part 2, 9 of the 10 methods crashed, with 37 different crash types and 8 hangs. The only one that held up was `checkIfValidSecret`, because it checks that its input is a string before using it. The fuzzer reached 100% line and branch coverage on all 10 methods (see `htmlcov/function_index.html` and `screenshots/fuzz_coverage_*.png`). The CI log shows a lower number (28%) because it counts every function in the three files, not just the 10 I fuzzed.

The bugs are listed in section 2.5.

### 2.3 Forensics (4.b)

I added a new file, `myLogger.py`, that sets up Python's `logging` to write to `forensics.log`. Every line has a timestamp, the time zone, the log level, and the module and function it came from. I used INFO for normal events, WARNING for skipped files and security findings, and ERROR with the full traceback if a scan crashes. The main commits are `9bd07cb` (Add forensics logging), and `a7b46eb` and `4a73a25` (Add forensics log sample).

I added logging to these 10 methods:

1. `main.main` logs when a scan starts and finishes, and any crash with its traceback.
2. `scanner.getYAMLFiles` logs how many YAML files it found.
3. `scanner.runScanner` logs each file it skips and how many files were scanned in total.
4. `scanner.scanSingleManifest` logs each file as it's scanned.
5. `parser.loadMultiYAML` logs files that couldn't be loaded, with the error.
6. `parser.checkParseError` logs parse errors, YAML errors and files that aren't UTF-8.
7. `scanner.scanForSecrets` logs hard-coded secrets. It only logs the key name, never the secret itself.
8. `scanner.scanForOverPrivileges` logs privileged containers.
9. `scanner.scanForHTTP` logs insecure HTTP values.
10. `scanner.scanDockerSock` logs mounted Docker sockets.

I didn't add logging to `checkIfValidK8SYaml` or `mineSecretGraph`. They get called many times for each file, so the log would fill up with the same lines over and over.

Here's part of `forensics_sample.log` from a scan of `TEST_ARTIFACTS`:

```
2026-11-27 15:59:19 -0600 INFO main.main: scan started, folder=TEST_ARTIFACTS
2026-11-27 15:59:19 -0600 INFO scanner.getYAMLFiles: found 76 yaml files in TEST_ARTIFACTS
2026-11-27 15:59:20 -0600 WARNING scanner.runScanner: skipped TEST_ARTIFACTS/skampi.values.yaml: not kubernetes or helm, or could not parse
2026-11-27 15:59:20 -0600 WARNING scanner.scanForSecrets: hard-coded secret found, key=password
2026-11-27 15:59:20 -0600 WARNING scanner.scanForOverPrivileges: privileged container in TEST_ARTIFACTS/test.sample.pod.yaml
2026-11-27 15:59:24 -0600 WARNING scanner.scanDockerSock: docker socket mounted in TEST_ARTIFACTS/docker.sock.yaml
2026-11-27 15:59:41 -0600 INFO scanner.runScanner: 56 of 76 files scanned
2026-11-27 15:59:41 -0600 INFO main.main: scan finished, 56 files scanned, wrote TEST_ARTIFACTS/slikube_results.csv and SLIKUBE.sarif
```

Since `forensics.log` changes every time the scanner runs, I put it in `.gitignore` and committed `forensics_sample.log` as an example instead.

### 2.4 Continuous integration (4.c)

The CI workflow is in `.github/workflows/python.build.yml` and is called "SQA CI". The main commits are `dc5c59a` (Fix tests for current scanner return values), `58664f7` (Skip tests that need the professor's files), `8ad1c95` (Update CI workflow) and `8a25237` (Add CI screenshots). A passing run is here: https://github.com/madeleinekirk/MadeleineKirk-FALL2026-SQA/actions/runs/46180242054

The project already had a workflow, but it never ran. It only ran on the `master` and `slikube-enhancement` branches, and this repo uses `main`. It also used old `@v2` actions, installed the wrong packages and only ran one test file, so I replaced it.

The new workflow runs on every push and pull request to `main`, and you can also start it by hand from the Actions tab. It sets up Python 3.11 on a fresh Ubuntu machine, installs `requirements.txt` and checks that `yq` is installed, since the scanner needs it. Then it runs all four test files (112 pass and 63 are skipped), runs the scanner on `TEST_ARTIFACTS` (which also writes `forensics.log`), and runs `fuzz.py` with coverage. At the end it uploads `crashes/`, `htmlcov/`, `forensics.log`, `SLIKUBE.sarif` and `slikube_results.csv` as an artifact called `sqa-results`, even if an earlier step failed. A full run takes about a minute and a half. The screenshots are `ci_runs.png`, `ci_summary.png`, `ci_tests.png` and `ci_fuzz.png`.

Before CI could pass, I had to figure out why most of the existing tests were failing. `TEST_PARSING.py` already passed (23 of 23), but only 79 of 115 tests in `TEST_SCANNING.py` passed, and none of the tests in `TEST_GRAPH.py` (27) or `TEST_INTEGRATION.py` (10) did.

Some of the tests were out of date. `scanSingleManifest` returns 3 values now, but 30 test lines still expected 4, and `runScanner` returns 2 values, but the 10 integration tests only used one. I fixed those 40 lines without changing any expected values or file paths. I also changed the 6 privilege tests to call `scanForOverPrivileges`, since that's where the check is now. After these fixes, 10 tests that used to fail pass with the professor's original expected values.

The other problem was that 63 tests read files from the professor's own computer (`/Users/arahman/K8S_REPOS/...`). These are local copies of about 15 public repos that aren't included in this project. I added a check to `TEST_CONSTANTS.py` and a `@unittest.skipUnless` decorator, so the tests still run on his computer but get skipped everywhere else with the message "needs files from the professor's computer". In the end, `TEST_PARSING.py` has 23 passing, `TEST_SCANNING.py` has 89 passing and 26 skipped, and all the tests in `TEST_GRAPH.py` and `TEST_INTEGRATION.py` are skipped.

### 2.5 Bugs found
These are the problems I found while setting up the tool and its tests:

- `main.py` crashed on startup because it was missing the `typer` and `Path` imports. It also called `main()` instead of `typer.run(main)`, so the folder argument was never passed in. I fixed both.
- `requirements.txt` was a UTF-16 `pip freeze` with Windows-only packages, so it wouldn't install on macOS or Linux. I replaced it because I have a Mac.
- `parser.show_line_for_paths` needs the `yq` command-line tool, but that isn't documented anywhere. I added it to the README.
- `parser.show_line_for_paths` also threw a `KeyError` when a key was missing, so one bad file (`cap.sys.yaml`) stopped the whole scan. I fixed this.
- 63 tests use files that only exist on the professor's computer. They now get skipped when those files aren't there.
- 40 lines in the `TEST_*.py` files were out of date with what the scanner returns now. I fixed them.
- The original GitHub Actions workflow never ran on this repo's branch, used old actions and installed the wrong packages. I replaced it.
- `scanner.runScanner` crashes with `UnboundLocalError: sarif_json` if the folder has no YAML files, because `sarif_json` only gets set inside the loop. I didn't fix this one, just reported it here.

Part 1 of the fuzzer found these bugs in the whole tool:

- If none of the files in a folder are valid manifests, `main.py` crashes with `ValueError: Writing 0 cols but got 22 aliases` instead of writing an empty report. The invalid UTF-8, empty, huge, NULL byte, binary and naughty strings files all hit this.
- A file that only contains `[]` causes an `IndexError` in `getSingleDict4MultiDocs`, and that one file stops the whole scan.
- A self-referencing YAML anchor causes a `RecursionError`, which also stops the whole scan.
- A YAML complex key causes a `TypeError`, because the code assumes every key is a string.

Part 2 of the fuzzer found these bugs in the 10 methods:

- `keyMiner`, `getKeyRecursively`, `getValuesRecursively`, `getValsFromKey` and `scanForSecrets` recurse with no limit, so a self-referencing or very deeply nested dict causes a `RecursionError`.
- `scanForSecrets` goes through the whole dict again for every key, so a dict with 20,000 keys takes too long and hangs.
- `getSingleDict4MultiDocs` checks each key against a list instead of a set, which also makes it hang on big inputs.
- `checkIfWeirdYAML`, `getSingleDict4MultiDocs`, `getItemFromSecret` and `constructHelmString` don't check the type of their input, so they crash on things like `int`, `None`, `float` or `bytes`.
- `getSingleDict4MultiDocs` assumes all keys are strings.
- `getSingleDict4MultiDocs`, `getItemFromSecret` and `constructHelmString` index into or unpack values without checking the length first.

Every crash message and an example input for it are in `crashes/report.txt`. When the fuzzer ran on GitHub's Linux machine, it found 2 more `RecursionError` variants than on my Mac, in `getKeyRecursively` and `scanForSecrets`. This happens because Python runs out of recursion space at slightly different points on different systems. The numbers in this report are from my Mac's `crashes/report.txt`.

---

## 3. How to replicate

### On your own computer

Needs Python 3.11 and `yq` v4 (`brew install yq` on macOS; it is already installed on GitHub's Ubuntu machines).

```bash
git clone https://github.com/madeleinekirk/MadeleineKirk-FALL2026-SQA.git
cd MadeleineKirk-FALL2026-SQA
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Forensics:**

```bash
python main.py TEST_ARTIFACTS
cat forensics.log
```

Expected: 56 of 76 files scanned, and a log like `forensics_sample.log`.

**Fuzzing:**

```bash
python fuzz.py
cat crashes/report.txt
```

Expected: all 9 Part 1 files crash, 9 of 10 methods crash in Part 2. To see coverage:

```bash
coverage run --branch fuzz.py
coverage html --include=parser.py,scanner.py,graphtaint.py
open htmlcov/function_index.html
```

**Tests:**

```bash
python -m pytest TEST_PARSING.py TEST_SCANNING.py TEST_GRAPH.py TEST_INTEGRATION.py -rs
```

Expected: 112 passed, 63 skipped.

---

## 4. What I learned

1. I learned that 100% coverage doesn't mean code is well tested. My fuzzer ran every line and branch of the 10 methods and still found 37 different crash types, because the code had only ever been run with the inputs the developers expected. The one method that never crashed, `checkIfValidSecret`, was also the only one that checked its input type before using it, which showed me how much a simple check like that can prevent.

2. I learned that tests can go stale without anyone noticing. Forty lines in the existing tests were failing because the scanner's return values had changed and the tests hadn't been reran. With CI running the tests on every push, that kind of problem shows up right away instead of building up over time.

3. I learned that forensics is as much about deciding what not to log as what to log. I logged secrets by key name only so the log itself wouldn't leak them, and I turned logging off during fuzzing. At first I added logging to methods like `checkIfValidK8SYaml` too, but when I ran a scan the log filled up with the same lines over and over because those methods get called many times for each file, so I took it back out.

---

## AI assistance

I used Claude during this project to help debug the setup problems, explain errors I didn't understand, and edit parts of this report for cleaner formatting.
