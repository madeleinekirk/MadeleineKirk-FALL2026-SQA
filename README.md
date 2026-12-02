# MadeleineKirk-FALL2026-SQA

[![SQA CI](https://github.com/madeleinekirk/MadeleineKirk-FALL2026-SQA/actions/workflows/python.build.yml/badge.svg)](https://github.com/madeleinekirk/MadeleineKirk-FALL2026-SQA/actions/workflows/python.build.yml)

COMP 6710-D01 Software Quality Assurance semester project, Fall 2026.

I added software quality assurance practices to **SLI-KUBE (KubeSec)**, an existing static security scanner for Kubernetes YAML manifests: fuzzing, forensic logging, and continuous integration. The scanner was written by Akond Rahman, Rahul Pandita, and Shazibul Islam Shamim; my changes are described below, and the full report is in [`SQA-REPO.md`](./SQA-REPO.md).

## What I did

### Got the tool running
The tool didn't run when unpacked. I fixed:
- **A crash on startup:** `main.py` was missing the `typer` and `Path` imports, and it called `main()` directly instead of `typer.run(main)`
- **Dependencies that wouldn't install:** `requirements.txt` was a UTF-16 `pip freeze` with 120 packages, some of them Windows-only. I replaced it with the 8 packages the code actually imports.
- **A `KeyError` crash** in `parser.py` when scanning some manifests

### Fuzzing ([`fuzz.py`](./fuzz.py))
- **Whole tool:** 9 malformed input files (invalid UTF-8, empty, huge, NULL bytes, binary, self-referencing YAML anchors, naughty strings, and more) run through the full scanner. **All 9 crashed it.**
- **10 methods:** 500 random inputs per method, including edge cases, the [Big List of Naughty Strings](https://github.com/minimaxir/big-list-of-naughty-strings), mutated real manifests, and deeply nested data. **9 of the 10 methods crashed, with 37 different crash types and 8 hangs.**
- **100% line and branch coverage** on all 10 fuzzed methods
- Seeded, so results are reproducible. Crashing inputs are saved to [`crashes/`](./crashes).

### Forensics ([`myLogger.py`](./myLogger.py))
- Timestamped logging in 10 key methods that records scan progress, skipped files, parse errors, and security findings (hard-coded secrets, privileged containers, insecure HTTP, mounted Docker sockets)
- Secret findings log only the key name, never the secret value
- Sample output: [`forensics_sample.log`](./forensics_sample.log)

### Continuous integration ([`.github/workflows/python.build.yml`](./.github/workflows/python.build.yml))
- Replaced a workflow that never ran: it targeted the wrong branch and used outdated actions
- Runs on every push and pull request: installs dependencies, runs all 4 test files, scans the test manifests, and runs the fuzzer with coverage
- Uploads crashes, the coverage report, the forensics log, and scan results as a build artifact
- Fixed 40 outdated test lines so the existing test suite passes (**112 pass**). 63 tests that depend on files only on the original author's machine are skipped, with a clear message explaining why.

![CI runs](./screenshots/ci_runs.png)

## Running it

```bash
pip install -r requirements.txt
python main.py TEST_ARTIFACTS          # scan the test manifests
python -m pytest TEST_*.py -rs         # run the tests
coverage run --branch fuzz.py          # run the fuzzer with coverage
```

## Team

**Team name:** MadeleineKirk

| Member | Email |
|---|---|
| Madeleine Kirk | mfk0012@auburn.edu |


## Original README

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT) 

[![forthebadge made-with-python](http://ForTheBadge.com/images/badges/made-with-python.svg)](https://www.python.org/)

# Taintube: Taint Tracking for Security Analysis of Kubernetes Manifests 

## Development Environment
We use Conda to manage the virtual environment for KubeSec. To see the content of the environment, see [environment.yml](./environment.yml).

To use the environment, use the following commands.

```bash
# Create
conda env create -f environment.yml

# Activate
conda activate KUBESEC

# Deactivate
conda deactivate

# Export (if you modify the environment)
conda env export --from-history > environment.yml
```

## Running the tool

The tool is available as a Docker image: https://hub.docker.com/repository/docker/akondrahman/sli-kube 

### Instruction to run the tool from Docker Hub:

- docker rm $(docker ps -a -f status=exited -f status=created -q)
- docker rmi -f $(docker images -a -q)
- docker pull akondrahman/sli-kube
- docker images -a
- docker run --rm -it akondrahman/sli-kube bash
- cd SLI-KUBE-WORK/KubeSec-master/
- python3 main.py

### Build and run locally
You can also build the docker container locally.

After running the tool, you will find a CSV file called 'slikube_results.csv' in the scanned directory.

```bash
# Build the image
docker build -t slikube .

# Run the container 
# Replace '/Users/phu/Desktop/tf-open-source/aws-eks-base' with your local path
docker run --rm -v /Users/phu/Desktop/tf-open-source/aws-eks-base:/iac --name slikube slikube /iac
```

## Collaborators 

Akond Rahman (Lead), Rahul Pandita, and Shazibul Islam Shamim 


