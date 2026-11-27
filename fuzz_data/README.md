# fuzz_data

`blns.json` is the Big List of Naughty Strings (515 strings that commonly break software),
from https://github.com/minimaxir/big-list-of-naughty-strings (MIT License, see `BLNS-LICENSE`).
`fuzz.py` loads it for its "naughty" strategy and to build the `tc9_naughty_strings.yaml` test case.
