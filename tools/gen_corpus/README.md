# Scripts for the test data

These scripts write the values in `tests/vectors` that are not published anywhere.
Some were recorded from another implementation, others were worked out by the script
itself. The files without a script have published values. `tests/vectors/README.md`
lists the source and commit of every file.

The scripts are run by hand and never in CI. The tests need only the committed files.

| Script | Needs | Writes |
|---|---|---|
| `bip38.py` | Python package `cryptography`; OpenSSL with RIPEMD-160 and scrypt | `bip38_recorded.json` |
| `crosscheck.py` | Python packages `bip_utils`, `mnemonic` and `shamir-mnemonic`, in the versions that the script names | `crosscheck_*.json` |
| `encodings.py` | Nothing else | Only the list `invalid` in `addresses_bitcoin_core.json`, `addresses_cashaddr.json` and `hd_wif.json` |
| `polyseed.py` | Source of [polyseed](https://github.com/tevador/polyseed) `77fb6ba`, `cc`, an empty folder for the build | `polyseed_reference.json` |
| `slip39.py` | Source of [python-shamir-mnemonic](https://github.com/trezor/python-shamir-mnemonic) `4c63da0` | `slip39_sets.json`, `slip39_splits.json`, `slip39_vectors.json` |
| `unicode_text.py` | Python with the Unicode version of the library, so 3.15 for Unicode 17 | `core_bip39_python.json`, `core_normalization.json` |

Each script describes its arguments at the top. `polyseed.py` and `slip39.py` run
code from the source folder that they get. Example:

    python3 -I tools/gen_corpus/encodings.py
    git diff --stat tests/vectors

`python3 -I` keeps other folders and environment variables from changing what is
imported. It also ignores packages that were installed with `pip install --user`, so
use a virtual environment for `bip38.py`, as described in `crosscheck.py`.

No script uses the network, and all random data comes from fixed seeds, so an
unchanged script gives exactly the committed files. `unicode_text.py` also writes
the exact version of Python to the file, so this line differs with another one. If
a value changes, find out why before you commit it.

`bip38.py` and `encodings.py` do not use another implementation. They are written
from the specifications, and first have to agree with the published values in
`tests/vectors`. Take expected values from there, or from another implementation,
and never from the output of this library.
