# Reciprocal test: `uibc-core` 0.5.12

Offered by Xinghua. We downloaded the source distribution (`uibc_core-0.5.12.tar.gz`, 7.8 MB,
`sha256:1994269c9d7d0c6ec8b87e1d7a0f69e3253e1f0366b1351607ea1fe74f6181f9`) and inspected the
shipped-command gate. This is a gate finding only. We did not run the `uibc-core` verifier, did not
audit the rest of the package, and make no claim about its receipts or its proof handling.

## What we ran

```console
$ pip download --no-deps --no-binary :all: uibc-core==0.5.12
$ tar xzf uibc_core-0.5.12.tar.gz
$ cd uibc_core-0.5.12

$ python3 tools/shipped_commands_check.py --artifact .
artifact . (dir), 18 entries, 0 problems
verdict: PASS
exit 0

$ python3 tools/shipped_commands_check.py --artifact /path/to/uibc_core-0.5.12.tar.gz
artifact ... (tar), 18 entries, 0 problems
verdict: PASS
exit 0
```

## The gate passes while one of its own commands cannot run

`docs/shipped-commands.json` contains:

```json
{
 "command": "python -m check_lab_bundle.py <dir> <zip>",
 "path": "tools/check_lab_bundle.py",
 "token": "ACCEPTABLE"
}
```

The path exists and contains the token, so the gate is green. The command is not runnable:

```console
$ python3 -m check_lab_bundle.py
/usr/local/bin/python3: Error while finding module specification for 'check_lab_bundle.py'
(ModuleNotFoundError: No module named 'check_lab_bundle'). Try using 'check_lab_bundle' instead
of 'check_lab_bundle.py' as the module name.
exit 1
```

The actual CLI is `tools/check_lab_bundle.py`, with a positional `bundle` and `--dir` / `--archive`
flags:

```console
$ python3 tools/check_lab_bundle.py --help
usage: check_lab_bundle.py [-h] [--dir DIR] [--archive ARCHIVE]
                           [--allow-anonymous]
                           bundle
```

So the gate checks that a declared path exists and contains a token. It does not check that the
declared command resolves, nor that the arguments in the manifest match the CLI. This is the same
class as the NTI finding: a green gate over an artifact that is not actually runnable as named.

## What would fix it

The gate would have to execute a harmless resolution probe for each command, not only stat a path.
At minimum:

- parse the command instead of checking a separate `path`;
- for `python -m name`, assert that `name` is importable from the artifact (without `.py`);
- for `python path.py`, assert the file exists;
- reject a manifest entry whose command and path disagree.

Until then, the gate is evidence that the files are present, not that the commands are runnable.

## What we have not done

- No `uibc-core` receipt verification.
- No evaluation of its Merkle, signature, or verdict logic.
- No claim that this is the only gate weakness in the package.
- No exchange of bundles yet.

## The exchange we can run next

1. We send one NTI receipt plus the VATE proof variants above.
2. `uibc-core` runs its verifier over them and returns its verdict vocabulary.
3. We run our verifier over one `uibc-core` bundle and return ours.
4. We diff the two tables on the same bytes.

The useful result is a disagreement that one side can explain; agreement on a small fixture is a
weaker result and should be reported as one.
