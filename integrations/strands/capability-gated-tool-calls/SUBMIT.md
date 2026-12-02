# Submitting this sample to `strands-agents/samples`

Everything here is ready. These are the exact steps; the last one is the click.

## 1. Fork and branch

```bash
gh repo fork strands-agents/samples --clone --remote
cd samples
git switch -c feat/capability-gated-tool-calls
```

## 2. Copy the sample

Copy only these four files (not `PR.md` or this file):

```bash
mkdir -p python/05-technical-use-cases/capability-gated-tool-calls
cp <path>/capability_gate.py README.md requirements.txt .env.example \
   python/05-technical-use-cases/capability-gated-tool-calls/
```

## 3. Register it in the catalog

In `samples-catalog.json`, add the path to the `technical-use-cases` collection's
`samples` array:

```json
"python/05-technical-use-cases/capability-gated-tool-calls",
```

and add the metadata entry to the top-level `samples` object:

```json
"python/05-technical-use-cases/capability-gated-tool-calls": {
  "title": "Capability-gated tool calls",
  "docs": [
    {
      "label": "Strands Agents documentation",
      "url": "https://strandsagents.com/"
    }
  ]
}
```

## 4. Regenerate the manifest

Required by their contributing guide:

```bash
node generate-samples-manifest.mjs
```

## 5. Verify it runs

```bash
cd python/05-technical-use-cases/capability-gated-tool-calls
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python capability_gate.py --demo
```

Expected: `read_document ALLOW`, `run_shell DENY ... cancelled`, two `True`
verifications and one `False` for the forged record.

## 6. Open the PR

```bash
git add python/05-technical-use-cases/capability-gated-tool-calls samples-catalog.json samples.json
git commit -m "feat(python): add capability-gated tool calls sample"
git push -u origin feat/capability-gated-tool-calls
gh pr create --title "feat(python): add capability-gated tool calls sample" --body-file <path>/PR.md
```

The body is in `PR.md`, already written for their template. Drop the outer
fenced block and the `# PR:` heading before pasting, or pass the body section
directly.

## What their CI will check

- the sample imports and runs,
- `samples.json` matches `samples-catalog.json`,
- the README has the sections in their template.

The offline `--demo` path means none of it needs AWS credentials.
