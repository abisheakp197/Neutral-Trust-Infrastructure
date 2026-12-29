# Limitations of this evaluation package

## What a clean run establishes

That on your machine, at the pinned commit, both implementations answer these 63
cases with the verdict, exit code, layer verdicts, dimension states and reasons
that the repository pins for them, and that they agree with each other.

## What it does not establish

1. **That the rules are correct.** The cases test the rules as written. Whether
   "a withdrawal the receiver never applied does not invalidate its decision" is
   the right rule for your jurisdiction, contract or risk appetite is your
   question, not the verifier's. Areas 1, 2 and 5 in particular encode a view of
   authority that a reviewer may disagree with; disagreeing is a legitimate
   outcome of this package.
2. **That the evidence describes the real world.** Every receipt here was made by
   a test key over a fixture. A `PASS` says the bytes are intact, signed by the
   expected key and consistent with the authority evidence supplied. It does not
   say a robot moved, an agent ran, or a payment settled.
3. **That the authority told the truth.** The verifier checks that a status
   statement is signed, bound, fresh and from a named source. It cannot check that
   the source's database was correct.
4. **That the identity is the organisation.** The mapping from a signing key to an
   organisation is trust material you configure; the package ships a test keyring.
   Binding a key to a legal entity is out of band, and `reports/STATUS.md` lists
   it as open.
5. **That revocation is settled.** The receiver's `nti.revocation.application/1`
   record is the receiver's own claim about its own record-keeping. A receiver
   that records "applied at 10:05" without having applied anything is not
   detectable from the record alone. This is the limit the ordering change moved
   *to*, not a limit it removed.
6. **That the second implementation is independent.** The TypeScript verifier
   shares no code with the Python one, but it was written by the same maintainer.
   Two implementations by one author is weaker evidence than two by two, and the
   package does not claim otherwise. A third implementation is an open invitation,
   not an existing fact.
7. **Anything about adoption.** A clean run is a reproduction, not an adopter. See
   `ADOPTERS.md` for what counts as adoption here and what does not.

## Coverage gaps in the case set

- No case exercises a key held in an HSM or a KMS; every key is a file.
- No case exercises a status source that is slow, hostile or returns huge bodies;
  the timeouts and byte caps are tested by unit tests, not by these cases.
- No case exercises two receivers applying different policies to the same
  evidence except the receiver matrix in area 6, which is one receiver with three
  policies.
- Nothing here exercises the network paths (`--authority-state-url`,
  `--authority-publication-url`); they are unit-tested against a local server.
- Area 3's replay cases are about the WIMSE profile's clearing layer. A
  transport-level replay of the same receipt to a receiver that keeps no state is
  not covered, because that receiver's state is out of scope for the verifier.

## Environment limits

- Python 3.10 or newer. Measured here on CPython 3.13.
- The TypeScript side needs Node 20 or newer and a build; without it, area 8 is
  not evaluated and the package says so.
- `dilithium-py` is pure Python, so verification is slow compared with a native
  library. A full run of this package takes a few minutes, not seconds.
- File paths in `results/all.json` are absolute, so the file is a record of one
  machine's run, not a portable artefact.

## Non-claims about the requester

Nothing in this package records a position taken by the requester, and nothing in
it should be read as their endorsement. If they run it and report a disagreement,
that report is the useful output.
