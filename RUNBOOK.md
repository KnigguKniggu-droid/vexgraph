# Runbook: record a real human review

The committed store has 22 agent decisions waiting for a person (`review: 'proposed'`). This runbook
records your verdicts, then has the agent re-decide the advisories closest to them, so the graph
holds a real review loop: verdicts, `INFORMED_BY` edges from new decisions to the ones you judged,
and the skeptic's arguments on any new "safe" call. About 15 minutes, and roughly $0.50 on the
default model (claude-sonnet-5-5).

Run it in your clone (PowerShell or bash):

```
git checkout main
git pull
pip install -e .
git checkout -b review-run
```

**1. Review the 22 proposals (no key needed).** For each one you see the advisory, the agent's call,
the cited source lines and the skeptic's case. Press `a` to approve, `r` to reject (it asks why;
the next run reads your reason), `s` to skip, `q` to stop. Each verdict is saved as you give it.

```
vexgraph review
```

Reject anything you would not sign. A rejection reopens the advisory and puts it at the front of step 2.

**2. Re-triage what your verdicts bear on (needs the key).** For each project, this picks the open
advisories most like the ones you reviewed (your rejections first, including the rejected advisory
itself), shows the agent your verdicts, and records its new decisions with `INFORMED_BY` edges.

```
keycondom run -e ANTHROPIC_API_KEY=anthropic -- vexgraph triage owasp-pygoat --learn -n 3
keycondom run -e ANTHROPIC_API_KEY=anthropic -- vexgraph triage owasp-nodegoat --learn -n 3
keycondom run -e ANTHROPIC_API_KEY=anthropic -- vexgraph triage owasp-juice-shop --learn -n 3
```

(Without key-condom, set `ANTHROPIC_API_KEY` in the shell and drop the `keycondom run ... --` prefix.
Never paste the key into a file in the repo.)

**3. Optional: review the new decisions.** `vexgraph review` again shows only what step 2 added.

**4. Push the store.**

```
git add data/graph
git commit -m "Human review run"
git push -u origin review-run
```

Then say so in the project chat. Claude re-exports the Pages data, updates the README numbers the
tests pin, and merges. Afterwards the Cypher tab's "Ledger: what a person's verdicts taught the agent"
preset shows real rows.

Do not run `vexgraph seed`: it rebuilds the store and wipes the agent runs.
