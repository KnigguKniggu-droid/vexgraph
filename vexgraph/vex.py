"""VEX decisions: is this project actually affected by this advisory?

Decisions are graph nodes, so they are queryable, linked to their evidence,
and they go stale on their own when the lockfile moves:

    (:VexDecision {status, justification, impact_statement, action_statement,
                   tier, confidence, author, model, prompt_hash, created_at})
      -[:ASSESSES]->(:Vuln)
      -[:FOR]->(:Project)
      -[:FOR_VERSION]->(:Release)          # the version that was assessed
      -[:EVIDENCE {line}]->(:SourceFile)    # where in our code the judgement rests
    (:Argument {role, claim, line})-[:ABOUT]->(:VexDecision)   # the skeptic's case, for or against
      -[:CITES]->(:SourceFile)

Agent decisions start as review = 'proposed'. A person approves or rejects
them; a rejected decision stops counting, so the advisory reopens, and its
reason is what the next agent run reads. A skeptic agent argues against every
not_affected proposal, and a sustained objection reopens it the same way.

A decision is *stale* when its FOR_VERSION release is no longer installed in
the project: one MATCH tells you, no bookkeeping.

Triage runs as a funnel. Tier 1 and tier 2 are deterministic rules; tier 3 is
the Claude agent, which reads the call sites and the advisory. Statuses and
justifications use the OpenVEX vocabulary so the result exports as OpenVEX.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

from packaging.version import InvalidVersion, Version

from .embed import embed
from .queries import MAX_DEPTH, ROOT_NAME, ROOTS_OF_R, SEV_RANK, _advisory_identifiers, _project, reachability
from .store import Store

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
RULES_AUTHOR = "vexgraph-rules"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def prompt_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


# --- writing ------------------------------------------------------------------

def _decision_stmt(pid: str, vid: str, release: str | None, d: dict) -> list[tuple[str, dict]]:
    did = d.get("id") or str(uuid.uuid4())
    params = {
        "pid": pid, "vid": vid, "release": release, "id": did,
        "status": d["status"], "justification": d.get("justification"),
        "impact": d.get("impact_statement", ""), "action": d.get("action_statement", ""),
        "tier": str(d.get("tier", "human")), "confidence": d.get("confidence", "medium"),
        "author": d.get("author", "human"), "model": d.get("model"), "ph": d.get("prompt_hash"),
        "at": d.get("created_at") or _now(), "review": d.get("review"),
    }
    stmts = [(
        """MATCH (v:Vuln {id: $vid}), (p:Project {id: $pid})
        CREATE (x:VexDecision {id: $id, status: $status, justification: $justification,
                impact_statement: $impact, action_statement: $action, tier: $tier,
                confidence: $confidence, author: $author, model: $model, prompt_hash: $ph, created_at: $at,
                review: $review})
        CREATE (x)-[:ASSESSES]->(v), (x)-[:FOR]->(p)
        WITH x OPTIONAL MATCH (r:Release {key: $release})
        FOREACH (_ IN CASE WHEN r IS NULL THEN [] ELSE [1] END | CREATE (x)-[:FOR_VERSION]->(r))""",
        params,
    )]
    for ev in d.get("evidence") or []:
        stmts.append((
            """MATCH (x:VexDecision {id: $id}), (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path})
            CREATE (x)-[:EVIDENCE {line: $line}]->(f)""",
            {"id": did, "pid": pid, "path": ev["path"], "line": int(ev.get("line") or 0)},
        ))
    # Judgment ledger: which earlier decisions (from prior_decisions) this one was shown.
    for inf in d.get("informed_by") or []:
        stmts.append((
            """MATCH (x:VexDecision {id: $id}), (y:VexDecision {id: $prior})
            CREATE (x)-[:INFORMED_BY {score: $score}]->(y)""",
            {"id": did, "prior": inf["decision"], "score": float(inf.get("score") or 0)},
        ))
    return stmts


def _validate(d: dict) -> None:
    if d["status"] not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    if d["status"] == "not_affected" and d.get("justification") not in JUSTIFICATIONS:
        raise ValueError(f"not_affected needs a justification: one of {', '.join(JUSTIFICATIONS)}")
    if d["status"] == "affected" and not d.get("action_statement"):
        d["action_statement"] = "Upgrade to a fixed version."


def check_evidence(db: Store, pid: str, evidence: list[dict]) -> list[str]:
    """Receipts check: every cited file must exist in the project and the cited
    line must be inside it. Returns the problems found."""
    problems = []
    for ev in evidence or []:
        rows = db.run(
            "MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path}) RETURN f.loc AS loc",
            {"pid": pid, "path": ev.get("path")},
        )
        if not rows:
            problems.append(f"{ev.get('path')} is not a source file of {pid}")
        elif ev.get("line") and not 0 < int(ev["line"]) <= rows[0]["loc"]:
            problems.append(f"{ev['path']} has {rows[0]['loc']} lines, not {ev['line']}")
    return problems


def record(db: Store, pid: str, vid: str, decision: dict) -> dict:
    """Record one decision in a single Relate transaction (decision, its links and
    its evidence edges land together or not at all). Evidence that does not check
    out downgrades the decision to under_investigation: it fails closed."""
    _validate(decision)
    if decision["status"] == "fixed":
        # record() always judges a release the advisory AFFECTS, so that release cannot contain the fix.
        raise ValueError("'fixed' means the installed version already contains the fix, but this version is in the "
                         "advisory's affected range. Upgrade and rescan instead, or record affected / not_affected.")
    problems = check_evidence(db, pid, decision.get("evidence") or [])
    if problems:
        decision = {**decision, "status": "under_investigation", "justification": None,
                    "impact_statement": f"{decision.get('impact_statement', '')} [Downgraded: evidence did not check out: {'; '.join(problems)}]".strip(),
                    "evidence": [e for e in decision.get("evidence") or [] if not any(e.get('path', '') in p for p in problems)]}
    release = decision.get("release")
    if not release:
        rows = db.run(
            """MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(:Vuln {id: $vid})
            RETURN r.key AS k ORDER BY k LIMIT 1""",
            {"pid": pid, "vid": vid},
        )
        if not rows:
            raise KeyError(f"{vid} does not affect any release installed in {pid}")
        release = rows[0]["k"]
    decision = {**decision, "id": decision.get("id") or str(uuid.uuid4())}
    db.transaction(_decision_stmt(pid, vid, release, decision))
    return {"project": pid, "vuln": vid, "release": release, **{k: v for k, v in decision.items() if k != "evidence"},
            "evidence": decision.get("evidence") or [], "evidence_problems": problems}


# --- reading ------------------------------------------------------------------

def decisions(db: Store, pid: str, vid: str | None = None) -> list[dict]:
    rows = db.run(
        """MATCH (x:VexDecision)-[:FOR]->(p:Project {id: $pid}), (x)-[:ASSESSES]->(v:Vuln)
        WHERE $vid IS NULL OR v.id = $vid
        OPTIONAL MATCH (x)-[:FOR_VERSION]->(r:Release)
        OPTIONAL MATCH (x)-[e:EVIDENCE]->(f:SourceFile)
        WITH x, v, r, p, collect(CASE WHEN f IS NULL THEN NULL ELSE {path: f.path, line: e.line} END) AS evidence
        OPTIONAL MATCH (a:Argument)-[:ABOUT]->(x)
        OPTIONAL MATCH (a)-[:CITES]->(af:SourceFile)
        WITH x, v, r, p, evidence,
             collect(CASE WHEN a IS NULL THEN NULL ELSE {role: a.role, claim: a.claim, path: af.path, line: a.line,
                                                         sustained: a.sustained, at: a.created_at} END) AS arguments
        RETURN x.id AS id, v.id AS vuln, x.status AS status, x.justification AS justification,
               x.impact_statement AS impact_statement, x.action_statement AS action_statement,
               x.tier AS tier, x.confidence AS confidence, x.author AS author, x.model AS model,
               x.prompt_hash AS prompt_hash, x.created_at AS created_at, r.key AS release,
               r IS NOT NULL AND NOT (p)-[:INCLUDES]->(r) AS stale, evidence, arguments,
               x.review AS review, x.review_reason AS review_reason, x.reviewer AS reviewer,
               x.audit AS audit, x.audit_reason AS audit_reason, x.audit_by AS audit_by
        ORDER BY created_at DESC""",
        {"pid": pid, "vid": vid},
    )
    return rows


def current(db: Store, pid: str) -> dict[str, dict]:
    """The newest decision per vulnerability that is not stale and was not
    rejected by a reviewer or refuted by the skeptic."""
    out: dict[str, dict] = {}
    for d in decisions(db, pid):
        if not d["stale"] and d["review"] not in ("rejected", "refuted") and d["vuln"] not in out:
            out[d["vuln"]] = d
    return out


UNREVIEWED = (None, "proposed", "needs_rereview")


def enforced(d: dict) -> dict:
    """The decision as CI and OpenVEX may act on it. An agent's not_affected is only a
    proposal until a person approves it, so until then it is exported and gated as
    under_investigation: an unreviewed "safe" call must never suppress an alert."""
    if d["status"] in ("not_affected", "fixed") and d["tier"] == "3" and d["review"] in UNREVIEWED:
        return {**d, "status": "under_investigation", "justification": None,
                "impact_statement": f"Agent proposes not_affected; awaiting human review. {d['impact_statement'] or ''}".strip()}
    return d


def stale(db: Store, pid: str) -> list[dict]:
    """Decisions made about a version the project no longer installs. If no
    newer decision exists for that vuln, the advisory needs a fresh look."""
    live = current(db, pid)
    return [d for d in decisions(db, pid) if d["stale"] and d["vuln"] not in live]


# --- the funnel ---------------------------------------------------------------

def _vuln_rows(db: Store, pid: str) -> list[dict]:
    return db.run(
        """MATCH (:Project {id: $pid})-[i:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        RETURN v.id AS id, v.severity AS severity, v.summary AS summary, coalesce(v.details, '') AS details,
               r.key AS release, r.name AS package, i.dev AS dev""",
        {"pid": pid},
    )


def _api_like(name: str) -> bool:
    """Identifiers worth searching for: skip hashes, numbers, constants, C internals."""
    return (len(name) > 3 and not re.fullmatch(r"[0-9a-f]{7,}|\d+", name) and not name.isupper()
            and not name.startswith(("_", "Imaging", "TIFF", "Py")))


def run_rules(db: Store, pid: str) -> dict:
    """Tiers 1 and 2. Agent and human decisions are never touched. Rule
    decisions are derived data: they are re-checked on every run, and one that
    no longer holds (say a rescan found the package named in settings.py) is
    retracted, so the advisory goes back to the inbox."""
    have = current(db, pid)
    reach = reachability(db, pid)
    proj = db.run("""MATCH (p:Project {id: $pid}) OPTIONAL MATCH (p)-[:HAS_FILE]->(f)
                      RETURN count(f) AS n, coalesce(p.code_truncated, false) AS truncated""", {"pid": pid})[0]
    # Reachability rules need the whole codebase: on a truncated scan, "no file imports it" proves nothing.
    has_code = proj["n"] > 0 and not proj["truncated"]
    texts = db.run("MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile) RETURN f.text AS t", {"pid": pid})
    corpus = "\n".join(t["t"] or "" for t in texts)

    by_vuln: dict[str, list[dict]] = {}
    for row in _vuln_rows(db, pid):
        by_vuln.setdefault(row["id"], []).append(row)

    stmts: list[tuple[str, dict]] = []
    counts = {"tier1": 0, "tier2": 0, "skipped_existing": 0, "left_for_agent": 0, "retracted": 0}
    at = _now()
    for vid, rows in by_vuln.items():
        prev = have.get(vid)
        if prev and prev["author"] != RULES_AUTHOR:
            counts["skipped_existing"] += 1
            continue
        r = rows[0]
        info = reach.get(vid, {"level": "unreferenced", "symbol_hits": []})
        d = None
        if all(x["dev"] for x in rows):
            d = {"status": "not_affected", "justification": "component_not_present", "tier": 1,
                 "confidence": "high",
                 "impact_statement": f"{r['package']} is installed only as a development dependency, so it does not ship with the application."}
        elif has_code and info["level"] == "unreferenced":
            d = {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path", "tier": 1,
                 "confidence": "medium",
                 "impact_statement": f"No application source file imports {r['package']} or any package on the dependency chains that install it (static import scan); it arrives only through tooling."}
        elif has_code and info["level"] == "test-only":
            d = {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path", "tier": 1,
                 "confidence": "medium",
                 "impact_statement": f"{r['package']} and the packages that pull it in are imported only from test files or build tooling (Gruntfile, *.config.js and the like)."}
        elif has_code and info["level"] == "used" and not info.get("via"):
            names = sorted(n for n in _advisory_identifiers(f"{r['summary']} {r['details']}")
                           if _api_like(n) and n.lower() != r["package"].lower())
            if names and not any(re.search(rf"\b{re.escape(n)}\b", corpus) for n in names):
                # A hint, not a verdict: the package's own code (a framework handling a
                # request, a decoder opening a file) can reach these functions without
                # our code naming them. So this stays open until the agent or a person decides.
                d = {"status": "under_investigation", "tier": 2, "confidence": "low",
                     "impact_statement": f"Symbol pre-screen: the advisory names {', '.join(names[:6])}, and our source never references them. That suggests, but does not prove, the vulnerable path is unused; {r['package']} can still call them internally."}
        if prev and d and (prev["status"], prev["tier"], prev["impact_statement"], prev["justification"]) == (d["status"], str(d["tier"]), d["impact_statement"], d.get("justification")):
            counts["skipped_existing"] += 1
            continue
        if prev:
            counts["retracted"] += 1
            stmts.append(("""MATCH (x:VexDecision {author: $a})-[:FOR]->(:Project {id: $pid}),
                             (x)-[:ASSESSES]->(:Vuln {id: $vid}) DETACH DELETE x""",
                          {"a": RULES_AUTHOR, "pid": pid, "vid": vid}))
        if d is None:
            counts["left_for_agent"] += 1
            continue
        counts[f"tier{d['tier']}"] += 1
        d.update(author=RULES_AUTHOR, created_at=at)
        stmts += _decision_stmt(pid, vid, r["release"], d)
    for i in range(0, len(stmts), 400):
        db.transaction(stmts[i:i + 400])
    return counts


def funnel(db: Store, pid: str) -> dict:
    _project(db, pid)
    vulns = {r["id"]: r for r in _vuln_rows(db, pid)}
    cur = current(db, pid)
    out = {"advisories": len(vulns), "tier1": 0, "tier2": 0, "agent": 0, "human": 0,
           "affected": 0, "not_affected": 0, "under_investigation": 0, "open": 0, "stale": len(stale(db, pid)),
           "awaiting_review": 0}
    open_severe = 0
    for vid, v in vulns.items():
        d = cur.get(vid)
        if not d:
            out["open"] += 1
            open_severe += SEV_RANK.get(v["severity"] or "unknown", 0) >= 3
            continue
        tier = d["tier"]
        key = {"1": "tier1", "2": "tier2", "3": "agent"}.get(tier, "human")
        out[key] += 1
        out[d["status"]] = out.get(d["status"], 0) + 1
        out["awaiting_review"] += d["review"] in ("proposed", "needs_rereview")
    out["open_severe"] = open_severe
    # What still needs a person, as CI and OpenVEX enforce it: an agent's unreviewed "safe" call counts.
    out["need_person"] = len(gate(db, pid, "open"))
    out["agent_safe_pending"] = out["need_person"] - out["affected"] - out["open"] - out["under_investigation"]
    return out


def gate(db: Store, pid: str, fail_on: str = "affected") -> list[dict]:
    """The advisories that fail a CI check: affected ones, plus undecided or
    under-investigation ones with fail_on='open'."""
    cur = current(db, pid)
    out = []
    for r in _vuln_rows(db, pid):
        d = cur.get(r["id"])
        status = enforced(d)["status"] if d else "open"
        if status == "affected" or (fail_on == "open" and status in ("open", "under_investigation")):
            out.append({"vuln": r["id"], "status": status, "severity": r["severity"]})
    return sorted({x["vuln"]: x for x in out}.values(), key=lambda x: x["vuln"])


def baseline_ids(doc: dict) -> set[str]:
    """Advisories a baseline already accepts: a `vexgraph check --write-baseline` file, or an
    OpenVEX document (its affected and under_investigation statements)."""
    if isinstance(doc, list):
        doc = {"failing": doc}
    if not isinstance(doc, dict):
        raise ValueError("baseline must be a --write-baseline file, an OpenVEX document or a list of advisory ids")
    if "statements" in doc:
        return {s["vulnerability"]["name"] for s in doc["statements"]
                if s.get("status") in ("affected", "under_investigation")}
    return {x["vuln"] if isinstance(x, dict) else x for x in doc.get("failing", [])}


def prior_decisions(db: Store, vid: str, k: int = 5) -> list[dict]:
    """Decisions already made on similar advisories (vector search, same CWE first),
    for the agent to re-verify rather than reason from scratch."""
    src = db.run(
        """MATCH (v:Vuln {id: $vid}) OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w)
        RETURN v.summary + ' ' + coalesce(v.details, '') AS t, collect(w.id) AS cwes""",
        {"vid": vid},
    )
    if not src:
        raise KeyError(vid)
    rows = db.run(
        """MATCH (v:Vuln)
        SEARCH v IN (VECTOR INDEX vuln_embedding FOR $q LIMIT 60) SCORE AS score
        MATCH (x:VexDecision)-[:ASSESSES]->(v) WHERE x.tier IN ['3', 'human']
        MATCH (x)-[:FOR]->(p:Project)
        OPTIONAL MATCH (v)-[:CLASSIFIED_AS]->(w:Weakness)
        WITH v, x, p, score, collect(w.id) AS cwes
        RETURN x.id AS decision, v.id AS vuln, v.summary AS summary, p.id AS project, x.status AS status,
               x.justification AS justification, x.impact_statement AS reason, x.author AS author,
               x.review AS review, x.review_reason AS review_reason, v.id = $vid AS same_advisory,
               cwes, score, any(c IN cwes WHERE c IN $cwes) AS same_cwe
        ORDER BY same_advisory DESC, same_cwe DESC, score DESC LIMIT $k""",
        {"q": embed(src[0]["t"]), "vid": vid, "cwes": src[0]["cwes"], "k": k},
    )
    return rows


# --- remediation ----------------------------------------------------------------

def verify(db: Store, pid: str) -> dict:
    """Receipts: re-check every live decision's evidence against the stored source.
    A citation passes when the file is still in the project and the line exists."""
    _project(db, pid)
    checked, failed = 0, []
    for vid, d in current(db, pid).items():
        for ev in d["evidence"]:
            checked += 1
            problems = check_evidence(db, pid, [ev])
            if problems:
                failed.append({"vuln": vid, "decision": d["id"], "evidence": ev, "problems": problems})
    with_evidence = sum(1 for d in current(db, pid).values() if d["evidence"])
    return {"citations": checked, "verified": checked - len(failed), "failed": failed,
            "decisions_with_evidence": with_evidence}


def spotlight(db: Store) -> dict | None:
    """The advisory the UI opens on first load: the clearest end-to-end story
    in the store. The qs trap in NodeGoat (the story the README and video tell)
    comes first when present, then a confirmed affected with evidence, then a
    sustained skeptic objection, then a package loaded only by name."""
    curated = db.run("""MATCH (:Project {id: 'owasp-nodegoat'})-[:INCLUDES]->(:Release {key: 'npm:qs@6.5.2'})<-[:AFFECTS]-(v:Vuln {id: 'GHSA-hrpp-h998-j3pp'})
                        RETURN v.id AS id""")
    best_story = {"project": "owasp-nodegoat", "vuln": "GHSA-hrpp-h998-j3pp",
                  "why": "No file imports qs, so a plain import check clears this. But Express parses every query string with qs (allowPrototypes on), so attacker input reaches the prototype pollution. Vexgraph follows the chain and keeps it open."} if curated else None
    if best_story:
        return best_story
    for pid in [p["id"] for p in db.run("MATCH (p:Project) RETURN p.id AS id ORDER BY id")]:
        for d in current(db, pid).values():
            if d["status"] == "affected" and d["evidence"]:
                return {"project": pid, "vuln": d["vuln"], "why": "Confirmed affected, with the line of code it rests on."}
    if best_story:
        return best_story
    rows = db.run(
        """MATCH (a:Argument {role: 'skeptic', sustained: true})-[:ABOUT]->(x:VexDecision)-[:ASSESSES]->(v:Vuln),
              (x)-[:FOR]->(p:Project)
        RETURN p.id AS project, v.id AS vuln ORDER BY a.created_at DESC LIMIT 1""")
    if rows:
        return {**rows[0], "why": "The skeptic agent overturned a 'not affected' call, citing this code."}
    rows = db.run(
        """MATCH (p:Project)-[:HAS_FILE]->(f:SourceFile)-[i:IMPORTS]->(k:Package)<-[:VERSION_OF]-(r:Release)<-[:AFFECTS]-(v:Vuln)
        WHERE NOT f.test AND '(string)' IN i.symbols AND (p)-[:INCLUDES]->(r)
          AND NOT EXISTS { MATCH (p)-[:HAS_FILE]->(g:SourceFile)-[j:IMPORTS]->(k) WHERE NOT '(string)' IN j.symbols }
        RETURN p.id AS project, v.id AS vuln, v.severity AS sev ORDER BY project DESC, vuln LIMIT 1""")
    if rows:
        return {"project": rows[0]["project"], "vuln": rows[0]["vuln"],
                "why": "Never imported, but loaded by name from config: a plain import check calls this safe. Vexgraph keeps it open."}
    return None


# --- review and argument -------------------------------------------------------

REVIEW_VERDICTS = ("approved", "rejected")


def review(db: Store, decision_id: str, verdict: str, reason: str, reviewer: str = "human") -> dict:
    """A person approves or rejects an agent's proposed decision. A rejection
    needs a reason: it is the feedback the next agent run reads."""
    if verdict not in REVIEW_VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(REVIEW_VERDICTS)}")
    if verdict == "rejected" and not reason.strip():
        raise ValueError("a rejection needs a reason, so the next run can learn from it")
    rows = db.run(
        """MATCH (x:VexDecision {id: $id}) SET x.review = $v, x.review_reason = $r, x.reviewer = $who,
               x.reviewed_at = $at
        RETURN x.id AS id, x.status AS status, x.review AS review""",
        {"id": decision_id, "v": verdict, "r": reason, "who": reviewer, "at": _now()},
    )
    if not rows:
        raise KeyError(decision_id)
    out = rows[0]
    if verdict == "rejected":
        out["tainted"] = taint(db, decision_id)
    return out


AUDIT_VERDICTS = ("agrees", "disagrees")


def audit(db: Store, decision_id: str, verdict: str, reason: str, auditor: str) -> dict:
    """An independent second check of an agent decision, by a separate model run or tool.
    It is evidence for the human reviewer, never a sign-off: it leaves `review` alone,
    so CI and OpenVEX keep treating an unreviewed "safe" call as under_investigation."""
    if verdict not in AUDIT_VERDICTS:
        raise ValueError(f"audit verdict must be one of {', '.join(AUDIT_VERDICTS)}")
    if not reason.strip() or not auditor.strip():
        raise ValueError("an audit needs a reason and says who ran it")
    rows = db.run(
        """MATCH (x:VexDecision {id: $id}) SET x.audit = $v, x.audit_reason = $r, x.audit_by = $who, x.audited_at = $at
        RETURN x.id AS id, x.review AS review, x.audit AS audit""",
        {"id": decision_id, "v": verdict, "r": reason, "who": auditor, "at": _now()},
    )
    if not rows:
        raise KeyError(f"no decision '{decision_id}'")
    return rows[0]


def pending_reviews(db: Store, pid: str | None = None) -> list[dict]:
    """Agent decisions waiting for a person: proposed, or sent back because they leaned on a rejection."""
    pids = [pid] if pid else [r["id"] for r in db.run("MATCH (p:Project) RETURN p.id AS id ORDER BY id")]
    out = []
    for p in pids:
        for d in decisions(db, p):
            if d["review"] in ("proposed", "needs_rereview") and not d["stale"]:
                out.append({**d, "project": p})
    return out


def relearn_targets(db: Store, pid: str, k: int = 4) -> list[dict]:
    """Open advisories in a project that look most like ones a person has reviewed (rejections
    first), so the next agent run is shown those reviews and records INFORMED_BY edges to them."""
    open_ids = {r["id"] for r in db.run(
        """MATCH (:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln) RETURN DISTINCT v.id AS id""",
        {"pid": pid})} - {v for v, d in current(db, pid).items() if d["tier"] != "2"}
    reviewed = db.run(
        """MATCH (x:VexDecision)-[:ASSESSES]->(v:Vuln) WHERE x.review IN ['approved', 'rejected']
        RETURN v.id AS vid, x.id AS decision, x.review AS review""")
    best: dict[str, dict] = {}
    for r in reviewed:
        if r["review"] == "rejected" and r["vid"] in open_ids:  # the rejected call itself reopened: redo it first
            best[r["vid"]] = {"vuln": r["vid"], "like": r["vid"], "decision": r["decision"],
                              "review": "rejected", "score": 1.0, "_rank": (True, 2.0)}
        hits = db.run(
            """MATCH (s:Vuln {id: $vid})
            MATCH (o:Vuln) SEARCH o IN (VECTOR INDEX vuln_embedding FOR s.embedding LIMIT 60) SCORE AS score
            WHERE o.id <> s.id RETURN o.id AS id, score""", {"vid": r["vid"]})
        for h in hits:
            if h["id"] not in open_ids:
                continue
            rank = (r["review"] == "rejected", h["score"])
            if h["id"] not in best or rank > best[h["id"]]["_rank"]:
                best[h["id"]] = {"vuln": h["id"], "like": r["vid"], "decision": r["decision"],
                                 "review": r["review"], "score": round(h["score"], 3), "_rank": rank}
    picked = sorted(best.values(), key=lambda b: b["_rank"], reverse=True)[:k]
    for b in picked:
        b.pop("_rank")
    return picked


def taint(db: Store, decision_id: str) -> list[str]:
    """A rejected decision taints every later decision that leaned on it, directly or through
    others (INFORMED_BY paths): unless a person already rejected them, they go back for review."""
    rows = db.run(
        """MATCH (bad:VexDecision {id: $id})<-[:INFORMED_BY*1..5]-(later:VexDecision)
        WHERE later.id <> $id AND NOT coalesce(later.review, '') IN ['rejected', 'refuted']
        SET later.review = 'needs_rereview', later.review_reason = 'leaned on rejected decision ' + $id,
            later.reviewer = 'ledger'
        RETURN DISTINCT later.id AS id""",
        {"id": decision_id},
    )
    return sorted(r["id"] for r in rows)


def argue(db: Store, pid: str, decision_id: str, role: str, claim: str, sustained: bool,
          path: str | None = None, line: int = 0) -> dict:
    """Record one side of the skeptic's debate over a decision, in one transaction.
    A sustained objection marks the decision refuted, so the advisory reopens."""
    if role not in ("skeptic", "defender"):
        raise ValueError("role must be skeptic or defender")
    problems = check_evidence(db, pid, [{"path": path, "line": line}]) if path else []
    if problems:
        sustained = False
        claim += f" [Citation did not check out: {'; '.join(problems)}]"
    aid = str(uuid.uuid4())
    stmts = [(
        """MATCH (x:VexDecision {id: $did})
        CREATE (a:Argument {id: $id, role: $role, claim: $claim, line: $line, sustained: $s, created_at: $at})
        CREATE (a)-[:ABOUT]->(x)""",
        {"did": decision_id, "id": aid, "role": role, "claim": claim, "line": int(line or 0), "s": sustained, "at": _now()},
    )]
    if path and not problems:
        stmts.append(("""MATCH (a:Argument {id: $id}), (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path})
                         CREATE (a)-[:CITES]->(f)""", {"id": aid, "pid": pid, "path": path}))
    if role == "skeptic" and sustained:
        stmts.append(("""MATCH (x:VexDecision {id: $did}) SET x.review = 'refuted',
                         x.review_reason = $claim, x.reviewer = 'skeptic-agent'""", {"did": decision_id, "claim": claim}))
    db.transaction(stmts)
    return {"id": aid, "decision": decision_id, "role": role, "sustained": sustained, "citation_problems": problems}


def _fix_version(affected_range: str, fixed_in: list[str], installed: str | None = None) -> str | None:
    """The first fixed release above the installed one. npm ranges can list several
    release lines ('<6.2.4 || >=6.5.0 <6.5.3'); each exclusive upper bound is a fix."""
    fixes = list(fixed_in or [])
    if not fixes:
        for part in (affected_range or "").split("||"):
            m = re.search(r"(?<!=)<\s*([0-9][\w.\-]*)\s*$", part.strip())
            if m:
                fixes.append(m.group(1))
    if installed:
        above = [f for f in fixes if _vkey(f) > _vkey(installed)]
        fixes = above or fixes
    return sorted(fixes, key=_vkey)[0] if fixes else None


def _vkey(v: str) -> Version:
    """Sortable version. PEP 440 understands both PyPI ('5.2b1' < '5.2') and npm
    ('1.2.3-beta.1') spellings; anything else falls back to its leading numbers."""
    try:
        return Version(str(v))
    except InvalidVersion:
        nums = re.findall(r"\d+", str(v).split("-")[0].split("+")[0])[:4]
        return Version(".".join(nums) or "0")


def _pypi_affected(version: str, fixed_in: list[str]) -> bool:
    """PyPI advisories list one fixed release per maintained line, e.g. Django
    ['3.2.25', '4.2.11', '5.0.3']. A version is safe if it is at or past the newest
    fix, or past a fix on its own major.minor line. Anything else stays affected,
    including lines that never got a fix."""
    v = _vkey(version)
    fixes = [_vkey(f) for f in fixed_in]
    if v >= max(fixes):
        return False
    return not any(f <= v and f.release[:2] == v.release[:2] for f in fixes)


def valid_version(eco: str, version: str) -> bool:
    version = (version or "").strip()
    if not version:
        return False
    if eco == "npm":
        import nodesemver

        return nodesemver.valid(version, loose=True) is not None
    try:
        Version(version)
        return True
    except InvalidVersion:
        return False


def upgrade_plan(db: Store, pid: str, include_not_affected: bool = False) -> list[dict]:
    """The minimum version bumps that clear every advisory still in play (open or
    affected). Decided not_affected advisories are left out unless asked."""
    _project(db, pid)
    cur = current(db, pid)
    rows = db.run(
        f"""MATCH (proj:Project {{id: $pid}})-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln)
        {ROOTS_OF_R}
        RETURN v.id AS vid, v.severity AS severity, v.affected_range AS range, v.fixed_in AS fixed_in,
               r.name AS package, r.version AS version, collect(DISTINCT {ROOT_NAME}) AS roots,
               exists {{ (proj)-[:DEPENDS_ON]->(r) }} AS direct""",
        {"pid": pid},
    )
    plan: dict[str, dict] = {}
    for row in rows:
        d = cur.get(row["vid"])
        if d and d["status"] == "not_affected" and not include_not_affected:
            continue
        fix = _fix_version(row["range"], row["fixed_in"] or [], row["version"])
        item = plan.setdefault(f"{row['package']}@{row['version']}", {
            "package": row["package"], "installed": row["version"], "direct": row["direct"],
            "min_safe_version": None, "clears": [], "severe": 0, "unknown_fix": [], "via": set()})
        item["via"].update(row["roots"])
        if fix and (item["min_safe_version"] is None or _vkey(fix) > _vkey(item["min_safe_version"])):
            item["min_safe_version"] = fix
        (item["clears"] if fix else item["unknown_fix"]).append(row["vid"])
        item["severe"] += SEV_RANK.get(row["severity"] or "unknown", 0) >= 3
    out = []
    for item in plan.values():
        item["clears"] = sorted(set(item["clears"]))
        item["unknown_fix"] = sorted(set(item["unknown_fix"]) - set(item["clears"]))
        via = sorted(item.pop("via") - {item["package"]})
        if item["direct"]:
            item["action"] = f"Bump {item['package']} to >= {item['min_safe_version']}" if item["min_safe_version"] else f"Replace or patch {item['package']} (no fixed release named)"
        else:
            target = f">= {item['min_safe_version']}" if item["min_safe_version"] else "a fixed release"
            item["action"] = f"Pull {item['package']} {target} by upgrading {', '.join(via[:3]) or 'its parent'}, or pin it with an override"
        item["via"] = via[:6]
        out.append(item)
    return sorted(out, key=lambda x: (-x["severe"], -len(x["clears"])))


# --- OpenVEX export -------------------------------------------------------------

def _purl(eco: str, name: str, version: str) -> str:
    return f"pkg:{eco}/{name.replace('@', '%40')}@{version}"


def openvex(db: Store, pid: str) -> dict:
    proj = db.run("MATCH (p:Project {id: $pid}) RETURN p.name AS name, p.source AS source, p.ecosystem AS eco", {"pid": pid})
    if not proj:
        raise KeyError(f"no project '{pid}'; list_projects shows the ids")
    p = proj[0]
    product = p["source"] if str(p["source"]).startswith("http") else f"pkg:generic/{pid}"
    rel = {r["key"]: r for r in db.run(
        "MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release) RETURN r.key AS key, r.ecosystem AS eco, r.name AS name, r.version AS version",
        {"pid": pid})}
    aliases = {r["id"]: r["aliases"] or [] for r in db.run("MATCH (v:Vuln) RETURN v.id AS id, v.aliases AS aliases")}
    statements = []
    for vid, d in sorted(current(db, pid).items()):
        d = enforced(d)
        r = rel.get(d["release"]) if d["release"] else None
        st = {
            "vulnerability": {"name": vid, "aliases": aliases.get(vid, [])},
            "products": [{"@id": product, **({"subcomponents": [{"@id": _purl(r["eco"], r["name"], r["version"])}]} if r else {})}],
            "status": d["status"],
            "timestamp": d["created_at"],
        }
        if d["status"] == "not_affected":
            st["justification"] = d["justification"]
            st["impact_statement"] = d["impact_statement"]
        if d["status"] == "affected":
            st["action_statement"] = d["action_statement"] or "Upgrade to a fixed version."
        if d["status"] == "under_investigation" and d["impact_statement"]:
            st["status_notes"] = d["impact_statement"]
        statements.append(st)
    body = json.dumps(statements, sort_keys=True)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://vexgraph.local/vex/{pid}/{hashlib.sha256(body.encode()).hexdigest()[:16]}",
        "author": "Vexgraph (rules, agent and human decisions)",
        "timestamp": _now(),
        "version": 1,
        "statements": statements,
    }


# --- agent runs (for replay without a key) --------------------------------------

def save_run(db: Store, pid: str | None, kind: str, question: str, result: dict) -> None:
    db.transaction([(
        """CREATE (a:AgentRun {id: $id, kind: $kind, question: $q, answer: $a, trace: $t, model: $m, at: $at,
                          usage: $u, cost_usd: $c})
        WITH a OPTIONAL MATCH (p:Project {id: $pid})
        FOREACH (_ IN CASE WHEN p IS NULL THEN [] ELSE [1] END | CREATE (a)-[:ABOUT]->(p))""",
        {"id": str(uuid.uuid4()), "kind": kind, "q": question, "a": result.get("answer", ""),
         "t": json.dumps(result.get("trace", [])), "m": result.get("model"), "at": _now(), "pid": pid,
         "u": json.dumps(result.get("usage") or {}), "c": result.get("cost_usd")},
    )])


def last_run(db: Store, pid: str | None, kind: str, question: str | None = None) -> dict | None:
    rows = db.run(
        """MATCH (a:AgentRun {kind: $kind}) OPTIONAL MATCH (a)-[:ABOUT]->(p:Project)
        WITH a, p WHERE ($pid IS NULL OR p.id = $pid) AND ($q IS NULL OR a.question = $q)
        RETURN a.question AS question, a.answer AS answer, a.trace AS trace, a.model AS model, a.at AS at
        ORDER BY at DESC LIMIT 1""",
        {"kind": kind, "pid": pid, "q": question},
    )
    if not rows:
        return None
    r = rows[0]
    return {**r, "trace": json.loads(r["trace"] or "[]"), "replay": True}


# --- what-if ---------------------------------------------------------------------

def _still_affected(eco: str, version: str, affected_range: str, fixed_in: list[str]) -> bool:
    if eco == "npm":
        import nodesemver

        rng = affected_range.split(" ", 1)[1] if " " in affected_range else affected_range
        try:
            return bool(nodesemver.satisfies(version, rng, loose=True))
        except Exception:
            return True
    if fixed_in:
        return _pypi_affected(version, fixed_in)
    return True


def simulate_upgrade(db: Store, pid: str, package: str, version: str) -> dict:
    """Pretend the project installs `package@version` instead of what it has now.
    The change is made inside a Relate transaction, measured, and rolled back."""
    cur = db.run(
        """MATCH (:Project {id: $pid})-[:INCLUDES]->(r:Release) WHERE toLower(r.name) = toLower($name)
        RETURN r.key AS key, r.ecosystem AS eco, r.name AS name, r.version AS version ORDER BY r.key""",
        {"pid": pid, "name": package},
    )
    if not cur:
        raise KeyError(f"{package} is not installed in {pid}")
    version = (version or "").strip()
    if not valid_version(cur[0]["eco"], version):
        raise ValueError(f"'{version}' is not a valid {cur[0]['eco']} version")
    # A project can install several versions of one package (NodeGoat has qs 0.6.6, 5.2.1 and
    # 6.5.2). Bumping to `version` replaces the newest one at or below it, not the first by key.
    below = [r for r in cur if _vkey(r["version"]) <= _vkey(version)]
    old = max(below, key=lambda r: _vkey(r["version"])) if below else cur[0]
    new_key = f"{old['eco']}:{old['name']}@{version}"
    advisories = db.run(
        "MATCH (v:Vuln)-[:AFFECTS]->(:Release {key: $k}) RETURN v.id AS id, v.affected_range AS rng, v.fixed_in AS fixed, v.severity AS sev",
        {"k": old["key"]},
    )
    # If the target release is already in the graph (another project installs it),
    # its own AFFECTS edges are better evidence than our range check.
    known = {r["id"] for r in db.run("MATCH (v:Vuln)-[:AFFECTS]->(:Release {key: $k}) RETURN v.id AS id", {"k": new_key})}
    still = sorted({a["id"] for a in advisories
                    if new_key == old["key"] or a["id"] in known
                    or _still_affected(old["eco"], version, a["rng"] or "", a["fixed"] or [])})
    cleared = sorted({a["id"] for a in advisories} - set(still))
    writes = [
        ("""MATCH (p:Project {id: $pid})-[i:INCLUDES]->(r:Release {key: $old})
         MERGE (n:Release {key: $new}) SET n.name = r.name, n.version = $ver, n.ecosystem = r.ecosystem
         CREATE (p)-[:INCLUDES {dev: i.dev, inferred: false}]->(n)
         DELETE i""", {"pid": pid, "old": old["key"], "new": new_key, "ver": version}),
        ("""UNWIND $ids AS vid MATCH (v:Vuln {id: vid}), (n:Release {key: $new}) MERGE (v)-[:AFFECTS]->(n)""",
         {"ids": still, "new": new_key}),
    ]
    reads = [
        ("""MATCH (x:VexDecision)-[:FOR]->(p:Project {id: $pid}), (x)-[:FOR_VERSION]->(r:Release {key: $old}), (x)-[:ASSESSES]->(v:Vuln)
         WHERE NOT (p)-[:INCLUDES]->(r)
         RETURN v.id AS vuln, x.status AS status, x.author AS author""", {"pid": pid, "old": old["key"]}),
        ("""MATCH (p:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln) RETURN count(DISTINCT v) AS n""", {"pid": pid}),
    ]
    stale_after, remaining = db.simulate(writes, reads)
    before = db.run("MATCH (:Project {id: $pid})-[:INCLUDES]->(:Release)<-[:AFFECTS]-(v:Vuln) RETURN count(DISTINCT v) AS n", {"pid": pid})[0]["n"]
    return {"package": old["name"], "from": old["version"], "to": version, "cleared": cleared, "still_affecting": still,
            "vulns_before": before, "vulns_after": remaining[0]["n"],
            "decisions_that_go_stale": stale_after, "rolled_back": True}
