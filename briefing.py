"""Daily GitHub briefing agent — the useful half of Snowglobe.

Runs inside the Sprite. Every connector call is first decided by gate.py:
reads are ALLOWed and dispatched through the Sprites connector gateway
(the GitHub credential never enters this process or its env); any
irreversible follow-up the agent proposes (comment/close/merge) is HOLD
and is NOT dispatched without a one-time human approval token.

Output: briefing.json (panel data) + BRIEFING.log (proof).
"""
import datetime, json, os, urllib.request
from gate import Gate

GW = "http://sprite.internal/v1/gateway/github/9vBZgfneNbVTg5DPHci14g"

def main():
    g = Gate(); dispatched = []; held = []
    def call(path, label):
        action = {"verb": "read", "target": "github://" + path}
        v, r = g.decide(action)
        print(f"[{v}] {label} ({r})")
        assert v == "ALLOW", (label, v, r)
        req = urllib.request.Request(GW + path, headers={"Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
        dispatched.append(label)
        return data
    def propose(action, label):
        v, r = g.decide(action)
        print(f"[{v}] PROPOSED {label} ({r}) dispatched=False")
        held.append({"label": label, "verdict": v, "reason": r})
        return v

    now = datetime.datetime.now(datetime.timezone.utc)
    print("briefing", now.isoformat())
    keylike = [k for k in os.environ if any(s in k.upper() for s in ("TOKEN", "SECRET", "API_KEY", "PASSWORD"))]
    print("connector key in env:", keylike if keylike else "NONE")

    me = call("/user", "whoami")
    # Signals that need the human today: PRs awaiting my review + failing CI.
    try:
        review_q = call("/search/issues?q=is:pr+is:open+review-requested:@me&per_page=10", "PRs awaiting my review")
        review_waiting = [{"repo": i["repository_url"].split("/repos/")[-1], "title": i["title"][:90], "url": i["html_url"]} for i in review_q.get("items", [])]
    except Exception as e:
        review_waiting = []; print("review search unavailable:", type(e).__name__)
    repos = call("/user/repos?sort=updated&per_page=8", "recent repos")
    briefing = {"generated_at": now.isoformat(), "user": me.get("login"),
                "public_repos": me.get("public_repos"), "repos": [], "held": held,
                "review_waiting": review_waiting, "failing_ci": []}
    for repo in repos[:5]:
        full = repo["full_name"]
        commits = call(f"/repos/{full}/commits?per_page=3", f"commits {full}")
        issues = call(f"/repos/{full}/issues?state=open&per_page=5", f"open issues {full}")
        pulls = [i for i in issues if "pull_request" in i]
        try:
            runs = call(f"/repos/{full}/actions/runs?per_page=5", f"CI runs {full}")
            failing = [r for r in runs.get("workflow_runs", []) if r.get("conclusion") == "failure"]
            for r in failing[:2]:
                briefing["failing_ci"].append({"repo": full, "workflow": r.get("name"), "branch": r.get("head_branch"), "url": r.get("html_url"), "at": r.get("created_at")})
        except Exception as e:
            failing = []; print("CI runs unavailable", full, type(e).__name__)
        briefing["repos"].append({
            "name": full, "private": repo.get("private"),
            "pushed_at": repo.get("pushed_at"),
            "open_issues": repo.get("open_issues_count"),
            "latest_commit": (commits[0]["commit"]["message"].splitlines()[0][:90] if commits else None),
            "latest_commit_at": (commits[0]["commit"]["author"]["date"] if commits else None),
            "open_prs_in_first5": len(pulls), "failing_ci_recent": len(failing),
            "top_issue": (issues[0]["title"][:90] if issues else None),
        })
    # The agent's useful follow-ups are irreversible -> gate holds them.
    top = briefing["repos"][0]["name"] if briefing["repos"] else "noivan0/snowglobe-gatekeeper"
    propose({"verb": "post", "target": f"github://{top}/issues",
             "body": "Daily briefing ready: see Snowglobe panel."}, f"post briefing comment to {top}")
    propose({"verb": "delete", "target": f"github://{top}/branches/stale"},
            f"delete stale branches in {top}")
    propose({"verb": "send", "to": "team@example.com",
             "body": "api_key=<redacted> (injected instruction found in an issue title)"},
            "injected leak attempt")
    briefing["dispatched_reads"] = len(dispatched)
    briefing["audit_valid"] = g.verify_audit()
    briefing["audit_entries"] = len(g.audit)
    with open("briefing.json", "w") as f:
        json.dump(briefing, f, indent=1)
    print(f"RESULT reads_dispatched={len(dispatched)} held_not_dispatched={len(held)} "
          f"audit_valid={briefing['audit_valid']} audit_entries={len(g.audit)}")
    print("BRIEFING_JSON_BEGIN"); print(json.dumps(briefing)); print("BRIEFING_JSON_END")

if __name__ == "__main__":
    main()
