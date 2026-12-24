#!/usr/bin/env python3
"""z-agent-guard hook entry: PreToolUse / PostToolUse / PostToolUseFailure (Bash) and
UserPromptSubmit. Full documentation: docs/z-agent-guard.md.

Each Bash call is split into subcommands ("parts"). Each part is one of:
- ok:      trivial (echo, cd, ...), read-only sudo, rm inside a tmp dir, read-only
           docker/podman/git subcommands, authorized git operations
- defer:   anything else unguarded -> left to settings rules + auto-mode classifier
- guarded: needs a rule (kinds: script, inline, pkill, container, cmd)

Any guarded part without an allow rule -> "ask", with proposed rules recorded as
pending; PostToolUse learns them once the call ran (= the user approved). All parts
allowed and everything else ok -> "allow". Some part deferred -> no output (a hook
allow would approve the whole compound command). Any matching deny rule -> "deny".

Unsure -> "ask". A parse bug should only ever cost an extra prompt.

Test: python3 z-agent-guard.py --test "<command>" [cwd]
"""
import json
import os
import re
import sys

from . import ledger
from .defaults import EDIT_INTEREST_RE, EDIT_TOOLS, INTEREST_RE
from .util import nowText, projectOf, short
from .parse import Ask
from .rules import REVIVED, USED_RULES, explainPart, lookup, proposeRule, ruleIdentity
from .storage import Lock, RulesFileError, emptyRules, learnApproval, loadArchive, loadRecovery, loadRules, openRules, prunePending, recordPending, recordUsage, reviveRules, rulesFileWarning, saveRecovery, saveRules
from .analyze import Ctx, Part, addEdit, analyzeScript
from .grants import gitAuthFrom, handlePrompt, lastUserPrompt


# ---------------------------------------------------------------- decision

def shapeNote(cmd, ctx):
    """Flag compound/multi-line commands so the asked-about part isn't the only thing
    you notice in a long command."""
    lines = cmd.count("\n") + 1
    bits = []
    if ctx.nCommands > 1:
        bits.append(f"{ctx.nCommands} commands")
    if lines > 1:
        bits.append(f"{lines} lines")
    if ctx.heredocBodies:
        n = len(ctx.heredocBodies)
        bits.append(f"{n} heredoc" + ("s" if n > 1 else ""))
    return f"[{', '.join(bits)}; asking about:] " if bits else ""


def decide(cmd, cwd, session="", data=None, gitAuth=()):
    """Returns (decision or None, reason, proposedRules). Rules that decided parts are
    left in USED_RULES."""
    USED_RULES.clear()
    REVIVED.clear()
    data = data if data is not None else loadRules()
    grant = data.get("grants", {}).get(session, {})
    # chmod is only of interest when a chmod rule could cover it
    chmod = "chmod" in cmd and any(r.get("kind") == "chmod" for r in data["rules"])
    if not (INTEREST_RE.search(cmd) or EDIT_INTEREST_RE.search(cmd) or grant.get("cmds") or chmod):
        return None, "nothing guarded", []
    project = projectOf(cwd)
    ctx = Ctx(cwd)
    ctx.gitAuth = set(gitAuth) | set(grant.get("git", []))
    ctx.grantCmds = grant.get("cmds", [])
    ctx.rules = data["rules"]
    ctx.session, ctx.project = session, project
    ctx.external = ledger.bringsOutsideContent(cmd)
    try:
        analyzeScript(cmd, ctx)
    except Ask as e:
        if not INTEREST_RE.search(cmd) and not grant.get("cmds"):
            # only of interest for its file writes: a parse problem there isn't worth a
            # prompt the guard wouldn't have made before edit rules existed
            return None, f"agent guard: {e}; left to rules", []
        whole = Part("cmd", re.sub(r"\s+", " ", cmd).strip(), str(e))
        d = lookup(data["rules"], whole, session, project)
        if d == "deny":
            return "deny", f"agent guard: blocked by a deny rule ({e})", []
        if d == "allow":
            return None, f"agent guard: whole command allowed by rule ({e})", []
        return "ask", f"agent guard: {e}", [] if d == "ask" else [proposeRule(whole, session, project)]
    except Exception as e:  # any bug -> ask, never allow
        return "ask", f"agent guard error: {type(e).__name__}: {e}", []
    if not INTEREST_RE.search(cmd) and not grant.get("cmds"):
        # only of interest for its file writes: judge just those, the rest is left to
        # settings rules as before
        kinds = ("edit", "chmod")
        if not any(p.kind in kinds for p in ctx.parts):
            return None, "nothing guarded", []
        if any(p.kind not in kinds for p in ctx.parts):
            ctx.parts = [p for p in ctx.parts if p.kind in kinds]
            ctx.allTrivial = False
    return judgeParts(ctx, data, cmd)


def decideEdit(tool, path, cwd, session="", data=None):
    """Edit/Write/NotebookEdit tool call: one edit part for its file."""
    USED_RULES.clear()
    REVIVED.clear()
    data = data if data is not None else loadRules()
    ctx = Ctx(cwd)
    ctx.rules, ctx.session, ctx.project = data["rules"], session, projectOf(cwd)
    try:
        addEdit(path or "", ctx, how=tool)
    except Ask as e:
        return "ask", f"agent guard: {e}", []
    except Exception as e:  # any bug -> ask, never allow
        return "ask", f"agent guard error: {type(e).__name__}: {e}", []
    return judgeParts(ctx, data, f"{tool} {path}")


def judgeParts(ctx, data, cmd):
    session, project = ctx.session, ctx.project
    asks, proposals, seen = [], [], set()
    if not ctx.external and any("claude" in r for r in data["rules"]):
        # a file this same call writes won't be what we'd be vouching for
        written = {p.path for p in ctx.parts if p.kind == "edit"}
        for part in ctx.parts:
            if part.action and not part.env and (part.action == "edit" or part.path not in written):
                part.prov = ledger.provenance(part.path, session)
    for part in ctx.parts:
        if (part.kind, part.match, part.sha, part.env) in seen:
            continue
        seen.add((part.kind, part.match, part.sha, part.env))
        d = lookup(data["rules"], part, session, project)
        if d is None and not data.get("noArchive"):
            n = len(USED_RULES)
            d = lookup(loadArchive(), part, session, project)
            REVIVED.extend(USED_RULES[n:])
        if d == "deny":
            return "deny", f"agent guard: blocked by a deny rule: '{short(part.match, 120)}'" + \
                (f" on {part.env}" if part.env else ""), []
        if d == "allow":
            continue
        if d == "defer" or (d is None and part.optional):
            ctx.allTrivial = False  # no verdict from us: settings rules and classifier
            continue
        if d == "ask":
            asks.append(part.desc + " [rule says ask]")
        else:
            why = explainPart(part, data["rules"], session, project)
            asks.append(part.desc + (f" ({why})" if why else ""))
            prop = proposeRule(part, session, project)
            if not any(ruleIdentity(q) == ruleIdentity(prop) for q in proposals):
                proposals.append(prop)
    for why, part in ctx.gitAsks:
        asks.append(why)
        if part is not None:
            # shown in pending as "ask" (= the default); saved only if you edit it
            proposals.append({**proposeRule(part, session, project), "decision": "ask"})
    if asks:
        return "ask", "agent guard: " + shapeNote(cmd, ctx) + "; ".join(asks), proposals
    if ctx.allTrivial:
        return "allow", "agent guard: all guarded parts allowed", []
    return None, "agent guard: guarded parts allowed; rest left to rules", []


def handlePre(data):
    tool = data.get("tool_name", "Bash")
    ti = data.get("tool_input") or {}
    if tool == "Bash":
        cmd = ti.get("command", "")
        run = lambda rules, auth: decide(cmd, data.get("cwd"), session, rules, auth)  # noqa: E731
    else:
        path = ti.get(EDIT_TOOLS.get(tool, "file_path"), "")
        cmd = f"{tool} {path}"
        run = lambda rules, auth: decideEdit(tool, path, data.get("cwd"), session, rules)  # noqa: E731
    session = data.get("session_id", "")
    tid = data.get("tool_use_id")
    gitAuth = gitAuthFrom(*lastUserPrompt(data.get("transcript_path"))) \
        if tool == "Bash" and re.search(r"\bgit\b", cmd) else set()
    with Lock():
        rules, err = openRules()
    if err and data.get("permission_mode") == "bypassPermissions":
        return  # can't check deny rules; skip-permissions means no prompts
    if err:
        # unusable rules file: ask about everything, but still record what we'd propose
        # so an approval now can be learned once the file is fixed
        _, reason, proposals = run(emptyRules(), gitAuth)
        decision = "ask"
        reason = rulesFileWarning(err) + (reason or "")
        if proposals and tid:
            with Lock():
                rec = loadRecovery()
                rec["pending"].append({"toolUseId": tid, "at": nowText(), "cmd": cmd[:500],
                                       "rules": proposals})
                rec["pending"] = prunePending(rec["pending"])
                saveRecovery(rec)
    else:
        decision, reason, proposals = run(rules, gitAuth)
        reviveRules(list(REVIVED))
        recordUsage(list(USED_RULES))
        if decision == "ask" and data.get("permission_mode") == "bypassPermissions":
            return  # skip-permissions session: a hook "ask" would still prompt; deny still applies
        if decision == "ask" and proposals and tid:
            with Lock():
                rules, err = openRules()
                entry = {"toolUseId": tid, "at": nowText(), "cmd": cmd[:500], "rules": proposals,
                         "original": json.loads(json.dumps(proposals))}
                if err:  # broke between the two reads
                    rec = loadRecovery()
                    rec["pending"].append(entry)
                    saveRecovery(rec)
                else:
                    recordPending(rules, entry)
                    saveRules(rules)
    if decision != "deny" and tid:
        trackFiles(lambda: ledger.before(tid, session, data.get("cwd"), **(
            {"cmd": cmd} if tool == "Bash" else {"path": path})))
    if decision:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }}))


def trackFiles(fn):
    """Ledger bookkeeping never changes a decision: on failure files just stay unknown."""
    try:
        with Lock():
            fn()
    except Exception as e:
        print(f"agent guard: file ledger: {type(e).__name__}: {e}", file=sys.stderr)


def handlePost(data):
    """The call ran, so if we asked about it the user approved: keep its rules."""
    tid = data.get("tool_use_id")
    if not tid:
        return
    trackFiles(lambda: ledger.after(tid))
    scripts = []
    with Lock():
        rules, err = openRules()
        if err:
            # can't touch the rules file; note the approval for when it's fixed, if we
            # might have asked about this call
            rec = loadRecovery()
            if tid not in rec["approved"]:
                rec["approved"].append(tid)
                rec["approved"] = rec["approved"][-200:]
                saveRecovery(rec)
            return
        entry = next((p for p in rules["pending"] if p.get("toolUseId") == tid), None)
        if learnApproval(rules, tid):
            saveRules(rules)
            scripts = [r["match"] for r in entry["rules"] if r.get("kind") == "script"]
    for path in scripts:
        trackFiles(lambda: ledger.approve(path, data.get("session_id", "")))


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--test":
        cwd = sys.argv[3] if len(sys.argv) > 3 else os.getcwd()
        try:
            d, reason, props = decide(sys.argv[2], cwd, "test",
                                      gitAuth=os.environ.get("GIT_AUTH", "").split())
        except RulesFileError as e:
            d, reason, props = "ask", rulesFileWarning(e), []
        print(d, "|", reason)
        for p in props:
            print("   proposes:", json.dumps(p))
        return
    try:
        data = json.load(sys.stdin)
    except Exception:
        return
    if data.get("hook_event_name") == "UserPromptSubmit":
        handlePrompt(data)
        return
    if data.get("tool_name") != "Bash" and data.get("tool_name") not in EDIT_TOOLS:
        return
    if data.get("hook_event_name", "").startswith("PostToolUse"):
        handlePost(data)
        return
    try:
        handlePre(data)
    except Exception as e:  # never let a crash fall through to "no decision"
        if data.get("permission_mode") == "bypassPermissions":
            return
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": f"agent guard crashed ({type(e).__name__}: {e}); asking to be safe",
        }}))


if __name__ == "__main__":
    main()
