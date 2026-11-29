#!/usr/bin/env python3
"""Copy the Edit(...)/Write(...) permission entries from Claude Code settings files into
edit rules of a z-agent-guard config dir. One-time; re-running skips rules already there.

    tools/importSettings.py CONFIG_DIR [--seed] [settings.json ...]

Default settings files: ~/.claude/settings.json and ~/.claude/settings.local.json.
--seed also adds the starter edit rules (edits inside the project or a tmp dir allowed).
Settings path forms: //abs -> /abs, ~/x -> {home}/x, /x -> relative to the settings
file's folder, x or ./x -> {project}/x, **/x unchanged.
"""
import json
import os
import re
import sys

HOME = os.path.expanduser("~")
SEED = [
    {"decision": "allow", "kind": "edit", "match": "{project}/**", "session": "*", "path": "/",
     "env": "*", "from": "starter: edits inside the session's project"},
    {"decision": "allow", "kind": "edit", "match": "re:.*/tmp/.+", "session": "*", "path": "/",
     "env": "*", "from": "starter: edits inside any tmp dir"},
    {"decision": "allow", "kind": "edit", "match": "{home}/.claude/projects/*/memory/**", "session": "*",
     "path": "/", "env": "*", "from": "starter: Claude Code's own memory files"},
]


def convert(pattern, settingsDir):
    if pattern.startswith("//"):
        return pattern[1:]
    if pattern == "~" or pattern.startswith("~/"):
        return "{home}" + pattern[1:]
    if pattern.startswith("**"):
        return pattern
    if pattern.startswith("/"):
        return settingsDir.rstrip("/") + pattern
    return "{project}/" + re.sub(r"^\./", "", pattern)


def rulesFrom(path):
    try:
        with open(path) as f:
            perms = json.load(f).get("permissions", {})
    except (OSError, ValueError) as e:
        print(f"skip {path}: {e}", file=sys.stderr)
        return []
    out = []
    for decision in ("deny", "ask", "allow"):
        for entry in perms.get(decision, []):
            m = re.fullmatch(r"(Edit|Write|MultiEdit|NotebookEdit)\((.+)\)", str(entry).strip())
            if not m:
                continue
            out.append({"decision": decision, "kind": "edit",
                        "match": convert(m.group(2), os.path.dirname(os.path.abspath(path))),
                        "session": "*", "path": "/", "env": "*",
                        "from": f"imported from {path.replace(HOME, '~')}: {entry}"})
    return out


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    configDir, seed = args[0], "--seed" in args
    files = [a for a in args[1:] if a != "--seed"] or \
        [os.path.join(HOME, ".claude", f) for f in ("settings.json", "settings.local.json")]
    rulesPath = os.path.join(configDir, "rules.json")
    with open(rulesPath) as f:
        data = json.load(f)
    have = {(r.get("decision"), r.get("kind"), r.get("match")) for r in data["rules"]}
    new = (SEED if seed else []) + [r for f in files for r in rulesFrom(f)]
    added = 0
    for r in new:
        key = (r["decision"], r["kind"], r["match"])
        if key not in have:
            have.add(key)
            data["rules"].append(r)
            added += 1
    tmp = rulesPath + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, rulesPath)
    print(f"added {added} edit rules to {rulesPath} ({len(new) - added} already there)")


if __name__ == "__main__":
    main()
