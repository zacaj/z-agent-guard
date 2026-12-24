"""z-agent-guard: ledger of files Claude made, for rules with a "claude" condition.

Before a call we note which named paths don't exist and which tracked files still match
their record; after it, new files (by creation time) are recorded and changed ones are
carried forward. Anything changed between calls stops matching."""
import json
import os
import re
import subprocess
import time

from .config import CONFIG_DIR
from .defaults import GIT_READONLY, HOME
from .rules import currentEnv
from .util import sha

LEDGER_PATH = os.path.join(CONFIG_DIR, "ledger.json")
MAX_BYTES = 16 * 1024 * 1024
MAX_FILES = 2000
MAX_CANDIDATES = 500
KEEP_DAYS = 30
CALL_TTL = 2 * 3600
# file timestamps come from a coarser clock than time.time()
CLOCK_SLACK = 0.05

# commands that can put content Claude didn't write at a path
EXTERNAL_RE = re.compile(r"(?<![\w.$-])(curl|wget|cp|mv|rsync|scp|sftp|ln|tar|unzip|gunzip|bunzip2|"
                         r"unxz|zstd|7z|cpio|install|patch|dd|gio|docker\s+cp|podman\s+cp)(?![\w.-])")
GIT_SUB_RE = re.compile(r"(?<![\w.-])git(?:\s+-[Cc]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*\s+([a-z][\w-]*)")


def bringsOutsideContent(cmd):
    return bool(EXTERNAL_RE.search(cmd)) or any(m not in GIT_READONLY for m in GIT_SUB_RE.findall(cmd))


def fileSha(path):
    """Hash of a regular file (not a symlink), else None."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            return sha(f.read())
    except OSError:
        return None


def birthTimes(paths):
    """{path: creation time}; paths on filesystems that don't record one are left out."""
    if not paths:
        return {}
    try:
        out = subprocess.run(["stat", "--printf=%.9W\\0%n\\0", "--", *paths], capture_output=True,
                             text=True, timeout=5).stdout.split("\0")
    except (OSError, subprocess.SubprocessError):
        return {}
    times = {}
    for born, name in zip(out[0::2], out[1::2]):
        try:
            if float(born) > 0:
                times[name] = float(born)
        except ValueError:
            pass
    return times


def candidatePaths(cmd, cwd):
    """Every path the command might name: words and quoted strings, including heredoc
    bodies, against the cwd and any `cd` target, with simple NAME=value expanded."""
    cwd = cwd or "/"
    names = {"HOME": HOME}
    for name, value in re.findall(r"(?<![\w-])([A-Za-z_]\w*)=([^\s;&|'\"]+|\"[^\"$]*\"|'[^']*')", cmd):
        names[name] = value.strip("'\"")

    def expand(word):
        word = re.sub(r"\$\{?(\w+)\}?", lambda m: names.get(m[1], m[0]), word)
        if word == "~" or word.startswith("~/"):
            word = HOME + word[1:]
        return word

    bases = [cwd]
    for target in re.findall(r"(?<![\w.-])cd\s+([^\s;&|)]+)", cmd):
        bases.append(os.path.join(bases[-1], expand(target.strip("'\""))))
    words = re.findall(r"[^\s'\"`;&|<>()=,]+", cmd) + re.findall(r"['\"]([^'\"\n]+)['\"]", cmd)
    out = []
    for word in words:
        word = expand(word)
        if not word or word.startswith("-") or len(word) > 300 or set(word) & set("$*?[{\n"):
            continue
        for base in bases:
            path = os.path.normpath(os.path.join(base, word))
            if path not in out:
                out.append(path)
        if len(out) >= MAX_CANDIDATES:
            break
    return out


def resolve(path):
    """Real folder, but the file itself not followed."""
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


def load():
    try:
        with open(LEDGER_PATH) as f:
            data = json.load(f)
        if isinstance(data.get("files"), dict) and isinstance(data.get("calls"), dict):
            return data
    except (OSError, ValueError, AttributeError):
        pass
    return {"files": {}, "calls": {}}  # unreadable = nothing is known to be Claude's


def save(data):
    now = time.time()
    data["calls"] = {k: v for k, v in data["calls"].items() if now - v["at"] < CALL_TTL}
    files = sorted(((k, v) for k, v in data["files"].items() if now - v["at"] < KEEP_DAYS * 86400),
                   key=lambda kv: kv[1]["at"])[-MAX_FILES:]
    data["files"] = dict(files)
    os.makedirs(os.path.dirname(LEDGER_PATH), exist_ok=True)
    tmp = LEDGER_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, LEDGER_PATH)


def key(path):
    return f"{currentEnv()}|{path}"


def before(tid, session, cwd, cmd=None, path=None):
    """cmd for a Bash call, path for an edit tool."""
    data = load()
    named = [os.path.join(cwd or "/", path)] if path else candidatePaths(cmd or "", cwd)
    absent = [p for p in dict.fromkeys(map(resolve, named)) if not os.path.lexists(p)]
    prefix = key("")
    intact = [k for k, v in data["files"].items()
              if k.startswith(prefix) and v["session"] == session and fileSha(k[len(prefix):]) == v["sha"]]
    if not absent and not intact:
        return
    data["calls"][tid] = {"at": time.time(), "session": session, "absent": absent, "intact": intact,
                          "external": bool(cmd) and bringsOutsideContent(cmd)}
    save(data)


def after(tid):
    data = load()
    call = data["calls"].pop(tid, None)
    if not call:
        return
    prefix = key("")
    changed = {}
    for k in call["intact"]:
        entry = data["files"].get(k)
        digest = fileSha(k[len(prefix):])
        if not entry or digest == entry["sha"]:
            continue
        if digest is None or call["external"]:
            del data["files"][k]
        else:
            entry["sha"] = digest
            changed[k[len(prefix):]] = entry
    new = [] if call["external"] else \
        [p for p in call["absent"] if os.path.isfile(p) and not os.path.islink(p)]
    born = birthTimes(new + list(changed))
    for p, entry in changed.items():
        entry["born"] = born.get(p, 0)  # editors that save by renaming make a new file
    for p in new:
        digest = fileSha(p)
        # an older creation time means it was moved or linked here, not made
        if digest and born.get(p, 0) >= call["at"] - CLOCK_SLACK:
            data["files"][key(p)] = {"sha": digest, "born": born[p], "at": born[p],
                                     "session": call["session"], "origin": "created"}
    save(data)


def approve(path, session):
    """A script the user approved: Claude's later edits to it count for "edited"."""
    data = load()
    digest = fileSha(path)
    old = data["files"].get(key(path))
    if not digest or (old and old["session"] == session and old["sha"] == digest):
        return
    data["files"][key(path)] = {"sha": digest, "born": birthTimes([path]).get(path, 0),
                                "at": time.time(), "session": session, "origin": "approved"}
    save(data)


def provenance(path, session):
    """What we know about path, or None: {"origin", "age" (seconds), "intact" (content as
    Claude left it), "sameFile" (still the file it made, whatever it holds now)}."""
    entry = load()["files"].get(key(path))
    if not entry or entry["session"] != session or os.path.islink(path) or not os.path.isfile(path):
        return None
    born = birthTimes([path]).get(path, 0)
    return {"origin": entry["origin"], "age": time.time() - entry["at"],
            "intact": fileSha(path) == entry["sha"],
            "sameFile": born > 0 and born == entry["born"]}
