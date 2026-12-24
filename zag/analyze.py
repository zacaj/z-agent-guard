"""z-agent-guard: analyze (moved verbatim from the single-file hook)."""
import glob
import os
import re

from .defaults import XARGS_VALUE_OPTS, ASSIGN_RE, COMPOSE_READONLY, CONTAINER_DESTRUCTIVE, CONTAINER_READONLY, CONTAINER_TOOLS, EXEC_WRAPPERS, GIT_BRANCH_LIST_FLAGS, GIT_FILTER_OPTS, GIT_KEYWORD, GIT_READONLY, GIT_TAG_LIST_FLAGS, GIT_RISKY, GIT_VALUE_OPTS, GLOB_CHARS, GUARDED, HOME, INTEREST_RE, INTERP_RE, RUN_BOOL_FLAGS, RUN_DROP_VALUE, RUN_KEEP_FLAGS, RUN_KEEP_NETWORK_HOST, RUN_KEEP_VALUE, SAFE_SUDO, SAFE_SUDO_BAD_ARGS, SCRATCH_ROOTS, SHELLS, SIMPLE_WRAPPERS, SSH_FORWARD_OPTS, SSH_LOCAL_EXEC_OPTIONS, SSH_VALUE_OPTS, SUDO_ENV_FLAGS, SUDO_OK_FLAGS, TRIVIAL
from .ledger import resolve
from .util import sha
from .parse import Ask, commandSubstitutions, joinWords, maskInertSubstitutions, splitCommands, stripHeredocs, stripRedirects, stripWrappers, tokenize
from .rules import lookup, ruleMatches, textMatches


# ---------------------------------------------------------------- parsing

def isDenied(part, ctx):
    """Whether a deny rule matches part (deny always wins, even where no rule is needed)."""
    return any(r.get("decision") == "deny" and ruleMatches(r, part, ctx.session, ctx.project)
               for r in ctx.rules)


def realRoots():
    return [os.path.realpath(r) for r in SCRATCH_ROOTS]


# ---------------------------------------------------------------- analysis

class Part:
    """One guarded subcommand needing a rule."""

    def __init__(self, kind, match, desc, sha=None, sudo=None, preview=None, path=None,
                 action=None, optional=False):
        self.kind, self.match, self.desc = kind, match, desc
        self.sha, self.sudo, self.preview = sha, sudo, preview
        # for rules with a "claude" condition: the local file acted on and how
        self.path, self.action = path, action
        self.prov = None  # ledger.provenance(path)
        self.optional = optional  # never asks by itself; without a rule it's left to settings
        self.env = None  # None = here (currentEnv()); "ssh:[user@]host[:port]" for remote parts


class Ctx:
    def __init__(self, cwd, remote=False):
        self.cwd = cwd
        self.remote = remote       # analyzing a command that runs over ssh
        self.vars = {} if remote else {"HOME": HOME}
        self.allTrivial = True     # every unguarded part is ok
        self.parts = []            # guarded Parts
        self.heredocBodies = []
        self.sshHeredocs = []      # heredoc bodies whose command line mentions ssh
        self.nCommands = 0
        self.gitAuth = set()       # {"commit", "push"} authorized by the user's last message
        self.external = False      # brings in content from elsewhere: no "claude" rules
        self.gitAsks = []          # (reason, git Part or None): git operations not authorized
        self.grantCmds = []        # session-granted command patterns
        self.rules = []
        self.session = ""
        self.project = None


def expandVars(s, ctx):
    def rep(m):
        name = m.group(1) or m.group(2)
        if name not in ctx.vars:
            raise Ask(f"unknown variable ${name}")
        return ctx.vars[name]
    if "`" in s or "$(" in s:
        raise Ask("command substitution in path")
    s = re.sub(r"\$\{(\w+)\}|\$(\w+)", rep, s)
    if "$" in s:
        raise Ask("unexpandable $ in path")
    if (s == "~" or s.startswith("~/")) and not ctx.remote:
        s = HOME + s[1:]
    return s


def absPath(p, ctx):
    p = expandVars(p, ctx)
    if ctx.remote and p.startswith("~"):
        return p  # remote home: keep as written
    if not os.path.isabs(p):
        if ctx.cwd is None:
            raise Ask("relative path with unknown cwd")
        p = os.path.join(ctx.cwd, p)
    if set(p) & GLOB_CHARS:
        return p
    # keep a trailing "/" : "rm -r link/" descends into the link's target
    return os.path.normpath(p) + ("/" if re.search(r"/\.?$", p) and p.strip("/") else "")


def belowTmp(path):
    """True if path is strictly inside a directory named tmp (/tmp/x, /var/tmp/x,
    /var/tmp/chroot/tmp/x, ~/tmp/x), not the tmp dir itself."""
    parts = [p for p in path.split("/") if p]
    return any(c == "tmp" for c in parts[:-1])


def isUnderRootRemote(path):
    """Remote paths can't be resolved; purely textual check against /tmp and ~/tmp."""
    globIdx = next((i for i, c in enumerate(path) if c in GLOB_CHARS), None)
    if globIdx is not None:
        head, rest = path[:globIdx], path[globIdx:]
        if ".." in rest.split("/"):
            return False
        # dir containing the glob must be strictly below a root
        target = os.path.normpath(head if head.endswith("/") else os.path.dirname(head))
    else:
        target = os.path.dirname(os.path.normpath(path)) + "/" + os.path.basename(os.path.normpath(path))
        target = os.path.normpath(target)
    return belowTmp(target) and ".." not in target.split("/")


def isUnderRoot(path):
    """path: absolute, may contain a glob."""
    globIdx = next((i for i, c in enumerate(path) if c in GLOB_CHARS), None)
    if globIdx is not None:
        head, rest = path[:globIdx], path[globIdx:]
        if ".." in rest.split("/"):
            return False
        base = head if head.endswith("/") else os.path.dirname(head)
        target = os.path.realpath(base)
        # strictly below a root: "rm /tmp/*" would hit other programs' files
        return any(target.startswith(r + "/") for r in realRoots()) or belowTmp(target)
    norm = os.path.normpath(path)
    if re.search(r"/\.?$", path):
        # "link/" makes rm -r descend into the link's target: judge the target
        full = os.path.realpath(norm)
    else:
        # don't follow the final component (rm removes the link, not its target)
        parent = os.path.realpath(os.path.dirname(norm))
        full = os.path.join(parent, os.path.basename(norm))
    return any(full.startswith(r + "/") for r in realRoots()) or belowTmp(full)


def addEdit(path, ctx, sudo=False, how="edit"):
    """Edit part(s) for a file written by a command or tool. Globs expand locally. A target
    the guard can't resolve ($VAR, unknown cwd) is left to settings rules, as before edit
    rules existed; under sudo it asks."""
    try:
        p = absPath(path, ctx)
        paths = [p]
        if set(p) & GLOB_CHARS:
            paths = [] if ctx.remote else sorted(glob.glob(p))
            if not paths:
                raise Ask(f"{how} target {p} is a glob the guard can't expand")
    except Ask:
        if sudo:
            raise
        ctx.allTrivial = False
        return
    if ctx.remote and not sudo:
        ctx.allTrivial = False  # remote file writes: left to the ssh rules
        return
    for p in paths:
        if not ctx.remote:
            # judge the real file: a symlink can't dodge a deny on its target
            p = os.path.realpath(p) if os.path.lexists(p) else \
                os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
        ctx.parts.append(Part("edit", p, f"{'sudo ' if sudo else ''}{how} of {p}",
                              sudo=True if sudo else None, path=p,
                              action=None if ctx.remote else "edit"))


SED_ARG_OPTS = {"-e", "-f", "-l", "--expression", "--file", "--line-length"}
# sed commands that run shell commands or write other files (e, s///e, w, W)
SED_RISKY_RE = re.compile(r"(^|[;{}\n])\s*([\d,$!~+]*|/[^/]*/[IM]*)\s*[ewW]\b"
                          r"|\bs(.).*?\3.*?\3[gpIiMm\d]*[ewW]")
PERL_RISKY_RE = re.compile(r"\b(system|exec|qx|open|unlink|rename|require|do|eval|fork|kill|"
                           r"chmod|chown|mkdir|rmdir|symlink|link|utime|truncate|syscall|glob|"
                           r"use|BEGIN|END|sysopen|readpipe)\b|`|s(.).*?\2.*?\2\w*e")


def checkEditCmd(name, args, ctx, sudo=False, words=None):
    """sed -i / perl -i / tee: the files they write become edit parts. Returns False when
    it isn't an in-place edit (left to the normal handling)."""
    files, code, risky = [], None, False
    if name == "tee":
        files = [a for a in args if not a.startswith("-") or a == "-"]
        files = [f for f in files if f != "-"]
        if not files:
            return False
    elif name == "sed":
        inPlace, i, exprs, pos = False, 0, [], []
        hasI = any(a.startswith("--in-place") or re.fullmatch(r"-[nrEsuz]*i.*", a) for a in args)
        while i < len(args):
            a = args[i]
            if a == "--":
                pos += args[i + 1:]
                break
            if a.startswith("--in-place") or re.fullmatch(r"-[nrEsuz]*i.*", a):
                inPlace = True
            elif a in SED_ARG_OPTS:
                if a in ("-f", "--file"):
                    return _sedUnknown(args, ctx, sudo, words) if hasI else False
                if a in ("-e", "--expression") and i + 1 < len(args):
                    exprs.append(args[i + 1])
                i += 1
            elif a.startswith("--expression="):
                exprs.append(a.split("=", 1)[1])
            elif a.startswith("--file=") or re.fullmatch(r"-[nrEsuz]*f.*", a):
                return _sedUnknown(args, ctx, sudo, words) if hasI else False
            elif a.startswith("-") and a != "-":
                pass
            else:
                pos.append(a)
            i += 1
        if not inPlace:
            return False
        if not exprs and pos:
            exprs, pos = [pos[0]], pos[1:]
        files = pos
        risky = any(SED_RISKY_RE.search(e) for e in exprs)
        if not files:
            raise Ask("sed -i with no files")
    elif name == "perl":
        inPlace, i, pos = False, 0, []
        while i < len(args):
            a = args[i]
            if a == "--":
                pos += args[i + 1:]
                break
            if a.startswith("-") and len(a) > 1 and code is None:
                flags = a[1:]
                j = 0
                while j < len(flags):
                    c = flags[j]
                    if c == "i":
                        inPlace = True
                        # -i takes the rest of the bundle as a backup suffix
                        break
                    if c in "eE":
                        rest = flags[j + 1:]
                        code = rest if rest else (args[i + 1] if i + 1 < len(args) else "")
                        if not rest:
                            i += 1
                        break
                    if c in "IMmdxlC0":  # flags with attached values
                        break
                    j += 1
            elif code is None and not pos:
                return False  # script file: normal script handling
            else:
                pos.append(a)
            i += 1
        if not inPlace or code is None:
            return False
        files = pos
        risky = bool(PERL_RISKY_RE.search(code))
        if not files:
            raise Ask("perl -i with no files")
    else:
        return False
    for f in files:
        addEdit(f, ctx, sudo, f"{name} edit")
    if risky:
        if sudo:
            addCmdPart(words, f"'sudo {name}' code that can run commands or write other files", ctx)
        else:
            ctx.allTrivial = False  # the code itself: left to settings rules
    return True


def _sedUnknown(args, ctx, sudo, words):
    """sed -i -f script: the edit targets are judged, the script content can't be."""
    if sudo:
        addCmdPart(words, "'sudo sed' with a script file", ctx)
    else:
        ctx.allTrivial = False
    return True


def addCmdPart(words, desc, ctx, **extra):
    ctx.parts.append(Part("cmd", joinWords(words), desc, **extra))


# modes that can't make a file setuid or writable by others
SAFE_CHMOD_RE = re.compile(r"[ugoa]*\+[rx]+|u\+[rwx]+|0?[67][045][045]")


def checkChmod(args, ctx):
    """chmod of named files, so a chmod rule can cover it. False = not that simple."""
    if len(args) < 2 or not SAFE_CHMOD_RE.fullmatch(args[0]) \
            or any(f.startswith("-") or set(f) & GLOB_CHARS for f in args[1:]):
        return False
    try:
        paths = [resolve(absPath(f, ctx)) for f in args[1:]]
    except Ask:
        return False
    ctx.parts += [Part("chmod", f"chmod {args[0]} {p}", f"chmod {args[0]} of {p}", path=p,
                       action="chmod", optional=True) for p in paths]
    return True


def checkRm(words, ctx, prefix=()):
    """words = ["rm", ...]. ok if every path is inside a scratch root, else a cmd Part
    with paths made absolute so the rule is cwd independent."""
    endOfOpts, flags, paths = False, [], []
    for a in words[1:]:
        if not endOfOpts and a == "--":
            endOfOpts = True
        elif not endOfOpts and a.startswith("-") and a != "-":
            flags.append(a)
        else:
            paths.append(a)
    try:
        absPaths = [absPath(p, ctx) for p in paths]
    except Ask as e:
        addCmdPart(list(prefix) + words, f"{words[0]}: {e}", ctx)
        return
    flagsOk = all(re.fullmatch(r"-[rRfvdI]+|--(recursive|force|verbose|dir)", f) for f in flags)
    if not paths:
        addCmdPart(list(prefix) + words, f"{words[0]} with no paths", ctx)
        return
    # one rule per path, like compound commands: each target can be allowed on its own.
    # [sudo] rm of anything inside a */tmp/ dir (symlinks resolved) needs no rule.
    head = list(prefix) + [words[0]] + flags
    for p, a in zip(paths, absPaths):
        underRoot = isUnderRootRemote(a) if ctx.remote else isUnderRoot(a)
        if flagsOk and underRoot and not isDenied(Part("cmd", joinWords(head + [a]), ""), ctx):
            continue  # deny rules still win inside tmp dirs
        where = " (not inside a tmp dir)" if flagsOk else ""
        # a "claude" rule can only vouch for one plain local file
        single = flagsOk and not ctx.remote and not set(a) & GLOB_CHARS and not a.endswith("/")
        addCmdPart(head + [a], f"{joinWords(head)} {p}{where}", ctx, sudo=True if prefix else None,
                   path=resolve(a) if single else None, action="rm" if single else None)


def checkScriptFile(path, underSudo, ctx):
    try:
        with open(path, "rb") as f:
            content = f.read(16 * 1024 * 1024)
    except OSError:
        if underSudo:
            raise Ask(f"sudo script {path} not readable")
        ctx.allTrivial = False  # missing: it won't run; leave to rules
        return
    who = "sudo " if underSudo else ""
    ctx.parts.append(Part("script", path, f"{who}run of script {path}",
                          sha=sha(content), sudo=underSudo, path=path, action="script"))


def interpFlags(name, which):
    """Per-interpreter flags: "inline" = next arg is code, "check" = syntax check only."""
    if name.startswith("python"):
        return {"inline": {"-c"}, "check": set()}[which]
    if name == "node":
        return {"inline": {"-e", "--eval", "-p", "--print"}, "check": {"-c", "--check"}}[which]
    if name == "perl":
        return {"inline": {"-e", "-E"}, "check": {"-c"}}[which]
    if name == "ruby":
        return {"inline": {"-e"}, "check": {"-c"}}[which]
    # shells
    return {"inline": {"-c"}, "check": {"-n"}}[which]


def checkScriptRun(name, args, ctx, underSudo, wordsForCmd):
    """name = interpreter basename. args after the interpreter."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        a = args[i]
        if a in interpFlags(name, "check"):
            # syntax check only: the file is parsed, not run
            if underSudo:
                addCmdPart(wordsForCmd, f"sudo {name} {a}", ctx)
            else:
                ctx.allTrivial = False
            return
        if a in interpFlags(name, "inline"):
            inline = args[i + 1] if i + 1 < len(args) else ""
            if name in SHELLS and INTEREST_RE.search(inline):
                analyzeScript(inline, ctx, 1)
            if underSudo:
                ctx.parts.append(Part("inline", sha(inline), f"sudo {name} inline script",
                                      sudo=True, preview=inline[:200]))
            else:
                ctx.allTrivial = False
            return
        if a == "-m" or a in ("-V", "--version", "-v", "--help", "-h"):
            if underSudo:
                addCmdPart(wordsForCmd, f"sudo {name} {a}", ctx)
            else:
                ctx.allTrivial = False
            return
        if a in ("-W", "-X", "-r", "--require", "--import", "--loader") and i + 1 < len(args):
            i += 1  # option with a value
        i += 1
    rest = args[i:]
    if not rest or rest[0] == "-":
        # program on stdin (heredoc / pipe)
        if underSudo:
            body = "\n".join(ctx.heredocBodies)
            if not body:
                raise Ask(f"sudo {name} reading stdin")
            ctx.parts.append(Part("inline", sha(body), f"sudo {name} heredoc script",
                                  sudo=True, preview=body[:200]))
        else:
            ctx.allTrivial = False
        return
    if ctx.remote:
        # can't hash a file on another machine: exact-command rule instead
        addCmdPart(wordsForCmd, f"remote script run {rest[0]}", ctx)
        return
    try:
        path = os.path.realpath(absPath(rest[0], ctx))
    except Ask as e:
        if underSudo:
            raise
        ctx.allTrivial = False
        return
    checkScriptFile(path, underSudo, ctx)


def isDirectExec(path):
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False


def containerRunKey(tool, sub, args):
    """Normalized 'tool run <security flags> IMAGE <command...>'."""
    kept, i = [], 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            break
        flag, val = (a.split("=", 1) + [None])[:2] if a.startswith("--") and "=" in a else (a, None)
        if flag in RUN_KEEP_FLAGS:
            kept.append(flag)
        elif flag in RUN_KEEP_NETWORK_HOST or flag in RUN_KEEP_VALUE or flag in RUN_DROP_VALUE:
            if val is None:
                i += 1
                val = args[i] if i < len(args) else ""
            if flag in RUN_KEEP_NETWORK_HOST:
                if val == "host":
                    kept.append(f"{flag}=host")
            elif flag in RUN_KEEP_VALUE:
                kept.append(f"{flag} {val}" if not flag.startswith("--") else f"{flag}={val}")
            # else dropped
        elif re.fullmatch(r"-[a-zA-Z]+", a) and not set(a[1:]) - set("itd"):
            pass  # -it / -d / -i
        elif flag in RUN_BOOL_FLAGS:
            pass
        elif a.startswith("--") and val is None and i + 1 < len(args) and not args[i + 1].startswith("-"):
            # unknown long flag: assume it takes the next word as its value, keep both
            i += 1
            kept.append(f"{a}={args[i]}")
        else:
            kept.append(a)  # unknown flag: keep it, safer
        i += 1
    rest = args[i:]
    return " ".join([tool, sub] + sorted(kept) + [joinWords(rest)]).strip()


def checkContainer(words, ctx, sudoPrefix):
    tool = os.path.basename(words[0])
    args = words[1:]
    # skip global options (podman --root x, docker --context y)
    while args and args[0].startswith("-"):
        args = args[2:] if args[0] in ("--context", "-c", "--root", "--runroot", "-H", "--host") else args[1:]
    if not args:
        ctx.allTrivial = False
        return
    sub = args[0]
    if sub == "compose" or tool.endswith("compose"):
        cargs = [a for a in args[1:] if not a.startswith("-")] if sub == "compose" else args
        csub = next((a for a in cargs if a in COMPOSE_READONLY | {"down", "rm", "up", "run",
                                                                   "exec", "build", "pull",
                                                                   "push", "stop", "kill"}), "")
        if csub in COMPOSE_READONLY and not sudoPrefix:
            return
        if (csub == "down" and ("-v" in args or "--volumes" in args)) or csub in ("rm", "push", "kill"):
            addCmdPart(list(sudoPrefix) + words, f"{tool} compose {csub}", ctx)
            return
        if sudoPrefix:
            addCmdPart(list(sudoPrefix) + words, f"sudo {tool} compose {csub}", ctx)
            return
        ctx.allTrivial = False
        return
    if sub == "container" and len(args) > 1:
        args = args[1:]
        sub = args[0]
    prefix = "sudo " if sudoPrefix else ""
    if sub in ("run", "create"):
        key = prefix + containerRunKey(tool, sub, args[1:])
        ctx.parts.append(Part("container", key, f"{prefix}{tool} {sub}",
                              sudo=bool(sudoPrefix)))
        return
    if sub in CONTAINER_READONLY or (sub in ("image", "volume", "network", "system")
                                     and len(args) > 1 and args[1] in ("ls", "inspect", "df")):
        if sudoPrefix:
            addCmdPart(list(sudoPrefix) + words, f"sudo {tool} {sub}", ctx)
        return
    if sub in CONTAINER_DESTRUCTIVE or (len(args) > 1 and args[1] in ("rm", "prune")) or sudoPrefix:
        addCmdPart(list(sudoPrefix) + words, f"{prefix}{tool} {sub}", ctx)
        return
    if sub == "exec" and any(a in ("--privileged", "-u", "--user") for a in args):
        addCmdPart(words, f"{tool} exec as other user/privileged", ctx)
        return
    ctx.allTrivial = False


def checkSsh(words, ctx, depth):
    """ssh [opts] [user@]host [cmd...]: analyze cmd (or a heredoc script on stdin) as a
    remote command whose parts get env "ssh:[user@]host[:port]"."""
    args = words[1:]
    user = port = None
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        a = args[i]
        if a == "--":
            i += 1
            break
        j = 1
        while j < len(a):
            c = a[j]
            if c in SSH_VALUE_OPTS:
                val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                if not a[j + 1:]:
                    i += 1
                if c in SSH_FORWARD_OPTS:
                    addCmdPart(words, f"ssh -{c} (forwarding/control)", ctx)
                    return
                if c == "o" and SSH_LOCAL_EXEC_OPTIONS.match(val):
                    addCmdPart(words, f"ssh -o {val.split('=')[0]} runs a local command", ctx)
                    return
                if c == "l":
                    user = val
                if c == "p":
                    port = val
                break
            if c == "N":
                addCmdPart(words, "ssh -N (no remote command)", ctx)
                return
            j += 1
        i += 1
    if i >= len(args):
        raise Ask("ssh with no host")
    host = args[i]
    if "@" in host:
        user, host = host.rsplit("@", 1)
    rest = args[i + 1:]
    env = "ssh:" + (f"{user}@" if user else "") + host + (f":{port}" if port else "")

    if not rest or (os.path.basename(rest[0]) in SHELLS and not ({"-c"} & set(rest[1:]))):
        # interactive, or a shell reading its script from stdin (heredoc)
        if not ctx.sshHeredocs:
            addCmdPart(words, f"interactive ssh to {host}", ctx)
            return
        script = "\n".join(ctx.sshHeredocs)
    else:
        script = " ".join(rest)  # ssh joins the remaining args with spaces

    rctx = Ctx(None, remote=True)
    analyzeScript(script, rctx, depth + 1)
    for p in rctx.parts:
        p.env = env
    ctx.parts += rctx.parts
    if not rctx.allTrivial:
        ctx.allTrivial = False


def checkSudo(words, ctx):
    args = words[1:]
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] not in SUDO_OK_FLAGS and args[i] not in SUDO_ENV_FLAGS \
                and not args[i].startswith("--preserve-env="):
            addCmdPart(words, f"sudo {args[i]}", ctx)
            return
        i += 1
    rest = args[i:]
    if not rest:
        raise Ask("bare sudo")
    while rest and ASSIGN_RE.match(rest[0]):
        rest = rest[1:]  # sudo VAR=x cmd: key keeps them via words
    if not rest:
        raise Ask("sudo with only assignments")
    sudoPrefix = words[:len(words) - len(rest)]
    rest = stripWrappers(rest)  # sudo timeout 30 cmd -> sudo cmd
    if not rest:
        raise Ask("sudo wrapper with no command")
    words = sudoPrefix + rest
    name = os.path.basename(rest[0])
    if name in ("sed", "perl", "tee") and checkEditCmd(name, rest[1:], ctx, True, words):
        return
    if INTERP_RE.match(name):
        checkScriptRun(name, rest[1:], ctx, True, words)
        return
    if name in ("rm", "rmdir"):
        checkRm(rest, ctx, prefix=sudoPrefix)
        return
    if name in CONTAINER_TOOLS:
        checkContainer(rest, ctx, sudoPrefix)
        return
    if name in ("pkill", "killall"):
        target = [a for a in rest[1:] if not a.startswith("-")]
        fFlag = "-f" in rest[1:] or "--full" in rest[1:]
        if len(target) == 1 and not (set(target[0]) & set("$`")):
            ctx.parts.append(Part("pkill", ("-f " if fFlag else "") + target[0],
                                  f"sudo {name} {target[0]}", sudo=True))
            return
        addCmdPart(words, f"sudo {name}", ctx)
        return
    if name in SAFE_SUDO:
        bad = SAFE_SUDO_BAD_ARGS.get(name)
        positional = [a for a in rest[1:] if not a.startswith("-")]
        if (bad and any(bad.search(a) for a in rest[1:])) or \
                (name in ("xxd", "uniq") and len(positional) > 1):  # 2nd positional = output file
            addCmdPart(words, f"'sudo {name}' with arguments that can write", ctx)
            return
        if any("`" in a for a in rest[1:]) or commandSubstitutions(rest[1:]) is None:
            addCmdPart(words, f"'sudo {name}' with a command substitution the guard can't parse", ctx)
        # $(...) bodies are judged on their own by analyzeScript
        return
    addCmdPart(words, f"'sudo {name}' is not on the read-only sudo list", ctx)


def analyzeCommand(words, ctx, depth):
    words, writeTargets = stripRedirects(words)
    for t in writeTargets:
        addEdit(t, ctx, how="write")
    while words and ASSIGN_RE.match(words[0]):
        k, v = ASSIGN_RE.match(words[0]).groups()
        try:
            ctx.vars[k] = expandVars(v, ctx)
        except Ask:
            ctx.vars.pop(k, None)  # unknown value; using it later will Ask
        words = words[1:]
    if not words:
        return
    if ctx.grantCmds and not ctx.remote:
        text = joinWords(words)
        if any(textMatches(p, text) for p in ctx.grantCmds) and \
                not isDenied(Part("cmd", text, ""), ctx):
            return
    name = os.path.basename(words[0])
    args = words[1:]

    if name in SIMPLE_WRAPPERS:
        inner = stripWrappers(words)
        if inner:
            analyzeCommand(inner, ctx, depth)
        return

    if name == "xargs":
        j = 0
        while j < len(args) and args[j].startswith("-"):
            j += 2 if args[j] in XARGS_VALUE_OPTS else 1
        inner = args[j:] or ["echo"]
        innerName = os.path.basename(inner[0])
        if innerName in GUARDED or innerName in SHELLS or innerName in ("eval", "xargs"):
            raise Ask(f"xargs feeding unknown args to {innerName}")
        analyzeCommand(inner, ctx, depth)
        return

    if name == "flock":
        inner, script = flockCommand(args)
        if script is not None:
            if depth > 3:
                raise Ask("nesting too deep")
            analyzeScript(script, ctx, depth + 1)
        elif inner:
            analyzeCommand(inner, ctx, depth)
        return

    if name in EXEC_WRAPPERS:
        j = 0
        while j < len(args) and (args[j].startswith("-") or ASSIGN_RE.match(args[j])
                                 or (name == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", args[j]))):
            j += 1
        if name == "watch" and any(INTEREST_RE.search(a) for a in args):
            raise Ask(f"{name} running a guarded command")
        if args[j:]:
            analyzeCommand(args[j:], ctx, depth)
        return

    if name in SHELLS and "-c" not in args:
        checkScriptRun(name, args, ctx, False, words)
        return
    if name in SHELLS:
        k = args.index("-c")
        script = args[k + 1] if k + 1 < len(args) else ""
        if INTEREST_RE.search(script):
            if depth > 3:
                raise Ask("nesting too deep")
            analyzeScript(script, ctx, depth + 1)
        ctx.allTrivial = False
        return

    if name == "ssh":
        checkSsh(words, ctx, depth)
        return

    if name == "git":
        checkGit(args, ctx)
        return

    if name == "eval":
        if any(INTEREST_RE.search(a) for a in args):
            raise Ask("eval of a guarded command")
        ctx.allTrivial = False
        return

    if name == "find":
        for k, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and k + 1 < len(args):
                if os.path.basename(args[k + 1]) in GUARDED:
                    raise Ask("find -exec rm/sudo")
        ctx.allTrivial = False
        return

    if name == "cd":
        target = args[0] if args else HOME
        try:
            t = expandVars(target, ctx)
            ctx.cwd = os.path.normpath(os.path.join(ctx.cwd, t)) if ctx.cwd \
                else (t if os.path.isabs(t) else None)
        except Ask:
            ctx.cwd = None
        return

    if name in ("rm", "rmdir"):
        checkRm(words, ctx)
        return
    if name == "sudo":
        checkSudo(words, ctx)
        return
    if name in CONTAINER_TOOLS or name in ("docker-compose", "podman-compose"):
        checkContainer(words, ctx, ())
        return
    if name in ("sed", "perl", "tee") and checkEditCmd(name, args, ctx):
        return
    if name == "chmod" and not ctx.remote and any(r.get("kind") == "chmod" for r in ctx.rules) \
            and checkChmod(args, ctx):
        return
    if INTERP_RE.match(name):
        checkScriptRun(name, args, ctx, False, words)
        return
    if "/" in words[0] and ctx.cwd is not None and not ctx.remote:
        p = os.path.join(ctx.cwd, os.path.expanduser(words[0]))
        if isDirectExec(p):
            checkScriptFile(os.path.realpath(p), False, ctx)
            return

    if name not in TRIVIAL:
        ctx.allTrivial = False
def isGitListing(sub, rest):
    """True for the read-only forms of subcommands that can also change things."""
    if sub in ("branch", "tag"):
        flags = GIT_BRANCH_LIST_FLAGS if sub == "branch" else GIT_TAG_LIST_FLAGS
        isListMode = any(a in ("-l", "--list") or a in GIT_FILTER_OPTS for a in rest)
        takesRef = False
        for a in rest:
            if a.startswith("-"):
                takesRef = a in GIT_FILTER_OPTS
                if not (takesRef or a.split("=")[0] in GIT_FILTER_OPTS or flags.match(a)):
                    return False
            elif takesRef:
                takesRef = False
            elif not isListMode:
                return False  # a bare name creates a branch/tag
        return True
    if sub == "remote":
        return all(a in ("-v", "--verbose") for a in rest) or rest[:1] in (["show"], ["get-url"])
    if sub == "stash":
        return rest[:1] in (["list"], ["show"])
    if sub == "worktree":
        return rest[:1] == ["list"]
    return False


def checkGit(args, ctx):
    """git subcommands in GIT_KEYWORD need their keyword (e.g. "Commit") in the user's last
    message; read-only ones are fine; anything else is left to settings rules."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in GIT_VALUE_OPTS else 1
    sub, rest = (args[i], args[i + 1:]) if i < len(args) else (None, [])
    if not ctx.remote and (sub in GIT_READONLY or isGitListing(sub, rest)):
        return
    if ctx.remote or sub not in GIT_KEYWORD:
        ctx.allTrivial = False
        return
    # a "git" rule overrides the keyword flow (e.g. a repo not used with a normal git flow)
    part = Part("git", joinWords(["git"] + list(args)), f"git {sub}")
    d = lookup(ctx.rules, part, ctx.session, ctx.project)
    if d == "deny":
        ctx.parts.append(part)  # decide() reports the deny
        return
    if d == "allow":
        return
    if d == "ask":
        ctx.gitAsks.append((f"git {sub} [rule says ask]", None))
        return
    need = GIT_KEYWORD[sub]
    risky = GIT_RISKY.get(sub)
    if need not in ctx.gitAuth:
        why = f"git {sub} (not authorized: type '{need.capitalize()}' mid-sentence)"
    elif risky and any(risky.match(a) for a in rest):
        why = f"git {sub} with risky args"
    elif sub == "checkout" and (ctx.cwd is None or any(
            not a.startswith("-") and os.path.exists(os.path.join(ctx.cwd, a)) for a in rest)):
        why = "git checkout of a path (discards changes)"
    else:
        return
    ctx.gitAsks.append((why, part))


def flockCommand(args):
    """What flock runs: (words, None) for `flock FILE cmd...`, (None, script) for
    `flock FILE -c script`, (None, None) if nothing (`flock 9`)."""
    j = 0
    while j < len(args) and args[j].startswith("-") and args[j] != "--":
        a = args[j]
        # -w/-E (also ending a cluster like -nw) and their long forms take the next word
        takesValue = a in ("--timeout", "--wait", "--conflict-exit-code") \
            or re.fullmatch(r"-[sxeunoF]*[wE]", a)
        j += 2 if takesValue else 1
    if args[j:j + 1] == ["--"]:
        j += 1
    rest = args[j + 1:]  # after the lock file
    if rest[:1] in (["-c"], ["--command"]):
        return None, rest[1] if len(rest) > 1 else ""
    return rest or None, None


# hands quoted text to a shell that isn't unwrapped here (| sh, sh <<<, -exec sh, trap):
# then quoting doesn't make a substitution inert
_SH = r"(?:\S*/)?(?:ba|z|da)?sh\b"
FEEDS_SHELL_RE = re.compile(rf"\|&?\s*(?:sudo\s+)?{_SH}|(?<![\w.-]){_SH}[^|;&\n]*<<<"
                            rf"|-(?:exec|ok)(?:dir)?\s+{_SH}|(?<![\w.-])trap\s")


def analyzeScript(cmd, ctx, depth=0):
    cmd, bodies = stripHeredocs(cmd)
    ctx.heredocBodies += [b for _, b in bodies]
    ctx.sshHeredocs += [b for line, b in bodies if re.search(r"\bssh\b", line)]
    for line, body in bodies:
        if re.search(r"(^|[^\w.-])(sudo|rm|rmdir)(\s|$)", body) \
                and re.search(r"(^|[\s;&|(])(bash|sh|zsh|dash|sudo)\b", line) \
                and not re.search(r"\bssh\b", line):
            raise Ask("heredoc shell script containing sudo/rm")
    live = cmd if FEEDS_SHELL_RE.search(cmd) else maskInertSubstitutions(cmd)
    subs = [cmd[slice(*m.span(1 if m[1] is not None else 2))]
            for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", live)]
    if len(subs) < live.count("$(") + live.count("`") // 2:
        ctx.allTrivial = False  # nested/unparsed substitution: leave to settings rules
    for sub in subs:
        # judged like any other command: a trivial one ($(ls x | head -1)) keeps allTrivial
        if depth > 3:
            raise Ask("nesting too deep")
        analyzeScript(sub, ctx, depth + 1)
    cmds = splitCommands(tokenize(cmd))
    if depth == 0:
        ctx.nCommands += len(cmds)
    for words in cmds:
        analyzeCommand(words, ctx, depth)
