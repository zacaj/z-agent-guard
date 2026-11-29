# Plan: file edit rules

Goal: one set of `kind: "edit"` rules that judges both the Edit/Write tools and common
Bash text editors (`sed -i`, `perl -i`, `>`/`>>`, `tee`).

## Rule shape

```json
{ "decision": "allow", "kind": "edit", "match": "{project}/**", "session": "*", "path": "/x/proj", "env": "host" }
```

- `match` is a path glob (`*` = one segment, `**` = any depth, `{project}`/`{home}`, `re:`),
  matched against the absolute, normalized path (realpath for existing files, so symlinks
  can't dodge a deny).
- `sudo: true` is required to approve root edits (`sudo sed -i`, `sudo tee`), as for other rules.
- Precedence is unchanged: most specific wins, `deny` always wins.

## Sources of edits

| Source | Target paths |
|---|---|
| Edit / Write / MultiEdit / NotebookEdit tool | `file_path` / `notebook_path` |
| `sed -i[SUF]`, `sed --in-place` | positional args after the script (or after `-e`/`-f` values) |
| `perl -i[SUF]` (with `-p`/`-n`, `-e`) | positional args after the `-e` code |
| `> f`, `>> f`, `&> f`, `N> f` (not /dev/null, not `>&N`) | `f` |
| `tee [-a] f…` | each file arg |

- An edit part replaces today's "writesFile → not trivial" handling. `cmd > f` is judged as
  "the command" + "an edit of f".
- Unknown or unexpandable targets (`$VAR`, globs, `$(…)`) → ask, with no rule proposed.
- `sed` without `-i` and `perl` without `-i` stay as they are today (stdout only).

## Unmatched edits: ask and learn

- The proposal is scoped to the project: `match: "{project}/**"` when the file is inside
  the project, otherwise the file's parent folder `…/dir/*`. That way one approval covers
  the whole project instead of asking for every file.
- It is saved on approval like other rules (pending entry → PostToolUse).
- `bypassPermissions`: silent (deny only), as today.
- Concern: until each project has a rule, the first Edit there will prompt, where auto mode
  currently never does. Option: seed one rule `allow {project}/** path:/` so edits inside
  any project are allowed and only edits outside it ask. **Decision needed.**

## Importing settings

A one-time `tools/importSettings.py` (not done on every call) reads
`~/.claude/settings.json` and `~/.claude/settings.local.json` and converts the `Edit(…)`/`Write(…)`
entries into edit rules:
- deny 76 → deny, ask 5 → ask, allow 1 (`~/Documents/**`) → allow
- `~/x` → `{home}/x`, `//abs` → `/abs`, `**/x` → `**/x`; `session: "*"`, `path: "/"`, `env: "*"`
- The settings entries stay where they are (settings `deny`/`ask` still apply on top of the hook).

## Hook wiring

- Add `Edit|Write|MultiEdit|NotebookEdit` to the PreToolUse / PostToolUse /
  PostToolUseFailure matchers (example file + your settings.json — **needs your OK**, since
  it's a settings edit).
- `handlePre` dispatches on `tool_name`.

## Testing

- Unit tests: sed/perl/redirect/tee target extraction (including `sed -i.bak`, `-e` forms,
  `2>&1`, `> /dev/null`), Edit tool decisions, sudo needing `sudo: true`, symlink deny,
  learn-on-approve, the settings import mapping.
- Replay of all transcript Bash calls, compared with the current version: the differences
  should only be in commands with in-place edits or redirects, and I'll review a sample of them.
- Replay of the Edit/Write tool calls from transcripts, to count how many would ask.
