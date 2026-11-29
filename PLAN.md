# z-agent-guard: move sudoRmGuard into its own repo

Scope: move the hook out of `~/.claude/hooks/`, keep its history, split code from
per-machine config, light refactor. No new features.

## Layout

```
~/src/z-agent-guard/                 dev repo (own remote, e.g. git.zacaj.com)
  zag/                               python package (stdlib only)
    hook.py                          entry point: stdin JSON -> handlers
    parse.py                         heredocs, tokenizing, redirects, wrappers
    analyze.py                       Ctx/Part, rm/sudo/script/container/ssh/git checks
    rules.py                         matching, specificity, lookup, placeholders
    storage.py                       load/save, folder files, archive, recovery, maintenance
    grants.py                        prompt markers, git keywords, session grants
    defaults.py                      built-in lists/thresholds (read-only sudo, wrappers, ...)
    config.py                        locate + load per-machine config, merge over defaults
  tests/                             unittest; ported scratch tests + history replay tool
  docs/z-agent-guard.md              current sudoRmGuard.md, updated
  tools/migrate.py                   one-off: old files -> new layout

~/.claude/z-agent-guard/             everything live, one subfolder
  app/                               `git clone ~/src/z-agent-guard` (deploy = git pull)
  configs/<name>/                    per-machine config; default name "default"
    config.json                      hosts, base-folder denies, tmp roots, extra read-only
                                     sudo, thresholds, desktop sessions dir (all optional)
    rules.json, rules.d/, rules.archive.json, rules.recovery.json   (data, as today)
```

- `app/` and `configs/` are siblings, not nested: the ~ repo can't track files inside
  a nested git checkout. `~/.claude/.gitignore`: ignore `z-agent-guard/app/` and the
  data files under `configs/*/`; track `configs/*/config.json`.
- Config selection: `$ZAG_CONFIG` (dir) > `configs/$ZAG_PROFILE` > `configs/default`,
  resolved relative to the app's own location (`__file__`), so a bind-mounted
  `~/.claude` works at any path in a container.
- settings.json hooks: `python3 -I ~/.claude/z-agent-guard/app/zag/hook.py` for
  PreToolUse/PostToolUse/PostToolUseFailure (Bash) and UserPromptSubmit.
- Machine-specific values leave the code: `/var/home/zacaj` in the base-folder deny
  becomes `{home}`; `hosts` moves from rules file to config.json (still read from the
  rules file if present).

## Commit history

1. Extract history: `git format-patch` of the 8 commits touching
   `.claude/hooks/sudoRmGuard*` (paths limited, so unrelated files in "add etc" /
   "cleanup pt2" drop out), `git am` into the new repo with paths rewritten to the
   repo root. Reword vague messages ("add etc", "cleanup pt2", "claude guard") to say
   what they added. Not splitting old commits further unless you want that.
2. Then one commit per step:
   1. rename to z-agent-guard (files only, no code changes)
   2. split into package modules (pure move, behavior identical)
   3. config.py + defaults.py: per-machine config, `{home}` in base denies
   4. tests: port scratch tests, add replay tool
   5. docs update (layout, config reference, install)
   6. tools/migrate.py + install notes

## Cutover (this machine)

1. Clone to `~/.claude/z-agent-guard/app`, run migrate.py (copies rules/archive/
   rules.d into `configs/default/`, writes config.json from current hosts/constants).
2. Verify with `--test` on known commands + replay against migrated config: identical
   decisions to the old hook.
3. Switch the 4 settings.json hook commands (you approve that edit).
4. Leave old files in `~/.claude/hooks/` until you confirm, then remove them and the
   old .gitignore lines in a ~ repo commit.

## Testing

- After each refactor commit: test suite + history replay (~22k commands) comparing
  decisions against the pre-refactor hook; must match exactly.
- During dev the live hook keeps running the old code, so edits can't affect it.

## Open questions

- Remote for the new repo: git.zacaj.com (Forgejo), GitHub, or local only for now?
- Profile name for this machine: `default`, or the hostname?
- Rewrite old commit messages (step 1), or keep them verbatim?
