# Plan: file ledger and rules that use it

## Ledger (`zag/ledger.py`, data in `configs/<name>/ledger.json`)
- Before a call: note named paths that don't exist, and which tracked files still match.
- After it: a noted path that is now a regular file with a creation time inside the call
  was created by Claude. A matching file that changed keeps its record with the new hash.
- Calls that bring content from elsewhere (curl, cp, mv, tar, writing git...) record nothing
  and drop any tracked file they change.
- A script you approve is recorded as "approved" (counts for `edited`, not `created`).

## Rules
`"claude": "created" | "edited"` on kinds `script`, `edit`, `rm`, `chmod`; `match` is a path
glob; optional `"within": "30m"`, `"anyContent": true` (rm only). `decision` may be `defer`.
No rules are added by default, so behaviour is unchanged until you write one.

## Safety limits
Same session only, regular files only, no rm globs or symlinks, never in a call that
brings in outside content, scripts with sudo / git push / non-tmp rm don't qualify.

## Verify
Unit tests driving the real Pre/Post handlers; replay transcripts with no new rules and
expect the same decisions as before this change.
