# Why the skill may be out of date

The worktree the skill runs in may have been made on an older commit than `main`, as
JetBrains Air makes it from whatever the main checkout had, so the skill loaded from
it may be out of date. Step 1 compares it with the skill on `main`, and takes it for
out of date only if both:

- the `git log` prints commits, and
- the `git diff` exits with 1, as the skill on `main` differs from the worktree's.

The `git log` alone would take a branch whose own change to the skill was
squash-merged for one that is behind, since the commit that landed on `main` isn't in
the branch's history, although the skill is the same. The `git diff` alone would take
a branch that changes the skill itself for one that is behind.

When it is out of date, follow `SKILL.md` from `main`, and read each file it points
to from `main` too, with `git show <base>/main:.agents/skills/fix/<file>`: the
worktree's copies may be old, or missing. Step 5 brings the branch onto `main`,
unless it continues earlier work.
