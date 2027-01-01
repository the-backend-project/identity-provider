# Worktrees

The skill doesn't create worktrees: the user creates one, by hand or with the
worktree option of JetBrains Air, and starts the agent in it.

## Started in the main checkout

Stop there, without creating a branch or switching to one, and tell the user why a
worktree is needed: the main checkout may hold their work in progress and is where
other issues' worktrees come from, so switching its branch would disturb them, and
each issue needs a directory of its own so that several can be worked on at the same
time. Ask them to start you again in a worktree, created with Air's worktree option
or by hand from the main checkout, in a directory outside it (see "Worktrees" in
https://github.com/the-backend-project/agents#worktrees). If they named the issue
with another repository than `<repo>`, tell them to create it from a checkout of that
repository instead:

```sh
git fetch <base>
git worktree add --no-track -b issue-N-<slug> <worktree-dir>/issue-N-<slug> <base>/main
```

Tell them too why the worktree belongs outside the main checkout (below).

## A worktree inside the main checkout

If the worktree's path is inside the main checkout (the parent of the
`--git-common-dir`), tell the user the reasons below and that they can move it with
`git worktree move`, from the main checkout, once no agent works in it. Then go on
there.

## Why outside the main checkout

Not in a directory inside it, such as `.worktrees`:

- IntelliJ's MCP tools send a call to the open project that contains the path. For a
  worktree inside the main checkout that is the main checkout, so they answer from
  `main`'s code without saying so; outside it they fail with a clear error instead.
- Everything that walks the main checkout, such as `grep -r`, `find`, the IDE's index
  or `git status`, also sees every worktree's copy of the code, unless each tool is
  told to leave the directory out.
- Git's own documentation (`git help worktree`) puts worktrees next to the main one in
  its examples, as in `git worktree add ../hotfix`, never inside it.
