# Earlier work on the issue

Read this when step 2 finds earlier work: a worktree or branch for the issue, here or
only on a remote, or pull requests of its branches. A merged pull request may have
resolved the issue only in part; a closed one was given up, and its description or
comments may say why. For each pull request, look up its state:

```sh
gh pr view <number> --repo <repo> --json url,state,isDraft,headRefName,reviewDecision,updatedAt
```

## Ask once

- If the worktree you are in is already on a branch for the issue, the user started
  you there to continue it: go on without asking, to "What is left" below.
- Otherwise ask the user a single question, with the agent's tool for asking the user
  questions if it has one. Say what you found: for a worktree its path, branch, last
  commit with its date, and whether it has uncommitted changes; for a branch without
  a worktree its name, remote and last commit; for a pull request its URL, state and
  review decision. Warn that a worktree may belong to another agent session that is
  still working in it. Then offer:
  - **Continue**: carry on with the earlier branch, and its pull request if there is
    one, in the worktree you are in. If there are several earlier branches, offer one
    Continue option per branch.
  - **Start over**: begin again from `main` in this worktree on a new branch (step 5
    of `SKILL.md`, with a slug that differs from the earlier branch's), and close the
    earlier pull request once the new one is open. The earlier worktree and branches
    are left as they are.
  - **Stop**: change nothing, for example because another session is still working on
    the issue.

  This is the only question about the earlier work. Once the user has answered, carry
  out the choice without asking again about worktrees, branches or pull requests. Go
  on with step 3 of `SKILL.md`, and come back here in steps 5, 6 and 10.

## Step 5: bring the earlier branch into this worktree

When the user chose to continue, bring the earlier branch into this worktree, so that
the session, and the IDE that shows its worktree, has the work. Skip this if the
worktree is already on it. Check first that the worktree's own branch has no commits
of its own (`git log <base>/main..HEAD` prints nothing) and `git status` shows no
changes, and note its name; if it has, they may be the user's: ask before going on.

- If the earlier branch is checked out in another worktree, move that worktree's
  uncommitted changes, if any, over through the stash, which all worktrees of a
  repository share, and remove the worktree, which frees the branch. Its ignored
  files, such as build output, go with it.

  ```sh
  git -C <earlier-worktree> stash push --include-untracked -m "issue-N moved to <this-worktree>"
  git worktree remove <earlier-worktree>
  ```

  If the earlier branch is checked out in the main checkout, or `git worktree remove`
  refuses, for example because the worktree is locked, leave it as it is: stop and
  tell the user why.
- Switch to the earlier branch: `git switch issue-N-<slug>` if it exists here, or
  `git switch --track <remote>/issue-N-<slug>` if it is only on a remote. Bring in
  commits pushed to it from elsewhere, such as suggestions applied on GitHub, with
  `git pull --no-rebase`.
- Delete the branch the worktree was on: `git branch -D <previous-branch>`.
- If you stashed changes, apply them with `git stash pop stash@{K}`, where K is the
  index `git stash list` shows for the entry with your message, and resolve any
  conflicts.

## Step 6: what is left

Find out what is left instead of planning from scratch: read the commits on the
branch (`git log <base>/main..HEAD`), and, if there is a pull request, its
description, its review comments and unresolved review threads, and its checks
(`gh pr checks <number> --repo <repo>`). Tell the user the branch, the worktree's
path, what is done and what is left, and go on without asking for confirmation,
unless what is left is bigger or different than the issue and the earlier work
suggest.

## Step 10: the pull request

The branch has been pushed, so sync with `git merge <base>/main`, never a rebase and
a force push.

- **Continuing with an open pull request**: pushing the branch updates it: don't open
  another one. If the change has grown, update its title, which stays a Conventional
  Commit, and its description, with
  `gh pr edit <number> --repo <repo> --title "..." --body-file -`. Decide again
  whether it is breaking (`breaking.md`), and make the label, the section
  `## How to adapt` and the `!` of the title match, with
  `gh pr edit <number> --repo <repo> --add-label breaking` or `--remove-label breaking`.
  If it was a draft and the fix is now complete, mark it ready with
  `gh pr ready <number> --repo <repo>`.
- **Started over**: once the new pull request is open, close the earlier one, if it is
  still open:

  ```sh
  gh pr close <earlier-number> --repo <repo> --comment "Superseded by #<new-number>."
  ```

  Leave its branch and worktree to the user.
