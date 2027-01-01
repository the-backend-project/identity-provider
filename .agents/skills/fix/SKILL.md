---
name: fix
description: Start work on a GitHub issue of the repository of the-backend-project that the checkout belongs to. Use when the user says "Fix #N" or "Fix <repo>#N" (or invokes /fix N or /fix <repo>#N) — reads the issue, assigns it to the user and moves it to In Progress on the project board, names the worktree's branch after the issue and bases it on main, asks for confirmation of the plan unless the task is trivial, makes the change and runs the tests, brings the documentation in line, syncs with main, and opens a PR.
argument-hint: <issue-number> | <repo>#<issue-number>
---

Take issue N, as in `/fix N` or "Fix #N", from the board to a pull request.

Do these steps in order. Don't skip one, and don't go on to the next before the one
you are on is done:

1. Find the repository and check the skill is up to date.
2. Check that you run in a worktree, and look for earlier work on the issue.
3. **Read the issue's body and comments.** It says what to do.
4. Assign the issue and move it to In Progress on the board.
5. Name the branch and base it on `main`.
6. Plan, and confirm the plan if it needs it.
7. Make the change and run the tests. They must pass.
8. Check the change against the architecture rules.
9. Make the documentation match the change.
10. Sync with `main`, push, and open the pull request.

The rare cases are in files next to this one, in `.agents/skills/fix/`. Read such a
file only when the step that names it tells you to, and then follow it.

Some steps name files, scripts and skills that only some repositories have, such as
`backend`'s `docs/modules.md` or `/serve-docs`. Follow those where the repository has
what they name, and skip them where it doesn't. The repository's `AGENTS.md` says how
to build and test it.

Run the commands as they are written, with the values filled in by hand: don't pass
values between commands through shell variables or command substitution (`$(...)`).
Agents ask before running commands that use them, even ones the project's settings
allow.

## 1. Find the repository and check the skill is up to date

```sh
git remote -v
```

The remote whose URL points to `github.com/the-backend-project/<name>` is `<base>`
below (usually `origin`), and `the-backend-project/<name>` is `<repo>`, without a
trailing `.git`. Write the repository's name into each command in place of `<repo>`.
If no remote points to the organization, the checkout is a fork: read `fork.md`.

```sh
gh repo view <repo> --json viewerPermission --jq .viewerPermission
```

With `WRITE`, `MAINTAIN` or `ADMIN`, go on. With less, read `fork.md`.

Then check that the skill is the one on `main`:

```sh
git fetch <base>
git log --oneline HEAD..<base>/main -- .agents/skills/fix
git diff --quiet HEAD <base>/main -- .agents/skills/fix
```

If the `git log` prints commits **and** the `git diff` exits with 1, the skill is out
of date: read `git show <base>/main:.agents/skills/fix/SKILL.md` and follow that
instead from here on, and read each file it points to from `main` in the same way,
as `git show <base>/main:.agents/skills/fix/<file>`. Tell the user that the worktree
is behind `main` and that you follow the skill from `main`. Otherwise go on.
`stale-skill.md` says why both are needed.

## 2. Check the worktree and the issue, and look for earlier work

```sh
git rev-parse --path-format=absolute --git-dir --git-common-dir
```

If the two directories are the same, you are in the main checkout, not a worktree.
Read `worktree.md`, and stop. If the worktree's path is inside the main checkout (the
parent of the second directory), read `worktree.md` too, then go on.

The user names the issue as GitHub writes references: `N` or `#N` for an issue of
`<repo>`, or `<other>#N`, `the-backend-project/<other>#N` or the issue's URL for one
of another repository. If it names a repository of another owner, or a URL that
isn't an issue's, stop and tell the user: the skill only works on the issues of the
organization.

```sh
gh issue view N --repo <repo> --json url,state,closedByPullRequestsReferences
```

Use the repository the user named in place of `<repo>` here, if they named one.

- If there is no such issue, stop and tell the user, and ask them to name it with its
  repository, as in `backend#N`, if it belongs to another one.
- If its `url` is of another repository than `<repo>` (compare without regard to
  case), read `other-repository.md`.
- If it is closed, stop and tell the user.

Look for earlier work on the issue:

```sh
git fetch --all --prune
git worktree list
git branch --all --list '*issue-N-*'
gh pr list --repo <repo> --state all --search "head:issue-N-" --json number,state,headRefName
```

The `gh issue view` above lists the pull requests that say they close the issue, but
not those that were closed without merging. The search finds those too, by the
issue's branches, also when a branch was deleted. Keep the `-` after N: without it,
`issue-63` also matches `issue-631-...`.

If the worktree you are in is already on a branch `issue-N-*`, or another worktree, a
branch or a pull request for the issue turns up in any of these, read `continue.md`.
Otherwise this is a fresh start: go on.

## 3. Read the issue

```sh
gh issue view N --repo <repo> --json number,title,body,comments,assignees,labels
```

Read the body and the comments. They say what to change, what not to change, and
when the issue is done. Follow them in the plan and the change: if the issue says
something is ignored or out of scope, leave it out; if it asks for something, such as
checksums or a test, do it.

If the issue is labelled `dependencies`, read `dependencies.md` too.

If anyone other than the user `gh` is logged in as (`gh api user --jq .login`) is
assigned, someone may already be working on it: stop and ask the user whether to go
on.

When running in JetBrains Air, name the session after the issue: call Air's IDE tool
`air_set_session_title` with the title `N - <issue title>`, shortened if the title is
long (e.g. `air_set_session_title --title '360 - Fix the timeout'`). If the call
fails, or Air's tools are missing although you run in Air, tell the user the session
wasn't named and why. Outside Air, skip this.

## 4. Assign the issue and move it to In Progress

```sh
gh issue edit N --repo <repo> --add-assignee @me
gh project item-add 1 --owner the-backend-project --url https://github.com/<repo>/issues/N --format json --jq .id
```

The second command prints the item's id. Put it in place of `<item-id>` in a separate
command:

```sh
gh project item-edit --id <item-id> --project-id PVT_kwDOCtCyDc4An_-_ --field-id PVTSSF_lADOCtCyDc4An_-_zgfpLXU --single-select-option-id 47fc9ee4
```

Status option ids: Todo `f75ad846`, In Progress `47fc9ee4`, Done `98236657`. If the
board was recreated, look the ids up with `gh project view 1 --owner
the-backend-project --format json` and `gh project field-list 1 --owner
the-backend-project --format json`. If the user can't write to the board, skip this
and say so.

## 5. Name the branch and base it on main

Skip this if you continue earlier work (`continue.md` did it).

The branch is `issue-N-<slug>`, where `<slug>` is the issue title lowercased,
non-alphanumerics replaced by `-`, trimmed to a few words (e.g.
`issue-136-timeout-rows-not-deleted`). If a branch of that name already exists,
choose a different slug.

If `git log <base>/main..HEAD` prints nothing and `git status` shows no changes:

```sh
git fetch <base>
git branch -m issue-N-<slug>
git rebase <base>/main
```

If the branch has commits or changes, they may be the user's: ask before going on.

Do all the remaining steps in this worktree. Read and search its files with your own
tools, not IntelliJ's MCP tools, which answer from the main checkout or fail.

## 6. Plan

Tell the user the branch name and the absolute path of the worktree, on a line of
their own, so they can open it in their editor.

Then give your plan: what you will change, where, and how you will test it, in line
with what the issue says (step 3).

- **Ask first** when the task is large or the plan is not obvious: it touches several
  modules or public API, changes the database schema or behaviour users rely on,
  involves a design choice the issue leaves open, or the issue can be read more than
  one way. Ask the user to confirm or correct the plan, and don't start until they
  answer.
- **Proceed** when the task is trivial and the plan is obvious from the issue. Say
  that you are going ahead without confirmation.

If the work turns out to be bigger or different than planned, stop and confirm the
new plan before going on.

## 7. Make the change and run the tests

Make the change. Then run the tests of the affected modules as the repository's
`AGENTS.md` describes, and fix what fails. Don't commit or open a pull request while
tests fail or haven't run; if you can't make them pass, tell the user what fails.

## 8. Check the change against the architecture rules

Stage the files the change adds or changes (`git add <paths>`), and check with
`git status` that no scratch files, logs or local configuration are staged. Find the
merge base with `git merge-base HEAD <base>/main` and read the diff from there:
`git diff --cached <merge-base>`, with the printed commit in place of `<merge-base>`.

Read it against the repository's architecture rules, such as `backend`'s
`docs/modules.md`:

- Does a layer speak of the concepts of the layer below, such as tables, SQL, keys,
  drivers or HTTP clients in the state machine? Look for names leaking as strings
  too, such as a table name in an exception or a message.
- Does a method return a helper's working types for its callers to take apart, or a
  facade pass them on?
- Is anything more visible than its users need: a `public` member of a
  package-private class, a `public` method nothing outside the package calls, or a
  class nothing extends that isn't `final`?
- Does the change add a dependency cycle between modules, packages or classes?
- Does a `module-info.java` export more, or to more modules, than before?

Design what breaks a rule differently. If that isn't possible, don't commit it: tell
the user what leaks and why, and ask how to go on.

## 9. Make the documentation match the change

- Look up what the change touches (`git diff <merge-base> --stat`) and grep the
  documentation, such as `docs/*.md`, `README.md`, `CONTRIBUTING.md`, `AGENTS.md` and
  the Javadoc of touched public types, for the classes, methods, configuration,
  endpoints, tables and behaviour involved.
- Fix what the change made wrong or out of date, and document new behaviour on the
  page that covers that area. A new page needs an entry in the site's navigation,
  such as `nav` in `backend`'s `zensical.toml`.
- If the docs changed and the repository builds a site, do a strict build, with
  `/serve-docs --build` in `backend`, and fix any warnings.
- If a diagram is new or changed, look at it before asking the user to review it,
  with `bin/render-diagram.sh` where the repository has it.

Commit the documentation together with the change it describes.

## 10. Sync with main, push and open the pull request

Commit. Then bring in what has landed on `main`:

```sh
git fetch <base>
git rebase <base>/main
```

If the branch was pushed before, merge instead (`git merge <base>/main`): never
force-push. If `main` moved, resolve conflicts and run the tests again.

In a repository with `.github/workflows/maven-deploy.yml`, read `breaking.md` before
opening the pull request. If you continue earlier work that has an open pull request,
`continue.md` says how to update it instead of opening one.

```sh
git push -u <base> issue-N-<slug>
gh pr create --repo <repo> --title "<type>: <what the change does>" --body-file - <<'EOF'
<What changed and why, for someone who uses the library or the app.>

## Review

<Which pages of documentation were updated, or why none needed to change.>

Closes #N
EOF
```

**Title it as a Conventional Commit**, such as `feat: Pick games from chess.com` or
`fix(api): Refuse an empty game`, since the pull request is squash-merged with its
title as the commit's title and its description as the commit's body, and in a
repository with `.github/workflows/release-merged.yml` that title decides whether
merging it releases and deploys the app (see "Deploying each merged pull request" in
https://github.com/the-backend-project/agents#deploying-each-merged-pull-request).
Choose the type by what the change does to what the repository runs or publishes:
`feat` for something new it can do, `fix` for something it did wrong, `perf` for
doing it faster, and `revert` for taking back an earlier change; these release. For a
change that leaves that as it is, choose `docs`, `test`, `ci`, `build`, `refactor`,
`style` or `chore`, which don't release. A scope in parentheses is optional. A
breaking change gets `!` after the type or scope, as in `feat(api)!: ...`
(`breaking.md`). Keep the title in line with the change when it grows, with
`gh pr edit <number> --repo <repo> --title "..."`.

**Lay the description out for the release notes**, which are written from the commits
on `main`, in this order:

1. What changed and why, for someone who uses the library or the app, with no heading
   above it. This is the text of the notes.
2. `## How to adapt`, for a breaking change (`breaking.md`).
3. `## Review`: what only a reviewer needs, such as the pages of documentation that
   were updated, or why none needed to change. The notes leave out every heading but
   `## How to adapt`.
4. `Closes #N`, last, which the notes leave out too.

Keep the description in line with the change when it grows, with
`gh pr edit <number> --repo <repo> --body-file -`, and make it final before anyone
turns on auto-merge: the commit may get the description of that moment.

Pass the description with `--body-file` and a quoted heredoc, never with `--body`:
inside double quotes the shell runs whatever is in backticks.

Tell the user the pull request's URL and the absolute path of the worktree. If the
fix isn't complete, for example because a question is open or tests fail, don't open
a pull request: tell the user what is left.

Leave the worktree in place, since review changes are made there. Removing it is up
to the user once the pull request is merged, in Air or from the main checkout with
`git worktree remove <path>` and `git branch -D issue-N-<slug>`.
