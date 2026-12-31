# An issue of another repository

Read this when the issue's `url` is of another repository than `<repo>`, the one the
worktree is of. GitHub follows an issue that was transferred, so the `url` is where
it is now. This happens when JetBrains Air made the worktree from the project the
session was started from, before it saw the prompt. Below, `<issue-repo>` and N are
taken from the issue's `url`.

```sh
gh issue view N --repo <issue-repo> --json url,title,state,assignees,labels,milestone,closedByPullRequestsReferences
```

If the issue is closed, or the user can't write to `<repo>` (see `viewerPermission`
in step 1) and so can't move it, stop and tell the user which repository the issue
belongs to.

Otherwise tell the user which repository the issue belongs to, by its URL and title,
and which one the worktree is of, and ask them a single question, with the agent's
tool for asking the user questions if it has one: whether to move the issue to
`<repo>`, as for an issue about a skill or convention that the repositories copy from
`agents` but was opened in one of them. Say in the question that GitHub drops the
labels and the milestone that `<repo>` doesn't have, and, if anyone other than the
user `gh` is logged in as is assigned or the issue has linked pull requests, that work
on it may have started in its repository, so that stopping is likely the right answer.

- **Move it**: transfer the issue:

  ```sh
  gh issue transfer N <repo> --repo <issue-repo>
  ```

  It prints the issue's new URL. The issue gets a new number in `<repo>`, its number
  from now on: N in the rest of the skill. Tell the user the new URL, and which of the
  labels and milestone printed above it lost, if any, as
  `gh issue view N --repo <repo> --json labels,milestone` shows. If the transfer
  fails, for example because the user can't write to both repositories, stop and tell
  the user why. Otherwise go back to step 2 and look for earlier work.
- **Don't move it**: stop and change nothing. The user starts the agent again in a
  worktree of the issue's repository; with Air, from a project that is a checkout of
  that repository.
