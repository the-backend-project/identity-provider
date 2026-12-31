# Working from a fork

Read this when no remote of the checkout points to `the-backend-project`, or when the
user can write less than `WRITE` to `<repo>`.

## No remote points to the organization

The checkout is a fork. Look up the repository it was forked from, with the fork's
owner and name from `git remote -v`:

```sh
gh repo view <fork-owner>/<fork-name> --json parent --jq '.parent.owner.login + "/" + .parent.name'
```

It prints `<repo>`. Add it as `upstream`, which is `<base>` from now on:

```sh
git remote add upstream https://github.com/<repo>.git
```

Then go on with `gh repo view <repo> --json viewerPermission` in step 1.

## Less than WRITE

Without `WRITE`, `MAINTAIN` or `ADMIN` the user can't assign the issue, move it on the
board or push branches to `<repo>`:

- Skip step 4 and say so.
- Push the branch to the fork's remote (usually `origin`), not to `<base>`.
- Open the pull request across forks, by adding `--head <fork-owner>:issue-N-<slug>`
  to `gh pr create`.
- Leave out `--label breaking`: the user can't label the pull request. If
  `breaking.md` finds the change breaking, start the description with "Breaking:" for
  a reviewer to add the label.
- If the issue belongs to another repository (`other-repository.md`), the user can't
  move it: stop and tell them which repository it belongs to.
