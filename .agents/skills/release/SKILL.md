---
name: release
description: Release the library of a repository of the-backend-project to GitHub Packages, by starting its workflow Release, and report the release, the package and the pull requests opened in the repositories that use it. Use when the user says "/release", "/release 0.6.0", "Release 0.6.0" or "Make a release".
argument-hint: <version>
---

Release the library of the repository whose checkout the skill runs in, as in
`/release` or `/release 0.6.0`. Below, V stands for the version to release, such as
`0.6.0`.

The repository's workflow `release.yml` makes the release, by hand or on a
schedule, with the reusable workflow `release.yml` of
`the-backend-project/agents` (see "Releasing" in its README). It releases the last
commit of `main`, if a pull request other than a sync of the shared files was
merged since the last release and the commit's build passed. It takes the next
minor version below 1.0.0 if one of those pull requests has the label `breaking`,
and the next patch version otherwise, or the version it is given. It creates the
release, waits for `maven-deploy.yml` to publish the package, and opens a pull
request in each repository of the organization that uses the library, which
raises the version and records the checksums. The skill starts
it, first as a dry run that creates nothing, and reports what it did. It changes
nothing in the checkout it runs in.

GitHub Packages doesn't replace a version that has been published, so a release
can't be taken back: a wrong one is followed by the next version. That is why the
skill stops for confirmation after the dry run.

Find out once which repository it is and what the user can do:

```sh
git remote -v
```

The remote whose URL points to `github.com/the-backend-project/<name>` is `<base>`
below (usually `origin`), and `the-backend-project/<name>` is `<repo>`. Then:

```sh
gh repo view <repo> --json viewerPermission --jq .viewerPermission
```

Only `WRITE`, `MAINTAIN` or `ADMIN` can start the workflow. With less, or if no
remote points to the organization, stop and tell the user that someone who can
write to the repository has to make the release.

**Follow the skill as it is on `main`.** The worktree the skill runs in may have
been made on an older commit than `main`, as JetBrains Air makes it from whatever
the main checkout had, so the skill loaded from it may be out of date. Before
anything else, fetch `<base>` and look for changes to the skill on `main` that the
worktree doesn't have:

```sh
git fetch <base>
git log --oneline HEAD..<base>/main -- .agents/skills/release
git diff --quiet HEAD <base>/main -- .agents/skills/release
```

The skill is out of date only if the `git log` prints commits and the
`git diff` exits with 1, as the skill on `main` differs from the worktree's.
Otherwise go on. If it is, read the skill from `main`, with
`git show <base>/main:.agents/skills/release/SKILL.md`, and follow that instead
of this one from here on. Tell the user that the worktree is behind `main` and
that you follow the skill from `main`. The release itself doesn't depend on the
worktree: the workflow releases `main`.

Both are needed. The `git log` alone would take a branch whose own change to the
skill was squash-merged for one that is behind, since the commit that landed on
`main` isn't in the branch's history, although the skill is the same. The
`git diff` alone would take a branch that changes the skill itself for one that
is behind.

Write the repository's name, the version and the other values into each command,
as in `gh workflow run release.yml --repo the-backend-project/backend ...`, rather
than keeping them in shell variables or passing them with command substitution
(`$(...)`). Agents ask before running commands that use them, even ones the
project's settings allow.

1. **Check that the repository releases with the workflow.**

   ```sh
   gh workflow view release.yml --repo <repo>
   ```

   If there is no such workflow, the repository hasn't been set up for releases
   yet: stop and tell the user, with a pointer to "Releasing" in the README of
   `the-backend-project/agents`.

   If the user named pull requests or issues that the release must have, check
   that each is merged into `main`: `gh pr view <number> --repo <repo> --json
   state,mergedAt`, and for an issue the pull requests that closed it,
   `gh issue view <number> --repo <repo> --json closedByPullRequestsReferences`.
   A pull request of another repository isn't part of this release: tell the user.
   Don't start the workflow before those the user asked for are merged.

2. **Start a dry run.** It does the checks and shows the version, the notes and
   the pull requests the release would open, with the change to their poms, but
   creates nothing:

   ```sh
   gh workflow run release.yml --repo <repo> -f dry-run=true -f version=V
   ```

   Leave out `-f version=V` if the user gave no version. Then find the run, which
   may take a few seconds to appear, and wait for it:

   ```sh
   gh run list --repo <repo> --workflow release.yml --event workflow_dispatch --limit 3 --json databaseId,status,conclusion,createdAt,url
   gh run watch <id> --repo <repo> --exit-status
   ```

   Take the run created after you started it. Wait for it with a timeout longer
   than the run takes, since the agent may stop a command after a few minutes:
   it waits for the runs still going on the commit. Or check
   `gh run view <id> --repo <repo> --json status,conclusion` until its status is
   `completed`. Read what it found with `gh run view <id> --repo <repo> --log`:
   the step Release prints the pull requests since the last release, the version,
   the notes and each pull request it would open or update, and ends with a
   report.

   If the run failed, tell the user why, from the log. If it failed because the
   repository has no label `breaking`, tell the user that an owner of the
   organization sets the repository up with `bin/set-up-repository.sh <name>` of
   `the-backend-project/agents`, and that the breaking pull requests since the
   last release are then labelled before the dry run is started again. If it
   didn't start because the job asks for `packages: read`, which the repository's `release.yml` doesn't
   grant, tell the user to add `packages: read` to its `permissions`, as "Releasing"
   in the README shows. If it found nothing to
   release, tell the user and stop. If the user gave a version lower than the
   pull requests call for, the log warns: tell the user.

3. **Look for breaking pull requests without the label.** The label alone decides
   the version, and a pull request may lack it although it is breaking, as when
   it was merged before `/fix` labelled pull requests or a reviewer missed it.
   Read each pull request of the dry run's list that isn't labelled `breaking`,
   other than the syncs of the shared files: its description and its diff,
   `gh pr view <number> --repo <repo> --json title,body,files` and
   `gh pr diff <number> --repo <repo>`. Judge it by the definition `/fix` uses: it
   is breaking if a repository that uses the library has to change to take the
   release, as when a public type, method, module or artifact is renamed, changed
   or removed, a type is sealed or made final, a default or a behaviour that
   callers rely on changed, a pom stops managing a version or a plugin that the
   repositories that use it may rely on, or a convention that another repository
   relies on changed, where the repository documents such conventions. The log
   names the pull requests that change a `pom.xml` without the label: read those
   with particular care.

4. **Confirm, then release.** Show the user the version, the commit with its
   title, the pull requests labelled `breaking`, or that there are none, the
   pull requests that look breaking without the label, each with why, the notes
   and the pull requests that would be opened or updated, and that releasing
   publishes V, which
   can't be replaced. Then stop and ask the user to confirm, and don't go on until
   they do. The label decides the version, so if the user thinks a pull request
   is labelled wrongly, they change its label, or ask you to, with
   `gh pr edit <number> --repo <repo> --add-label breaking` and a section
   `## How to adapt` added to its description, which the pull requests in the
   repositories that use the library quote. Then start over at step 2.

   Once confirmed, start the workflow with the version of the dry run, so that a
   pull request merged since doesn't change it without the user seeing it:

   ```sh
   gh workflow run release.yml --repo <repo> -f version=V
   ```

   Find the run and wait for it as in step 2. It also waits for the run of
   `maven-deploy.yml` that publishes the package, which can take longer than the
   agent lets a command run.

   If its log shows another commit than the dry run's, as when a pull request was
   merged in between, tell the user which pull requests that added.

5. **Report.** From the log of the run, tell the user the URL of the release,
   the run that published the package, and the pull requests opened or updated,
   each with its repository and URL. Say which of them Maven failed in while
   recording the checksums, as when a breaking change needs the repository's code
   to change: those are adapted on their branch before they are merged. Name the
   pull requests that the log lists as changing poms without the label, which
   are the first place to look, and their descriptions say so too. If the run
   failed, tell them why, with the URL of the run. If it failed only for some of
   the repositories that use the library, the release and the package stay: say
   which repositories didn't get their pull request, and why. If publishing failed, the release stays: GitHub Packages
   refuses to replace what was published, so a rerun of the run of
   `maven-deploy.yml` (`gh run rerun <id> --repo <repo> --failed`), which the
   user has to agree to, helps only with a failure outside the code, such as a
   network error, and only if its log shows no artifact of V uploaded. Then no
   pull requests were opened in the repositories that use the library: open them
   by hand, or have the next release open them. Don't delete the release or its tag
   without asking.

   The workflow finds the repositories that use the library by their poms. Tell
   the user to check whether a breaking change touches a convention that another
   repository relies on without a Maven dependency, such as those `backend`'s
   `docs/deployment.md` describes for deploy-azure, which the workflow can't see.
