---
name: fix
description: Start work on a GitHub issue of the repository of the-backend-project that the checkout belongs to. Use when the user says "Fix #N" or "Fix <repo>#N" (or invokes /fix N or /fix <repo>#N) — if the issue belongs to another repository than the checkout, offers to move it to the checkout's repository and stops if the user declines, assigns the issue to the user and moves it to In Progress on the project board (if they have write access), names the branch of the worktree it was started in after the issue and bases it on main, or, if the issue was worked on before, asks once whether to continue that work or start over, asks for confirmation of the plan unless the task is trivial, brings the documentation in line with the change, syncs with main, and opens a PR when the fix is complete.
argument-hint: <issue-number> | <repo>#<issue-number>
---

Start work on the issue the user named, as in `/fix N` or "Fix #N". Below, N stands
for the issue's number.

The skill works on any repository of the organization `the-backend-project`, the
one whose checkout it runs in; the board is the organization's project 1 ("The
Backend"), shared by all its repositories. The skill works for anyone who runs it
with their own `gh` login. Find out once which repository it is and what the user
can do:

```sh
git remote -v
```

The remote whose URL points to `github.com/the-backend-project/<name>` is `<base>`
below (usually `origin`, or `upstream` in a fork), and `the-backend-project/<name>`
is `<repo>`, whether the URL is HTTPS or SSH, and without a trailing `.git`. If
no remote points to the organization, the checkout is a fork: look up the
repository it was forked from with
`gh repo view <fork-owner>/<fork-name> --json parent --jq '.parent.owner.login + "/" + .parent.name'`,
with the fork's owner and name from `git remote -v`, and add it as `upstream`:
`git remote add upstream https://github.com/<repo>.git`. Then:

```sh
gh repo view <repo> --json viewerPermission --jq .viewerPermission
```

Write the repository's name into each command in place of `<repo>`, as in
`gh repo view the-backend-project/backend ...`, rather than keeping it in a shell
variable (see step 4).

- With `WRITE`, `MAINTAIN` or `ADMIN` the user can assign the issue, move it on the
  board and push branches to the repo. Branches are pushed to `<base>`.
- With less, the user works from a fork: skip steps 3 and 4 and say so. Branches
  are pushed to the fork (usually `origin`).

**Follow the skill as it is on `main`.** The worktree the skill runs in may have
been made on an older commit than `main`, as JetBrains Air makes it from whatever
the main checkout had, so the skill loaded from it may be out of date. Before
anything else, fetch `<base>` and look for changes to the skill on `main` that the
worktree doesn't have:

```sh
git fetch <base>
git log --oneline HEAD..<base>/main -- .agents/skills/fix
git diff --quiet HEAD <base>/main -- .agents/skills/fix
```

The skill is out of date only if the `git log` prints commits and the
`git diff` exits with 1, as the skill on `main` differs from the worktree's.
Otherwise go on. If it is, read the skill from `main`, with
`git show <base>/main:.agents/skills/fix/SKILL.md`, and follow that instead
of this one from here on. Tell the user that the worktree is behind `main` and
that you follow the skill from `main`. Step 5 brings the branch onto `main`, unless
it continues earlier work.

Both are needed. The `git log` alone would take a branch whose own change to the
skill was squash-merged for one that is behind, since the commit that landed on
`main` isn't in the branch's history, although the skill is the same. The
`git diff` alone would take a branch that changes the skill itself for one that
is behind.

The user names the issue as GitHub writes references: `N` or `#N` for an issue
of `<repo>`, `<other>#N` for one of the repository `the-backend-project/<other>`,
`the-backend-project/<other>#N`, or the issue's URL. The repository it names,
`<repo>` for a bare number, is `<issue-repo>` below. If it names a repository of
another owner, or a URL that isn't an issue's, stop and tell the user: the skill
only works on the issues of the organization. Step 1 checks that the issue
belongs to `<repo>`.

Some steps name files, scripts and skills that only some repositories have, such as
`backend`'s `docs/modules.md` or `/serve-docs`. Follow those steps where the
repository has what they name, and skip them where it doesn't. The repository's
`AGENTS.md`, where there is one, says how to build and test it.

1. **Check that you were started in a worktree.** The skill doesn't create
   worktrees: the user creates one, by hand or with the worktree option of
   JetBrains Air, and starts the agent in it. Compare the two directories git
   reports:

   ```sh
   git rev-parse --path-format=absolute --git-dir --git-common-dir
   ```

   If they are the same, you are in the main checkout. Stop there, without
   creating a branch or switching to one, and tell the user why a worktree is
   needed: the main checkout may hold their work in progress and is where other
   issues' worktrees come from, so switching its branch would disturb them, and
   each issue needs a directory of its own so that several can be worked on at
   the same time. Ask them to start you again in a worktree, created with Air's
   worktree option or by hand from the main checkout, in a directory outside it
   (see "Worktrees" in
   https://github.com/the-backend-project/agents#worktrees). If they named the
   issue with another repository than `<repo>`, tell them to create it from a
   checkout of that repository instead:

   ```sh
   git fetch <base>
   git worktree add --no-track -b issue-N-<slug> <worktree-dir>/issue-N-<slug> <base>/main
   ```

   Tell them too why the worktree belongs outside the main checkout, not in a
   directory inside it such as `.worktrees`:

   - IntelliJ's MCP tools send a call to the open project that contains the
     path. For a worktree inside the main checkout that is the main checkout, so
     they answer from `main`'s code without saying so; outside it they fail with
     a clear error instead.
   - Everything that walks the main checkout, such as `grep -r`, `find`, the
     IDE's index or `git status`, also sees every worktree's copy of the code,
     unless each tool is told to leave the directory out.
   - Git's own documentation (`git help worktree`) puts worktrees next to the
     main one in its examples, as in `git worktree add ../hotfix`, never inside
     it.

   If you are in a worktree, but its path is inside the main checkout (the
   parent of the `--git-common-dir` above), tell the user the same reasons and
   that they can move it with `git worktree move`, from the main checkout, once
   no agent works in it. Then go on there.

   Then check the issue, before you change anything:

   ```sh
   gh issue view N --repo <issue-repo> --json url,title,state,assignees,labels,milestone,closedByPullRequestsReferences
   ```

   - If there is no such issue, stop and tell the user, and ask them to name it
     with its repository, as in `backend#N`, if it belongs to another one. The
     board is shared by all the repositories of the organization, so an issue on
     it may be of any of them.
   - If its `url` is of another repository than `<repo>` (compare the names
     without regard to case; GitHub follows an issue that was transferred), the
     issue and the worktree belong to different repositories, as when JetBrains
     Air made the worktree from the project the session was started from, before
     it saw the prompt. If the issue is closed, or the user can't write to
     `<repo>` (see `viewerPermission` above) and so can't move the issue, stop
     and tell the user which repository the issue belongs to. Otherwise tell
     the user which repository the issue belongs to, by its URL and title,
     and which one the worktree is of, and ask them a single question, with the
     agent's tool for asking the user questions if it has one, whether to move
     the issue to `<repo>`, as for an issue about a skill or convention that the
     repositories copy from `agents` but was opened in one of them. Say in the
     question that GitHub drops the labels and the milestone that `<repo>`
     doesn't have, and, if anyone other than the user `gh` is logged in as is
     assigned or the issue has linked pull requests, that work on it may have
     started in its repository, so that stopping is likely the right answer.
     - **Move it**: transfer the issue, with `<issue-repo>` and N taken from
       its `url`:

       ```sh
       gh issue transfer N <repo> --repo <issue-repo>
       ```

       It prints the issue's new URL. The issue gets a new number in `<repo>`,
       its number from now on: N below. Tell the user the new URL, and which of
       the labels and milestone printed above it lost, if any, as
       `gh issue view N --repo <repo> --json labels,milestone` shows. If the
       transfer fails, for example because the user can't write to both
       repositories, stop and tell the user why.
     - **Don't move it**: stop and change nothing. The user starts the agent
       again in a worktree of the issue's repository; with Air, from a project
       that is a checkout of that repository.
   - Otherwise go on without asking. A bare number, `N` or `#N`, means an issue
     of `<repo>`, as GitHub reads it too: a user who means an issue of another
     repository names it, as in `backend#N`.

   Then look for earlier work on the issue: worktrees, branches, here or only on
   a remote, and pull requests.

   ```sh
   git fetch --all --prune
   git worktree list
   git branch --all --list '*issue-N-*'
   gh issue view N --repo <repo> --json closedByPullRequestsReferences --jq '.closedByPullRequestsReferences[].number'
   ```

   For each pull request it prints, look up its state:
   `gh pr view <number> --repo <repo> --json url,state,isDraft,headRefName,reviewDecision,updatedAt`.

   - If nothing turns up, this is a fresh start: go on.
   - If the worktree you are in is already on a branch for the issue, the user
     started you there to continue it: go on without asking.
   - Otherwise ask the user a single question, with the agent's tool for asking
     the user questions if it has one. Say what you found: for a worktree its
     path, branch, last commit with its date, and whether it has uncommitted
     changes; for a branch without a worktree its name, remote and last commit;
     for a pull request its URL, state and review decision. Warn that a
     worktree may belong to another agent session that is still working in it.
     Then offer:
     - **Continue**: carry on with the earlier branch, and its pull request if
       there is one, in the worktree you are in (step 5). If there are several
       earlier branches, offer one Continue option per branch.
     - **Start over**: begin again from main in this worktree on a new branch,
       and close the earlier pull request once the new one is open (step 10).
       The earlier worktree and branches are left as they are.
     - **Stop**: change nothing, for example because another session is still
       working on the issue.

     This is the only question about the earlier work. Once the user has
     answered, carry out the choice without asking again about worktrees,
     branches or pull requests.

2. **Read the issue:**
   `gh issue view N --repo <repo> --json number,title,body,state,comments,assignees`.
   If it is closed, stop and tell the user. If anyone other than the user `gh` is
   logged in as (`gh api user --jq .login`) is assigned, such as another person or
   another agent's account, someone may already be working on it: stop and ask the
   user whether to go on before assigning it or moving it on the board.

   When running in JetBrains Air, name the session after the issue, so the user can
   tell it apart in Air's list of agent sessions: call Air's IDE tool
   `air_set_session_title` with the title `N - <issue title>`, shortened if the
   issue title is long. The agent may reach Air's IDE tools through a tool that runs
   them by name (e.g. `air_set_session_title --title '360 - Fix the timeout'`).
   If the call fails, or Air's tools are missing although you run in Air, as in a
   sandbox that keeps Air's `jetbrains_air_ide` server out, tell the user that the
   session wasn't named and why. Outside Air, skip this.

3. **Assign it** to the user `gh` is logged in as:
   `gh issue edit N --repo <repo> --add-assignee @me`

4. **Move it to In Progress.** `item-add` is idempotent and returns the existing
   item if the issue is already on the board. It prints the item's id:

   ```sh
   gh project item-add 1 --owner the-backend-project \
     --url https://github.com/<repo>/issues/N --format json --jq .id
   ```

   Then run a separate command that sets the item's Status, with the printed id in
   place of `<item-id>`:

   ```sh
   gh project item-edit --id <item-id> \
     --project-id PVT_kwDOCtCyDc4An_-_ \
     --field-id PVTSSF_lADOCtCyDc4An_-_zgfpLXU \
     --single-select-option-id 47fc9ee4
   ```

   Run these and the other commands of this skill as they are written: don't pass
   values between them through shell variables or command substitution (`$(...)`).
   Agents ask before running commands that use them, even ones the project's
   settings allow.

   Status option IDs: Todo `f75ad846`, In Progress `47fc9ee4`, Done `98236657`.
   These are the ids of the board, its Status field and the field's options. If the
   board is recreated, look them up with `gh project view 1 --owner
   the-backend-project --format json` and `gh project field-list 1 --owner
   the-backend-project --format json`. If the user can't write to the board, skip
   this step and say so.

5. **Put the worktree's branch on `<base>/main`, named after the issue.** The
   branch is `issue-N-<slug>`, where `<slug>` is the issue title lowercased,
   non-alphanumerics replaced by `-`, trimmed to a few words (e.g.
   `issue-136-timeout-rows-not-deleted`). Skip this step if the worktree is
   already on a branch for the issue (step 1).

   A worktree created with Air is on a branch Air named, starting from whatever
   the main checkout had. If that branch has no commits of its own
   (`git log <base>/main..HEAD` prints nothing) and `git status` shows no
   changes, rename it and bring it up to date:

   ```sh
   git fetch <base>
   git branch -m issue-N-<slug>
   git rebase <base>/main
   ```

   If it has commits or changes, they may be the user's: ask before going on. If
   a branch `issue-N-<slug>` already exists, as when the user chose to start
   over in step 1, choose a different slug instead of reusing it.

   **When the user chose to continue** in step 1, bring the earlier branch into
   this worktree instead, so that the session, and the IDE that shows its
   worktree, has the work. Check first, as above, that the worktree's own branch
   has no commits or changes, and note its name. Then:

   - If the earlier branch is checked out in another worktree, move that
     worktree's uncommitted changes, if any, over through the stash, which all
     worktrees of a repository share, and remove the worktree, which frees the
     branch. Its ignored files, such as build output, go with it.

     ```sh
     git -C <earlier-worktree> stash push --include-untracked -m "issue-N moved to <this-worktree>"
     git worktree remove <earlier-worktree>
     ```

     If the earlier branch is checked out in the main checkout, or
     `git worktree remove` refuses, for example because the worktree is
     locked, leave it as it is: stop and tell the user why.
   - Switch to the earlier branch: `git switch issue-N-<slug>` if it exists
     here, or `git switch --track <remote>/issue-N-<slug>` if it is only on a
     remote. Bring in commits pushed to it from elsewhere, such as suggestions
     applied on GitHub, with `git pull --no-rebase`.
   - Delete the branch the worktree was on: `git branch -D <previous-branch>`.
   - If you stashed changes, apply them with `git stash pop stash@{K}`, where K
     is the index `git stash list` shows for the entry with your message, and
     resolve any conflicts.

   Do all the remaining steps in this worktree: edit files under its path and
   run git, the build and the docs build there.

   Don't rely on IntelliJ's MCP tools (`intellij`) for the code in the worktree.
   They only work on projects open in the IDE, and nothing opens a worktree as a
   project of its own, Air's worktree sessions included: for a worktree inside
   the main checkout they quietly answer from the main checkout, and for one
   outside it they fail. Read and search the worktree's files with the agent's
   own tools instead.

6. **Plan, and confirm the plan if it needs it.** Tell the user the branch name
   and the absolute path of the worktree, on a line of their own before any
   question, so they can open it in their editor.

   When continuing earlier work, find out what is left instead of planning
   from scratch: read the commits on the branch (`git log <base>/main..HEAD`),
   and, if there is a pull request, its description, its review comments and
   unresolved review threads, and its checks (`gh pr checks <number> --repo
   <repo>`). Tell the user what is done and what is left,
   and go on without asking for confirmation, unless what is left is bigger or
   different than the issue and the earlier work suggest.

   Otherwise give your plan: what you will change, where, and how you will test
   it. Then decide whether the plan needs confirmation before you spend effort
   on it:

   - **Ask first** when the task is large or the plan is not obvious: it touches
     several modules or public API, changes the database schema or behaviour users
     rely on, involves a design choice the issue leaves open, or the issue can be
     read more than one way. Stop and ask the user to confirm or correct the plan
     (with the agent's tool for asking the user questions when the choice is between
     concrete alternatives), and don't start the work until they answer.
   - **Proceed** when the task is trivial and the plan is obvious from the issue,
     for example a small, local fix with one reasonable solution. Say that you are
     going ahead without confirmation.

   If the work turns out to be bigger or different than planned, stop and confirm
   the new plan before continuing.

   In a repository with a Dependency updates workflow, such as `backend`, an issue
   labelled `dependencies` lists newer versions of dependencies and
   plugins, found daily by that workflow. Look for updates again
   with the versions plugin (see `AGENTS.md`), since the list may be out of date,
   and plan to update them all, except those the issue says are ignored. Raising
   a dependency or plugin to a new major version, or one that needs code changes,
   needs confirmation; the rest doesn't. An update the user decides not to make
   now goes into `IGNORED` in `.github/workflows/dependency-updates.yml`, with the
   reason, in the same pull request, so the next issue doesn't list it again.
   Record the checksums and sort the checksums file as `AGENTS.md` describes, and
   run the tests of every module.

7. **Check the change against the architecture rules.** Before committing the
   change, stage the files it adds or changes (`git add <paths>`), so that new
   files are in the diff too, and check with `git status` that no scratch files,
   logs or local configuration are staged with them. Find where the branch left
   main with `git merge-base HEAD <base>/main`, and read
   the diff from there (`git diff --cached <merge-base>`), with the printed
   commit in place of `<merge-base>`. A diff against `<base>/main` itself would
   also show what landed on main since, reversed, as a fetch in any worktree
   moves it. Read the diff against the repository's architecture rules, such as
   those in `backend`'s `docs/modules.md`, which its `AGENTS.md` points to, with
   questions like these (the examples are `backend`'s, a Java code base with
   modules):

   - Does a layer speak of the concepts of the layer below, such as tables, SQL,
     keys, drivers or HTTP clients in the state machine? Look for names leaking as
     strings too, such as a table name in an exception or a message, which no
     tool catches.
   - Does a method return a helper's working types for its callers to take apart,
     or a facade pass them on?
   - Is anything more visible than its users need: a `public` member of a
     package-private class, a `public` method nothing outside the package calls,
     or a class nothing extends that isn't `final`?
   - Does the change add a dependency cycle between modules, packages or classes,
     such as a helper returning a type nested in the class that uses it?
   - Does a `module-info.java` export more, or to more modules, than before?

   Design what breaks a rule differently. If that isn't possible, don't commit
   it: tell the user what leaks and why, and ask how to go on.

8. **Make the documentation match the change.** Before pushing, check that the
   documentation describes what the branch does now:

   - Look up what the change touches (`git diff <merge-base> --stat`, with the
     merge base found again as in step 7, since merging main moves it) and grep
     the repository's documentation, such as `docs/*.md`, `README.md`,
     `CONTRIBUTING.md`, `AGENTS.md` and the API documentation (Javadoc in `backend`)
     of the touched public types, for the classes, methods, configuration,
     endpoints, tables and behaviour involved.
   - Fix whatever the change made wrong or out of date, including code samples,
     names and defaults that were renamed or removed. Document new behaviour that
     users of the library need to know about, on the page that already covers that
     area. A new page also needs an entry in the site's navigation, if there is a
     site, such as `nav` in `backend`'s `zensical.toml`.
   - If the docs changed and the repository builds a site from them, do a strict
     build like CI, with `/serve-docs --build` in `backend`, and fix any warnings.
   - If a diagram is new or changed, such as a Mermaid diagram in the Markdown, or
     one that `doc-diagrams` generates into `docs/images` in `backend`, look at it
     before asking the user to review it, as `AGENTS.md` describes, with
     `bin/render-diagram.sh` where the repository has it.

   Commit the documentation together with the change it describes. In the PR
   description, name the pages that were updated, or say why no documentation
   needed to change.

9. **Sync with main before every push.** Before pushing the branch, whether to open
   the PR or to update it, bring in what has landed on main since:

   ```sh
   git fetch <base>
   git rebase <base>/main   # branch not pushed yet
   git merge <base>/main    # branch already pushed: no force push
   ```

   If main moved, resolve any conflicts and run the tests of the affected modules
   again before pushing.

10. **Open a PR when the fix is complete.** Once the issue is resolved, the tests of
    the affected modules pass and the documentation is up to date, commit, sync with
    main (step 9), push the branch and open the PR without waiting to be asked:

    ```sh
    git push -u origin issue-N-<slug>
    gh pr create --repo <repo> --title "<type>: <what the change does>" --body-file - <<'EOF'
    Closes #N. ...
    EOF
    ```

    **Title it as a Conventional Commit**, such as `feat: Pick games from
    chess.com` or `fix(api): Refuse an empty game`, since the pull request is
    squash-merged with its title as the commit's title, and in a repository with
    `.github/workflows/release-merged.yml` that title decides whether merging it
    releases and deploys the app (see "Deploying each merged pull request" in
    https://github.com/the-backend-project/agents#deploying-each-merged-pull-request).
    Choose the type by what the change does to what the repository runs or
    publishes: `feat` for something new it can do, `fix` for something it did
    wrong, `perf` for doing it faster, and `revert` for taking back an earlier
    change; these release. For a change that leaves that as it is, choose
    `docs`, `test`, `ci`, `build`, `refactor`, `style` or `chore`, which don't
    release. A scope in parentheses is optional. Mark a breaking change with `!`
    after the type or scope, as in `feat(api)!: ...`, as below. Keep the title
    in line with the change when it grows, with `gh pr edit <number> --repo
    <repo> --title "..."`.

    Pass the description with `--body-file` and a quoted heredoc as above, never
    with `--body`: inside double quotes the shell runs whatever is in backticks,
    so Markdown code spans in the description would run as commands and drop out
    of the text (see `AGENTS.md`).

    When working from a fork, push to the fork's remote and add
    `--head <fork-owner>:issue-N-<slug>` to `gh pr create`.

    Include `Closes #N` in the body so that merging closes the issue.

    **Label a breaking change.** In a repository that publishes a library, one
    with `.github/workflows/maven-deploy.yml`, decide before opening the pull
    request whether the change is breaking: whether a repository that uses the
    library has to change to take the release that brings it. It is if a public
    type, method, module or artifact is renamed, changed or removed, a type is
    sealed or made final, a pom stops managing a version or a plugin that the
    repositories that use it may rely on, a default or a behaviour that callers
    rely on changed, or a convention that another
    repository relies on changed, where the repository documents such
    conventions, as `backend`'s `docs/deployment.md` does. The workflow that
    releases the library chooses the version by the label `breaking`, and
    copies the section below into the issues it opens in the repositories that
    use the library, since it can't judge the change itself. If it is breaking:

    - Add `--label breaking` to `gh pr create`, and `!` after the type of the
      title.
    - Add a section `## How to adapt` to the description, saying concretely what
      a repository that uses the library has to change: the code, configuration
      or documentation, with the old and the new names.

    Say in the description why the change isn't breaking, if that isn't obvious.
    If `gh pr create` fails because the repository has no label `breaking`, it
    hasn't been set up with `bin/set-up-repository.sh` of `agents`: open the pull
    request without the label, and tell the user, who asks an owner of the
    organization to set the repository up and then adds the label. Working
    from a fork, the user can't label the pull request: leave out `--label`,
    and start the description with "Breaking:" for a reviewer to label it. Skip all
    this in a repository that publishes nothing. A reviewer can still add or
    remove the label before merging: the label at merge time is what counts.

    When continuing earlier work that already has an open pull request, pushing
    the branch updates it: don't open another one, but update its title and
    description, with `gh pr edit <number> --repo <repo>
    --body-file -`, if the change has grown. Decide again whether it is
    breaking, and make the label and the section `## How to adapt` match, with
    `gh pr edit <number> --repo <repo> --add-label breaking` or
    `--remove-label breaking`, and the `!` of the title. If it was a draft and the fix is
    now complete, mark it ready with `gh pr ready <number> --repo
    <repo>`. When the user chose to start over, close the
    earlier pull request, if it is still open, once the new one is open:
    `gh pr close <earlier-number> --repo <repo> --comment
    "Superseded by #<new-number>."`. Leave its branch and worktree to the user.

    Tell the user the PR's URL and the absolute path of the worktree, since this is the
    message they read at the end. If the fix is not complete, for example
    because a question is still open or tests fail, don't open a PR. Tell the
    user what is left instead.

    Leave the worktree in place after opening the PR, since review changes are
    made there. Removing it is up to the user once the PR is merged, in Air or
    from the main checkout with `git worktree remove <path>` and
    `git branch -D issue-N-<slug>`.
