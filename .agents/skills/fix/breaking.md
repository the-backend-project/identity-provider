# Marking a breaking change

Read this before opening the pull request in a repository that publishes a library,
one with `.github/workflows/maven-deploy.yml`. The workflow that releases the library
chooses the version by whether a commit since the last release marks a breaking
change, with `!` after the type or scope of its title, and quotes the section
`## How to adapt` of its body in the pull requests it opens in the repositories that
use the library, since it can't judge the change itself. The pull request is
squash-merged with its title and description as the commit's title and body, so the
title and the description at merge time are what count.

The change is breaking if a repository that uses the library has to change to take
the release that brings it: if a public type, method, module or artifact is renamed,
changed or removed, a type is sealed or made final, a pom stops managing a version or
a plugin that the repositories that use it may rely on, a default or a behaviour that
callers rely on changed, or a convention that another repository relies on changed,
where the repository documents such conventions, as `backend`'s `docs/deployment.md`
does.

If it is breaking:

- Put `!` after the type or scope of the title, as in `feat(api)!: ...`.
- Add a section `## How to adapt` to the description, after its text and before
  `## Review`, saying concretely what a repository that uses the library has to
  change: the code, configuration or documentation, with the old and the new names.

If it isn't, and that isn't obvious, say why under `## Review`. A reviewer can still
change the title and the description before merging, but not after: a commit on
`main` stays as it is.
