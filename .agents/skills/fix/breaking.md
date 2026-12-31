# Labelling a breaking change

Read this before opening the pull request in a repository that publishes a library,
one with `.github/workflows/maven-deploy.yml`. The workflow that releases the library
chooses the version by the label `breaking`, and copies the section `## How to adapt`
into the issues it opens in the repositories that use the library, since it can't
judge the change itself.

The change is breaking if a repository that uses the library has to change to take
the release that brings it: if a public type, method, module or artifact is renamed,
changed or removed, a type is sealed or made final, a pom stops managing a version or
a plugin that the repositories that use it may rely on, a default or a behaviour that
callers rely on changed, or a convention that another repository relies on changed,
where the repository documents such conventions, as `backend`'s `docs/deployment.md`
does.

If it is breaking:

- Add `--label breaking` to `gh pr create`, and `!` after the type or scope of the
  title, as in `feat(api)!: ...`.
- Add a section `## How to adapt` to the description, saying concretely what a
  repository that uses the library has to change: the code, configuration or
  documentation, with the old and the new names.

If it isn't, and that isn't obvious, say in the description why.

If `gh pr create` fails because the repository has no label `breaking`, it hasn't been
set up with `bin/set-up-repository.sh` of `agents`: open the pull request without the
label, and tell the user, who asks an owner of the organization to set the repository
up and then adds the label. Working from a fork, see `fork.md`. A reviewer can still
add or remove the label before merging: the label at merge time is what counts.
