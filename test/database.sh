# Functions shared by bin/start-mssql.sh and bin/start-postgres.sh, which source this file from the repository root.
# Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
# A person running the scripts is asked before anything is replaced. Without a terminal, e.g. in CI, the scripts fail
# instead of asking.

# Asks a yes or no question, and exits unless the answer is yes
confirm() {
  printf '%s [y/N] ' "$1"
  read -r answer
  case "$answer" in
    y | Y | yes) ;;
    *) exit 1 ;;
  esac
}

# The tests log in with the passwords in the checkout, and an agent in a sandbox can change the files the scripts
# apply to the database. Changes to them could give the tests' logins the rights of a superuser again, so they are
# shown before the database is started: uncommitted changes, and committed changes not on origin/main. This is a
# tripwire, not a guarantee, as an agent could change this check too. CI runs the files of the pull request it tests,
# so the check is only done with a terminal.
check_unchanged() {
  [ -t 0 ] || return 0
  changes=$(git status --porcelain -- bin test)
  if git rev-parse --verify --quiet origin/main > /dev/null; then
    changes="$changes$(git diff --name-only origin/main -- bin test)"
  fi
  [ -n "$changes" ] || return 0
  echo "The scripts and files that set up the test databases differ from origin/main:"
  { git status --porcelain -- bin test; git diff --stat origin/main -- bin test 2> /dev/null; } | sed 's/^/  /'
  confirm "Read the changes first (git diff origin/main -- bin test). Start the database with them?"
}

# Removes a container of the name, e.g. a database started earlier, after asking
replace_existing() {
  docker container inspect "$1" > /dev/null 2>&1 || return 0
  if [ ! -t 0 ]; then
    echo "A container named $1 exists. Remove it with: docker rm -f $1" >&2
    exit 1
  fi
  confirm "A container named $1 exists, e.g. a database started earlier. Remove it and start a new one?"
  docker rm -f "$1" > /dev/null
}

# Pulls an image, trying again on failure, as a registry may fail now and then. Takes the arguments of docker pull.
pull() {
  for attempt in 1 2; do
    docker pull -q "$@" > /dev/null && return 0
    echo "Pulling $* failed (attempt $attempt), trying again"
    sleep 5
  done
  docker pull -q "$@" > /dev/null
}

# Prints the time and the step the script takes next, so that a slow start shows which step takes the time
step() {
  echo "$(date -u +%T) $1"
}
