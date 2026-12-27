# Runs the commands of the guides. For the scripts beside this folder.
if [[ "${CI:-}" != true && "${1:-}" != --throwaway-machine ]]; then
  echo "This installs services and certificates. Run it only on a machine that you can throw away, with --throwaway-machine." >&2
  exit 2
fi

NAME=pam.example.com.au
URL=https://$NAME
STATE=${SLIPRAIL_E2E_STATE:-} # a file for what the next script needs

say() { printf '\n==> %s\n' "$*"; }
# block <file> <heading> <number>: prints a block of commands of a guide, counted from a heading or another line.
block() {
  awk -v from="$2" -v wanted="$3" '
    index($0, from) == 1 { found = 1 }
    found && $0 == "```" && inside { exit }
    inside { print }
    found && $0 == "```sh" && ++n == wanted { inside = 1 }' "$1"
}
# guide <file> <heading> <number>: runs such a block. GUIDE_CHANGES is a sed script for what only a test needs.
guide() {
  local commands
  commands=$(block "$@" | sed "${GUIDE_CHANGES:-}")
  [[ -n "$commands" ]] || { echo "there is no block $3 after \"$2\" in $1" >&2; exit 1; }
  sed 's/^/    $ /' <<<"$commands"
  bash -euo pipefail -c "$commands"
}
ready() {
  for _ in $(seq 60); do
    if curl -fsS "$URL/readyz" 2>/dev/null; then echo; return; fi
    sleep 0.5
  done
  echo "the server does not answer at $URL" >&2
  return 1
}
