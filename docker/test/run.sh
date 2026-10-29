#!/usr/bin/env bash
# Run the Docker lab's tests: test/run.sh [classic|spa|all] [--twice]
# Prints PASS <case> or FAIL <case> per case and exits 0 only if all pass.
# --twice runs the suite, takes the stack down (keeping its volumes, so the
# keys survive), and runs the suite again: the rerun check.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.." || exit 2   # the lab directory, where compose.yaml lives

# shellcheck source=cases.sh
source "$here/cases.sh"

suite=all; twice=no
for arg in "$@"; do
  case "$arg" in
    --twice) twice=yes ;;
    classic|spa|all) suite=$arg ;;
    *) echo "usage: $0 [classic|spa|all] [--twice]" >&2; exit 2 ;;
  esac
done
case "$suite" in
  classic|spa) modes=("$suite") ;;
  all) modes=(classic spa) ;;
esac

# Put the lab back to "nobody has knocked" before each case: no KNOCK rules,
# no half-finished knock sequences inside the daemon, a fresh capture file.
reset_state() {
  docker compose exec -T server iptables -F KNOCK &&
    docker compose exec -T server restart-daemon &&
    docker compose exec -T tap restart-capture
}

failures=0
log=$(mktemp)
trap 'rm -f "$log"' EXIT

run_suite() {
  for mode in "${modes[@]}"; do
    var="$(echo "$mode" | tr '[:lower:]' '[:upper:]')_CASES[@]"
    cases=("${!var-}")
    if [ -z "${cases[*]}" ]; then
      [ "$suite" = all ] && continue   # mode not implemented yet
      echo "no cases defined for mode $mode" >&2; exit 2
    fi

    echo "== $mode: starting the lab"
    if ! MODE=$mode docker compose up -d --build --wait >"$log" 2>&1; then
      sed 's/^/    /' "$log"
      for c in "${cases[@]}"; do echo "FAIL $c"; failures=$((failures + 1)); done
      continue
    fi

    for c in "${cases[@]}"; do
      if reset_state >"$log" 2>&1; then
        ( set -e; "$c" ) >>"$log" 2>&1
        rc=$?
      else
        echo "(reset failed)" >>"$log"; rc=1
      fi
      if [ "$rc" -eq 0 ]; then
        echo "PASS $c"
      else
        echo "FAIL $c"
        sed 's/^/    /' "$log"
        failures=$((failures + 1))
      fi
    done
  done
}

run_suite
if [ "$twice" = yes ]; then
  echo "== taking the stack down (keeping volumes), then running again"
  docker compose down >/dev/null 2>&1
  run_suite
fi

[ "$failures" -eq 0 ]
