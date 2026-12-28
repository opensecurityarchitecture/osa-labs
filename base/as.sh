#!/usr/bin/env bash
# Signs in as one of the lab's people. With a command it runs kubectl as that person, and without one it opens a shell.
LAB=$1 WHO=${2:-}; shift 2 2>/dev/null
if [ "$WHO" = lea ] && [ -f "$LAB/customer.sh" ]; then exec bash "$LAB/customer.sh" "$@"; fi
[ -n "$WHO" ] && [ -f "$LAB_HOME/people/$WHO.kubeconfig" ] || { echo "Say who: $(cd "$LAB_HOME/people" 2>/dev/null && ls ./*.kubeconfig | sed 's#./##; s#.kubeconfig##' | tr '\n' ' ')lea" >&2; exit 1; }
export KUBECONFIG=$LAB_HOME/people/$WHO.kubeconfig
[ $# -eq 0 ] || exec kubectl "$@"
echo "You are $WHO. Try: kubectl get pods. Leave with: exit"
exec bash --rcfile <(echo "PS1='$WHO@lab \\$ '") -i
