#!/usr/bin/env bash
# An attacker inside the orders service uses its account to ask for the secrets of the records team.
token=$(kubectl -n team-shop create token orders --duration 10m)
server=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.server}')
curl -sk -o /dev/null -w 'the cluster answers %{http_code}\n' -H "Authorization: Bearer $token" "$server/api/v1/namespaces/team-records/secrets"
