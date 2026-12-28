#!/usr/bin/env bash
# What a customer does: opens the shop's page through the entrance.
ip=$(kubectl get node osa-worker -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
port=$(kubectl -n ingress get svc entrance-istio -o jsonpath='{.spec.ports[?(@.port==443)].nodePort}')
curl -sS -m 8 --resolve "shop.lab.test:$port:$ip" --cacert "$LAB_HOME/keys/entrance.crt" "https://shop.lab.test:$port/"; echo
