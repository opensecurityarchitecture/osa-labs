#!/bin/sh
# One of the three that hold the lease. Two of them have to agree before anybody gets it. Only the databases have a certificate that etcd accepts.
set -eu
at=https://lease-$NAME.osa.test
exec etcd --name "$NAME" --data-dir /data/etcd --log-level warn --listen-client-urls https://0.0.0.0:2379 --advertise-client-urls "$at:2379" \
  --listen-peer-urls https://0.0.0.0:2380 --initial-advertise-peer-urls "$at:2380" --initial-cluster-token bookings --auto-compaction-retention 1 \
  --initial-cluster north=https://lease-north.osa.test:2380,south=https://lease-south.osa.test:2380,third=https://lease-third.osa.test:2380 \
  --cert-file /keys/lease.pem --key-file /keys/lease-key.pem --client-cert-auth --trusted-ca-file /keys/lease-ca.pem \
  --peer-cert-file /keys/lease.pem --peer-key-file /keys/lease-key.pem --peer-client-cert-auth --peer-trusted-ca-file /keys/lease-ca.pem --tls-min-version TLS1.2
