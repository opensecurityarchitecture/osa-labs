#!/usr/bin/env bash
# What happens outside, in a made-up world: the feed publishes its advisory.
set -euo pipefail
case ${1:-} in
  publish) rm -f "$LAB_HOME/sp-058/news/advisories.json"; echo "the feed names greeting 1.4.0" ;;
  *) echo "event.sh publish" >&2; exit 2 ;;
esac
