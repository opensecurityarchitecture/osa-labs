#!/bin/sh
# Makes the maker's packages with Alpine's own tool, each signed with the maker's key. It runs once, in a container without a network. /keys has the keys, and /out gets the packages.
set -eu
make() {   # version, has the flaw, is well, whose key
  mkdir -p "/tmp/$1/usr/share/lab"; sed "s/@VERSION@/$1/; s/@FLAWED@/$2/; s/@WELL@/$3/" /maker/greeting.py > "/tmp/$1/usr/share/lab/greeting.py"
  apk mkpkg --info name:lab-greeting --info "version:$1-r0" --info arch:noarch --info "description:A made-up program for a lab" --info license:MIT --files "/tmp/$1" --sign-key "/keys/$4.key" --output "/out/lab-greeting-$1.apk"
}
make 1.4.0 True True maker; make 1.5.0 False True maker; make 1.5.1 False False maker
make 1.6.0 False True stranger   # signed with somebody else's key
