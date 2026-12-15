#!/bin/sh
# ./run.sh starts the app; add test, demos or seed to run the tests, run the demos in Chrome, or reset the data
cd "$(dirname "$0")" || exit 1
NODE=node
for n in .node/bin/node /usr/lib/chatgpt/resources/node; do [ -x "$n" ] && NODE=$n && break; done
command -v "$NODE" >/dev/null || { echo "Install Node.js 24 or newer first: https://nodejs.org"; exit 1; }
export NODE_OPTIONS=--disable-warning=ExperimentalWarning
case "$1" in
  test) exec "$NODE" --test tests/*.test.ts ;;
  demos) exec "$NODE" tests/demos.ts "$2" ;;
  seed) exec "$NODE" src/lib/seed.ts --reset ;;
  *) DEMO_CONTROLS=${DEMO_CONTROLS:-1} exec "$NODE" src/server.ts ;;
esac
