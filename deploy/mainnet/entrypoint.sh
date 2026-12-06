#!/bin/sh
# Mainnet node: explorer + public JSON-RPC + bootnode/relay, optionally mining.
# BOLT_BENEFICIARY      mine to this address (empty: follow only)
# BOLT_MINING_THREADS   mining threads (default 2)
# BOLT_RANDOMX_FAST     1 = RandomX fast mode, needs 2 GiB more memory (default 1)
# BOLT_BOOTNODES        extra bootnode multiaddrs, space separated
# BOLT_EXTRA_ARGS       anything else for `boltchain validator`
set -e
set -- --genesis /opt/boltchain/genesis/mainnet.json --datadir /data \
  --mainnet-bootnodes --relay-server --p2p-port 8017 \
  --rpc 0.0.0.0:8545 --gateway 0.0.0.0:8080 --explorer --archive \
  --metrics 0.0.0.0:9017 "$@"
if [ -n "$BOLT_BENEFICIARY" ]; then
  set -- "$@" --mine --beneficiary "$BOLT_BENEFICIARY" --mining-threads "${BOLT_MINING_THREADS:-2}"
  [ "${BOLT_RANDOMX_FAST:-1}" = 1 ] && set -- "$@" --randomx-fast
fi
for b in $BOLT_BOOTNODES; do set -- "$@" --bootnode "$b"; done
# shellcheck disable=SC2086
exec boltchain validator "$@" $BOLT_EXTRA_ARGS
