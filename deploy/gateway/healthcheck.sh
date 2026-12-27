#!/bin/sh
set -eu
[ -f /run/cuchi-gateway-ready ] || { echo CUCHI_ERROR_runtime_start_failed; exit 1; }
# Check actual uplink DNS and HTTPS; binding the uplink source selects the
# tunnel-only policy table. Failure marks unhealthy and never enables WAN.
address=$(cat /run/uplink-address)
address=${address%/*}
. /usr/local/lib/cuchi-uplink-check.sh
if ! uplink_dns "$address"; then
 echo CUCHI_ERROR_gateway_dns_failed; exit 1
fi
if ! uplink_https "$address" direct; then
 echo CUCHI_ERROR_gateway_https_failed; exit 1
fi
