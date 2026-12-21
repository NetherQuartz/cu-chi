#!/usr/bin/env bash
# Build the test for the Docker engine, then run in an isolated disposable VPS.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
arch=$(docker version --format '{{.Server.Arch}}')
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$work/deployer.test" ./internal/deployer
if [[ -z ${GUARD_TEST_IMAGE:-} ]]; then
    GUARD_TEST_IMAGE=$(docker build --quiet tests/guard)
fi
docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    -v "$work:/test-bin:ro" -v "$PWD/tests/guard:/fixture:ro" \
    "$GUARD_TEST_IMAGE" bash /fixture/fixture.sh
