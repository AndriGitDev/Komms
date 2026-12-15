#!/usr/bin/env bash
set -euo pipefail

# macOS 15 hosted agents cannot approve Local Network access interactively:
# https://github.com/actions/runner-images/issues/10924
# Apple TN3179 exempts root. Elevate only the already-built mDNS integration
# executable, not Cargo/build scripts or any other tests. This exercises the
# same real multicast and delivery/DHT assertions, with no tests skipped.
# https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy
if [[ $# -eq 0 ]]; then
    echo "usage: macos-test-runner.sh TEST_EXECUTABLE [ARGS...]" >&2
    exit 2
fi

# Cargo may place integration binaries in deps/ or the package build out/.
# Both paths are present in hosted Rust toolchain layouts.
if [[ $(uname -s) == Darwin && ( $1 =~ /deps/mdns-[[:xdigit:]]+$ || $1 =~ /build/kult-transport/[[:xdigit:]]+/out/mdns-[[:xdigit:]]+$ ) ]]; then
    echo "Running mDNS integration tests with macOS Local Network access" >&2
    # Do not forward the workflow environment (tokens, credentials, etc.).
    # The binary only needs a clean PATH and the test concurrency limit.
    exec sudo -n /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
        RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}" "$@"
fi
exec "$@"
