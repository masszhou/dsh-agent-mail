#!/bin/bash
# Fixture-only entry point. Live model tests have no path through this script.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
image=""
native=0
while (($#)); do
    case "$1" in
      --image)
        [[ -n "${2-}" && "$2" != -* && "$2" =~ ^[[:alnum:]_./:@-]+$ ]] ||
            { echo 'Pass a trusted local image name or digest.' >&2; exit 2; }
        image="$2"
        shift 2 ;;
      --mac-native) native=1; shift ;;
      *) echo 'Usage: test/verify.sh [--mac-native] [--image LOCAL_DSH_IMAGE]' >&2; exit 2 ;;
    esac
done
if [[ "$native" = 1 && "$(uname -s)" != Darwin ]]; then
    echo '--mac-native requires macOS and a graphical login.' >&2
    exit 2
fi
unset AM_LIVE_CODEX AM_REPLAY AM_REPLAY_API AM_BLIND_INPUT AM_CRASH_FIXTURE
export CARGO_NET_OFFLINE=true
for script in test/*.mjs test/*.cjs; do node --check "$script"; done
node --test test/*.test.mjs
cargo test --offline --locked --all-targets
# Re-enter each crash boundary under a binding execution limit.
AM_CRASH_ROUNDS=12 AM_CRASH_LIMIT=4 cargo test --offline --locked --test runners \
    reliability::crash_matrix_and_durable_dispatch_limit -- --exact
if [[ "$native" = 1 ]]; then
    cargo test --offline --locked --test runners \
      reliability::actual_offline_text_cli_honors_capacity_and_resumes_after_limit_change -- --ignored --exact
    cargo test --offline --locked --test runners \
      export::real_gate_after_pause_and_independent_local_promotion -- --ignored --exact
    workspace="$(mktemp -d "${TMPDIR:-/tmp}/agent-mail-swift.XXXXXXXX")"
    trap 'rm -rf -- "$workspace"' EXIT
    xcrun swiftc -swift-version 5 -target "$(uname -m)-apple-macosx14.0" \
      -module-cache-path "$workspace/cache" -parse-as-library \
      macos/{Model,Views,Review,Grants,Codex}.swift test/window_review.swift -o "$workspace/window-review"
    AGENT_MAIL_WINDOW_TEST="$workspace/window-review" cargo test --offline --locked --lib \
      desktop::tests::swift_approval_and_denial_round_trip -- --ignored --exact
fi
if [[ -n "$image" ]]; then
    export AM_TEST_IMAGE="$image"
    cargo test --offline --locked --test runners cells:: -- --ignored --test-threads=1
    for case_name in pause_native_restore_roadmap_hot_reload_and_gate flow_linux_check_host_gate_and_local_promotion; do
        cargo test --offline --locked --test runners "export::$case_name" -- --ignored --exact
    done
    if [[ -n "${AM_LINUX_PEER:-}" ]]; then
        cargo test --offline --locked --example mailbox_peer \
            interoperability::disconnected_linux_rust_and_node_on_read_only_mount -- --ignored --exact
    else
        echo 'Skipped Linux Rust executable. Set AM_LINUX_PEER to a matching mailbox_peer build to include it.'
    fi
fi
echo 'Selected offline fixtures passed.'
