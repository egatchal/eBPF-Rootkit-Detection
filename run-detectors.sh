#!/usr/bin/env bash
# Entry point kept for compatibility; delegates to isolated-vm/test-suite.sh (all args pass through).
#   ./run-detectors.sh [--vm] [--detector <name>] [--mal <path.o>]...
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/isolated-vm/test-suite.sh" "$@"
