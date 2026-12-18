#!/bin/sh
# FakeDevice Extractor launcher for macOS (Intel + Apple Silicon) / Linux.
cd "$(dirname "$0")" || exit 1
exec python3 fakedevice_extractor.py "$@"
