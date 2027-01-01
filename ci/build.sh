#!/bin/bash
# Rebuilds the compiler after a source change
uv run cmake --build build -- -j "$(nproc)" > /tmp/build.log 2>&1 && sudo -E env PATH="$PATH" uv run cmake --install build >> /tmp/build.log 2>&1 || { tail -30 /tmp/build.log; exit 1; }
