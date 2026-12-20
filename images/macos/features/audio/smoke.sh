#!/bin/sh
# Runtime smoke test for the `audio` capability pack.
set -eu

test -d /System/Library/Frameworks/CoreAudio.framework
test -d /System/Library/Frameworks/AudioToolbox.framework
test -x /usr/sbin/coreaudiod || test -f /System/Library/LaunchDaemons/com.apple.audio.coreaudiod.plist
echo "audio smoke test PASSED"
