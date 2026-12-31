#!/bin/sh
# Runtime smoke test for the `camera-uvc` capability pack.
set -eu

test -d /System/Library/Frameworks/CoreMediaIO.framework
test -d /System/Library/Frameworks/AVFoundation.framework
test -d /System/Library/DriverExtensions/com.apple.DriverKit-AppleVirtIOUSB.dext
echo "camera-uvc smoke test PASSED"
