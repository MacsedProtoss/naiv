#!/bin/sh
# Run inside the guest. Input permission remains an interactive GUI check.
set -eu
test -d /System/Library/Audio/Plug-Ins/HAL/AppleVirtIOSound.driver
test -d /System/Library/Components/CoreAudio.component
test -x /usr/sbin/coreaudiod
launchctl print system/com.apple.audio.coreaudiod >/dev/null
case ${NAI_AUDIO_MODE:-output} in
    input|output) streams=1 ;;
    duplex) streams=2 ;;
    *) echo "expected input, output or duplex" >&2; exit 1 ;;
esac
info=$(/usr/sbin/ioreg -r -c AppleVirtIOSound -l)
for key in Jack Stream ChannelMap; do
    echo "$info" | grep -q "\"AVIOSound${key}CountKey\" = $streams"
done
if [ "${NAI_AUDIO_MODE:-output}" != input ]; then
    # 100 ms of 8 kHz mono S16 silence exercises the default output without a beep.
    wav=$(mktemp /tmp/nai-audio.XXXXXX)
    trap 'rm -f "$wav"' EXIT
    {
        printf 'RIFF\144\006\000\000WAVEfmt \020\000\000\000\001\000\001\000'
        printf '\100\037\000\000\200\076\000\000\002\000\020\000data\100\006\000\000'
        dd if=/dev/zero bs=1600 count=1 2>/dev/null
    } >"$wav"
    /usr/bin/afplay "$wav"
fi
echo "audio smoke test PASSED"
