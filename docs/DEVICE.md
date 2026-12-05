# testing a real device

The browser page is the only path that reaches a decoder we do not control.
Keep it that way: no profiles, no sideloaded apps, no kernel work. A crashed
tab is the worst outcome, and closing the tab is enough to get back.

## before you start

Take a full backup through USB and keep it until you are done:

    idevicepair validate
    idevicebackup2 backup --full ./iphone-backup

If `usbmuxd` listens on a non-standard socket, point libimobiledevice at it
first. Restore from the same directory when finished:

    idevicebackup2 restore ./iphone-backup

Check the version in Settings → General → About. iOS/iPadOS **27.2** is
vulnerable; **27.2.1** contains the fix (Apple advisory 149715). Nothing in
this repository changes the installed OS.

## running a probe

Start the server on an address the device can reach:

    ./brscan serve --lan --port 8088 --workers 2

`--lan` binds `0.0.0.0` and the startup log prints the interface addresses to
open. On the device open `http://<host-ip>:8088/` in Safari and tap **Run
probe**. The page reads at most 6 KB of decoded output, cancels the stream and
reports the length back to the server. Watch it live:

    tail -f brscan.log
    curl -s http://<host-ip>:8088/stats
    curl -s http://<host-ip>:8088/healthz

Expected lines:

    192.168.1.2 PROBE hold=40 tail=20
    192.168.1.2 VERDICT len=10495 ua="..." v="..." t=830ms err=0

`len` above 5200 means the decoder kept writing past the patched stopping
point. Around 5098 with a clean end means the block switch was rejected.

## timing matrix

The page forwards query parameters to `/oob`, so no rebuild is needed between
runs. Open these URLs one by one and tap the button each time:

    http://<host-ip>:8088/?hold=40&tail=20
    http://<host-ip>:8088/?hold=0&tail=0
    http://<host-ip>:8088/?hold=40&tail=5
    http://<host-ip>:8088/?hold=40&tail=50

`hold` delays stage1 → stage2, `tail` delays each 16-byte stage2 chunk, both
in milliseconds, 0–500. The original framing is 40/20. Dropping `tail` to 5
usually merges the chunks again and the trigger disappears; raising it to 50
keeps the gap but slows the page. A variant is written into the log line, so
results can be compared after the fact.

## full stream

The default page stops after 6 KB. Open `http://<host-ip>:8088/?full=1` to read
to the end instead, with a 12 MB cap. On the vulnerable CFNetwork path the
default `leak` payload can return 8,391,286 bytes with a normal end; that is an
out-of-bounds read. A tab that reloads by itself is the crash variant instead.
No memory contents are reported — only the length goes into the log.

For a crash trail, run `idevicesyslog` while tapping and look for
`WebKit.Networking`, `CFNetwork` or a `Brotli` frame. A tab that reloads by
itself is a crash, not a verdict; count it separately.

## observed on iOS 27.2 (24B119)

All four timings reported `len` above the 5200 threshold (10495 or 1053674):
the decoder accepted the block switch. The number is not fixed — it depends on
how much of the 1 MiB stage1 chunk was buffered before the cancel. Compare
against the threshold, not against a recorded length.

With `?full=1` the same device returned `len=8391286` twice, `err=0`, in about
1.1–1.3 s. That matches the published out-of-bounds read body length; the tab
stayed alive. Only the length was reported, no memory contents.

## negative control

Repeat the probe on a device already updated to 27.2.1 (or 26.7.3 / 15.8.3 on
the corresponding track). The page should say `patched`, and the server log
should show `len` near 5098, never above 5200. A local patched decoder gives
the same answer without a second device:

    BROTLI_SRC=/path/to/brotli sh tests/check.sh
    decoded 5098, brotli code -17 (_ERROR_FORMAT_BLOCK_SWITCH)
    => patched, block switch rejected

The iOS 27.2 run above is the positive control; this one rules out a page that
calls every visitor vulnerable. Neither needs a restore.

## after the test

Close the Safari tab. If the device becomes unresponsive, force restart it:
press volume up, volume down, then hold the side button until the Apple logo.
The backup is only needed if something was installed or modified, which this
procedure never does. Update to 27.2.1 to remove the bug.

Русская версия: [DEVICE.ru.md](DEVICE.ru.md).
