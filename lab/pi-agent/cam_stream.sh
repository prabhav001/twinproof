#!/usr/bin/env bash
# Bench webcam on this Pi -> MJPEG over HTTP on port 8781 (http://<pi>:8781/bench.mjpg).
# The UNO Q pulls it for the dashboard's live view and the still attached to a confirmed incident.
# Re-encodes to MJPEG so any UVC webcam works (YUYV or MJPEG); 640x480 at 15 fps is light for a Pi.
# ffmpeg serves one client (the UNO Q) and exits when it disconnects; systemd restarts it in 2 s.
# USB webcams have a /dev/v4l/by-id link; the Pi's own video nodes (codec, ISP, CSI) do not.
DEV=${CAM_DEV:-$(ls /dev/v4l/by-id/*-video-index0 2>/dev/null | head -n1)}
[ -n "$DEV" ] || { echo "no webcam found"; sleep 10; exit 1; }
exec ffmpeg -hide_banner -loglevel error -f v4l2 -video_size 640x480 -framerate 15 -i "$DEV" \
  -c:v mjpeg -q:v 6 -f mpjpeg -listen 1 http://0.0.0.0:8781/bench.mjpg
