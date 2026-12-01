#!/bin/bash
# memwatch: alert-only memory watch for parallel scan workers reading through an ewfmount (FUSE) view.
# Sends no signals to any process. Exits when no worker PID is alive, or on the first alert.
# usage: memwatch.sh <log_file> <pid_file> [pid_file ...]
#   Logs ewfmount RSS, swap used and available memory every INTERVAL s (default 300).
#   Alert thresholds: SWAP_MAX_MIB (default 3072), AVAIL_MIN_MIB (default 1500).
L=${1:?log file}; shift; [ $# -ge 1 ] || { echo "usage: $0 <log> <pidfile>..."; exit 2; }
INTERVAL=${INTERVAL:-300}; SWAP_MAX_MIB=${SWAP_MAX_MIB:-3072}; AVAIL_MIN_MIB=${AVAIL_MIN_MIB:-1500}
alive() { for f in "$@"; do kill -0 "$(cat "$f")" 2>/dev/null && return 0; done; return 1; }
sleep 20
while alive "$@"; do
  r=$(ps -o rss= -C ewfmount | awk '{s+=$1}END{print s+0}'); sw=$(free -m | awk '/Swap/{print $3}'); av=$(free -m | awk '/Mem/{print $7}')
  echo "$(date '+%F %T %Z') ewfmount_rss_MiB=$((r/1024)) swap_used_MiB=$sw mem_avail_MiB=$av" >> "$L"
  if [ "$sw" -gt "$SWAP_MAX_MIB" ] || [ "$av" -lt "$AVAIL_MIN_MIB" ]; then echo "ALERT memory: swap=$sw avail=$av" | tee -a "$L"; exit 0; fi
  sleep "$INTERVAL"
done
echo "DONE memwatch $(date '+%F %T %Z')" | tee -a "$L"
