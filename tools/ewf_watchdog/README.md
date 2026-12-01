# ewf_watchdog
Watches a running `ewfacquire` through `/proc/<pid>/io` read_bytes and exits on END, STALL (no read progress for a set time) or NOSTART, so the caller is notified. Finds the process by exact `/proc/<pid>/comm`, never by command-line match (see the self-matching lesson in `methodology/07-lessons-and-errors.md`).
