# Lessons and errors log

Every error below happened, was recorded in the append-only notes, and was corrected in a later entry — never by editing the original.

| Error | Effect | Rule adopted |
|---|---|---|
| Waited with `until ! pgrep -f name` | The loop matched its own command line and never ended (~12 h lost) | Wait on a recorded PID, a DONE marker file, or run the job as the background task itself; find processes by exact `/proc/<pid>/comm` |
| `rm -f $SC/*.exe` with an unchecked variable | Would have deleted from `/` if `SC` were empty | `rm -f -- "${SC:?}"/*.exe && rmdir -- "${SC:?}"`; confirm hashes and logs before deleting |
| Hashed an empty stream | `e3b0c442…b855` (SHA-256 of nothing) recorded as a file hash after a wrong inode lookup | Treat that hash as an error signal; check sizes before hashing |
| `dd skip=N iflag=skip_bytes` with a block count | Files cut from the wrong offsets | Prefer Python `pread` with explicit byte offsets; validate magic bytes of every output |
| "Still in force" asserted, not checked | A protection (NoAutoMount) was actually absent before the next drive | Verify every protection at the time it matters |
| Disk `IsReadOnly` assumed persistent | Found False after a WSL detach | Re-set and re-check before each attach |
| A combined date range read as per-host | A machine name was placed years too early | Quote ranges with their scope; re-derive per item before relying on it |
| Counted table rows, not items | A limit-notice count was wrong (two rows held two files each) | Reconcile counts against the tool's own totals |
| Verified a manifest from the wrong folder | False "missing file" results | Always run `sha256sum -c` from the manifest's own base folder |
| An empty registry key read as an install | Wrong reasoning chain (later withdrawn) | Check for values and the program's own files |
| Times written from memory | Small but real discrepancies | Stamp every entry from `date`; never type a time |
| Scratch area declared clean without listing it | It still held evidence-derived copies | List and classify before claiming anything is gone |
| Test images cut from evidence | Test data became case data to track and delete | Build test fixtures synthetically |
