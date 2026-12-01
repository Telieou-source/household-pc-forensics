# Write protection on Windows + WSL2 without a hardware write-blocker

The drives were attached through a USB–SATA dock to a Windows 11 PC and passed to WSL2 (Kali). The controls are layered, and **each one is verified, not assumed**:

1. **Windows must not mount anything.** Before connecting the drive (Administrator):
   - `mountvol /N` (sets `NoAutoMount=1` under `HKLM\SYSTEM\CurrentControlSet\Services\mountmgr`);
   - `diskpart` → `automount disable`, `san policy=OfflineAll`.
   - **Verify** the registry value and `diskpart san` output *before every connection*. In this case a later check found `NoAutoMount` absent although it had been recorded as "still in force"; the earlier entry had asserted it without checking.
2. **Disk read-only on the Windows side:** `Set-Disk -Number N -IsReadOnly $true`, then check `Get-Disk` (`IsOffline`, `OfflineReason Policy`, `IsReadOnly`).
   - **Lesson:** `IsReadOnly` was True before `wsl --mount` and found False after `wsl --unmount`, with no re-enumeration in between. Treat the attribute as volatile across WSL attach/detach; re-set and re-check it before every re-attach. Offline + NoAutoMount still prevented Windows writes meanwhile.
3. **Pass the raw disk:** `wsl --mount \\.\PHYSICALDRIVEn --bare` (no filesystem mount).
4. **Linux side:** identify the device by size **and** serial, then `blockdev --setro` on the disk and every partition; check `blockdev --getro` = 1 and `/sys/block/<dev>/ro` = 1 for each. Optionally an ACL granting the analyst read-only access.
5. **Analysis never touches the device again** after imaging: work from `ewfmount` views exposed as read-only loop devices (`losetup -r`), mounting filesystems only with `ro,norecover` (ntfs-3g) when file-level access is needed.

**One lapse happened** (on one drive, before these steps were in force): Windows auto-mounted the volumes read-write for about four minutes. The NTFS journals showed only `$TxfLog` writes and no file changes; it was documented in an acquisition-record addendum rather than hidden. This is the main argument for step 1 being verified, every time.

Undo at the very end (`mountvol /E`, `automount enable`, `san policy=OnlineAll`) — only after all evidence work is finished.
