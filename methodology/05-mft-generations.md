# Resolving paths across MFT generations

A disk that held a factory image, an install, a non-format reinstall and a later reformat carries several generations of `$MFT` records. Record numbers **and** sequence numbers repeat across generations and across physical copies, so a naive (record, sequence) join mixes them.

- Carve every 1024-aligned FILE record (`tools/mftscan`) with record number, sequence, parent (record, sequence), names, timestamps, size.
- Resolve paths (`tools/mftpaths`) by walking parents, choosing at each step the parent copy **physically nearest** to the child (a parent normally lives in the same MFT segment). Report the largest child→parent distance per path: a large gap means the walk crossed copies and the path is less certain.
- Cross-check generation membership with timestamps (a record's SI times must fit its generation's install window) and with known anchor files.
- "Who owned this cluster?": map disk offsets back to carved records whose `$DATA` runs cover them (`tools/runowner`).
- Read empty registry keys carefully: an uninstall key with no values is a stub (e.g. left by a bundled-offer installer), not evidence that the program was installed. Check the program's own files and per-user install paths before concluding.
