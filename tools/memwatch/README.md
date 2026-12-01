# memwatch
`memwatch.sh <log_file> <pid_file> [pid_file ...]`: alert-only memory watch while parallel workers read through an `ewfmount` FUSE view (ewfmount's cache can grow under several readers). Logs ewfmount RSS, swap and available memory every `INTERVAL` s; alerts and exits when `SWAP_MAX_MIB` or `AVAIL_MIN_MIB` is crossed. It never signals any process.
