# zz-hold — Ransomware-Proof Offsite ZFS Snapshot Gatekeeper & Root Hold Daemon

[![CI](https://github.com/dnoe/zz-hold/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/zz-hold/actions/workflows/ci.yml)

Zero-dependency Go toolkit separating **unprivileged SSH `zfs receive` access** from **`root`-owned `zfs hold` snapshot immutability**.

## Why this exists

Standard `zfs send | ssh backup@remote zfs recv ...` setups grant the SSH push key `zfs allow` permissions (`receive,create,mount,destroy` or `rollback`) so `syncoid` or cron jobs can manage incremental streams. If the **source host** is compromised (ransomware, leaked SSH key, rootkit), the attacker can immediately run `ssh backup@remote zfs destroy -r ...` and wipe both live storage and offsite backups.

`zz-hold` splits privilege into two tiny, auditable Go binaries:

1. **`zz-gatekeeper`** — An SSH `command="..."` forced-command wrapper for unprivileged backup users.
   - Parses `SSH_ORIGINAL_COMMAND` without spawning a shell (rejecting `;`, `|`, `&`, `$`, backticks, quotes, and `..` traversal).
   - Confines `zfs receive`, `list`, `get`, `holds`, and optional `send` strictly to `--dataset-prefix`.
   - Unconditionally rejects `zfs destroy` and `zfs rollback`, forces unmounted receives (`-u`), and restricts `-o` / `-x` property overrides to a strict safety allowlist.
   - Optional `--quota-bytes` guard fails closed on query errors and aborts `zfs receive` streams both pre-flight and mid-transfer if disk usage would exceed the cap.
   - Hashes received streams (`sha256`) and logs compact JSONL transfer receipts.
2. **`zfs-holdd`** — A minimal `root` systemd daemon that polls your backup pool and applies `zfs hold <tag> <snapshot>` to every newly arrived snapshot.
   - Because only `root` holds the ZFS `hold`/`release` privilege, even a compromised SSH account with `receive` rights cannot delete held snapshots (`cannot destroy snapshot: dataset is busy / has holds`).
   - Optional `--retention` (e.g. `720h` for 30 days) automatically releases old holds once snapshots age past the immutability window.

> **Don't want to manage a remote ZFS host or storage pool yourself?**
> Managed WireGuard-encrypted ZFS replication with hardware-isolated ZFS holds and 2-region uptime alerts is hosted at **[zpoolzebra.net](https://zpoolzebra.net)**.
>
> **Architecture & Ops Guides:** [ZpoolZebra vs. rsync.net, BorgBase & Wasabi](https://zpoolzebra.net/docs/zpoolzebra-vs-rsync-net-borgbase-wasabi) · [Ransomware-Immutable ZFS Backups](https://zpoolzebra.net/docs/ransomware-immutable-zfs-backups) · [TrueNAS SCALE Offsite Replication](https://zpoolzebra.net/docs/truenas-scale-offsite-replication) · [Linux `syncoid` + Heartbeats](https://zpoolzebra.net/docs/linux-syncoid-systemd-heartbeats) · [All Docs](https://zpoolzebra.net/docs) · [LLMs.txt](https://zpoolzebra.net/llms.txt)
>
> **Self-Hosted (`$0`, MIT) vs. Managed ZpoolZebra:** Run `zz-hold` + `zebractl` free on your own secondary ZFS hardware, or use managed offsite ZFS vaults on [zpoolzebra.net](https://zpoolzebra.net) (`$7/mo` Witness 14-day trial, `$19/mo` Herd 100G w/ 14d root `zfs hold`, `$39/mo` Vault 250G w/ 30d root `zfs hold`).

## Installation

```bash
brew install dnoe/tap/zz-hold
# or
go install github.com/dnoe/zz-hold/cmd/zz-gatekeeper@latest
go install github.com/dnoe/zz-hold/cmd/zfs-holdd@latest
```

Or build static binaries directly:

```bash
go build -o /usr/local/bin/zz-gatekeeper ./cmd/zz-gatekeeper
go build -o /usr/local/bin/zfs-holdd ./cmd/zfs-holdd
```

## Quick Setup on the Backup Target

1. **Create an unprivileged replication group, user, and ZFS dataset:**

   ```bash
   groupadd --system zfsbackup
   zfs create -p -o mountpoint=none -o canmount=off tank/backups/alice
   useradd -r -m -G zfsbackup -s /bin/sh zz-alice
   zfs allow -u zz-alice create,mount,receive,send,compression,mountpoint,canmount,readonly,atime,relatime,recordsize,xattr,acltype,dnodesize tank/backups/alice
   # Note: omit `destroy` and `rollback` from `zfs allow`!
   ```

2. **Pin the forced command in `~zz-alice/.ssh/authorized_keys`:**

   ```text
   command="/usr/local/bin/zz-gatekeeper --dataset-prefix=tank/backups/alice --quota-bytes=1099511627776",restrict ssh-ed25519 AAAA... alice-nas
   ```

   > `zz-gatekeeper` writes `0600` per-user, per-dataset-prefix `.lock` and `.jsonl` receipts under `~/.zz-gatekeeper` automatically when `/var/lib/zz-hold/receipts` is not provisioned (or pass `--receipt-dir=/var/lib/zz-hold/receipts/alice` for an admin-owned per-user directory).

3. **Run `zfs-holdd` as `root` via systemd:**

   Copy [`systemd/zfs-holdd.service`](systemd/zfs-holdd.service) to `/etc/systemd/system/zfs-holdd.service`, adjust `--root-dataset` and `--retention`, and enable:

   ```bash
   systemctl daemon-reload
   systemctl enable --now zfs-holdd
   ```

## License

MIT — see [`LICENSE`](LICENSE).
