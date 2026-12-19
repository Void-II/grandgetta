# Auto-backup

Grandgetta can create an **encrypted backup automatically** while the panel is running.

## Turn it on

1. In the panel, open **Settings** and enable **Auto-backup** (`auto_backup`, on by default).
2. Set the backup passphrase on the server only — never in chat or in the panel:

```bash
export GAK_BACKUP_PASSPHRASE='choose-a-strong-passphrase'
```

Without this passphrase no auto-backup is created. There is **no plaintext fallback**.

## Schedule and retention

| Setting | Env | Default |
|---|---|---|
| Auto-backup on/off | `GAK_AUTO_BACKUP` | on |
| Interval (hours, 1–8760) | `GAK_AUTO_BACKUP_INTERVAL_HOURS` | 24 |
| Keep newest N backups (1–365) | `GAK_AUTO_BACKUP_KEEP` | 30 |
| Retention (days, 1–3650) | `GAK_AUTO_BACKUP_RETENTION_DAYS` | 30 (one month) |
| Compression | `GAK_AUTO_BACKUP_COMPRESSION` | `auto` (zstd, then xz, then gzip) |
| Max defer while busy (hours, 0–168) | `GAK_AUTO_BACKUP_MAX_DELAY_HOURS` | 6 |
| Idle load threshold (per core) | `GAK_AUTO_BACKUP_IDLE_LOAD` | 1.0 |
| Backup directory | `GAK_AUTO_BACKUP_DIR` | `gak-backups/` beside the panel files |

The scheduler checks every minute and reads the live settings, so toggling auto-backup in the UI applies without a restart. A backup is due when no encrypted backup exists yet or the newest one is older than the interval. Each new archive is verified before older ones are pruned, so retention never deletes the last healthy backup in favour of a corrupt new one. Backups are **strongly compressed first (default auto: zstd -19, else xz -9e, else gzip -9, at idle CPU priority; caches/logs/temp files are excluded), then encrypted** — ciphertext does not compress, so order matters. The daily schedule is idle-aware: a due backup defers while the server is busy (1-minute load per core above the threshold) and runs at a quiet moment, but never later than interval + max delay. Retention keeps **one month (30 days), at most 30 backups** by default; all of it is configurable in the panel and via env. Archives are AES-256 encrypted with an encrypt-then-MAC tag, mode `0600`, in a `0700` directory.

Included: panel users and settings, plus the standard server paths (`/etc/x-ui`, `/etc/gak-panel`, `/etc/tor/torrc`, `/etc/haproxy`, `~/.gak-panel`) when present.

Copy backups **off the server** regularly — a free server can disappear without warning, and a backup that only lives on it disappears too.

## Manual backup, verify, restore

```bash
grandgetta backup create --encrypt --keep 30 --retention-days 30 --compression auto
grandgetta backup list
grandgetta backup verify ~/gak-backups/gak-backup-....tar.gz.enc
grandgetta backup restore ~/gak-backups/gak-backup-....tar.gz.enc --dry-run
grandgetta backup restore ~/gak-backups/gak-backup-....tar.gz.enc --yes
```

Restore verifies the archive first, shows the plan, takes a pre-restore safety snapshot, and rolls back touched files if applying fails.

## Restore test

`tests/auto-backup.sh` proves the full loop: scheduled encrypted backup creation, retention pruning, verification, restore into a clean prefix, and byte-for-byte comparison of the restored files.

## Destinations: local, Google Drive, S3, WebDAV

The archive is encrypted and verified locally first; only the `.enc` file is ever uploaded. Connect **your own** account — credentials stay in server environment variables, never in panel settings.

| Destination | Setting | Server env secrets |
|---|---|---|
| Local (default) | `GAK_AUTO_BACKUP_DESTINATION=local` | — |
| Google Drive | `GAK_AUTO_BACKUP_DESTINATION=drive`, optional `GAK_AUTO_BACKUP_DRIVE_FOLDER_ID` | `GAK_DRIVE_CLIENT_ID`, `GAK_DRIVE_CLIENT_SECRET`, `GAK_DRIVE_REFRESH_TOKEN` |
| S3 / S3-compatible | `GAK_AUTO_BACKUP_DESTINATION=s3`, `GAK_AUTO_BACKUP_S3_ENDPOINT` (https), `GAK_AUTO_BACKUP_S3_BUCKET`, optional region/prefix | `GAK_S3_ACCESS_KEY`, `GAK_S3_SECRET_KEY` |
| WebDAV | `GAK_AUTO_BACKUP_DESTINATION=webdav`, `GAK_AUTO_BACKUP_WEBDAV_URL` (https), `GAK_AUTO_BACKUP_WEBDAV_USER` | `GAK_WEBDAV_PASSWORD` |

For Google Drive, create an OAuth client in your own Google Cloud project, authorize the `drive.file` scope once, and put the resulting refresh token in the server env. If an upload fails, the encrypted backup stays local and the upload is retried on the next scheduler pass.
