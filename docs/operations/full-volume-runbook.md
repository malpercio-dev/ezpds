# Full data volume runbook

Last verified: 2026-12-23

What to do when the PDS data volume (`/data`) has no space left. The fix is to make the
volume bigger. Deleting database files to make room loses data.

For sizing, the low-space warning, and the commands that grow a Railway volume, see
[deploy.md → Volume size](../deploy.md#volume-size).

## Why it cannot free itself

Three things on the volume grow together during a burst of writes: the database, SQLite's
write-ahead log (`relay.db-wal`), and Litestream's shadow copy of that log
(`.relay.db-litestream/`). Litestream copies the log before it lets SQLite fold the log back
into the database. On a full volume that copy fails, so the log can't be folded in, so no
space comes back. Uploads to the backup bucket stall for as long as this lasts.

**The volume may therefore hold the only copy of recent writes.** The backup is behind by
however long the volume has been full.

## Never delete these

| Path under `/data` | What deleting it does |
| --- | --- |
| `relay.db` | Deletes the database. The next boot restores the backup, which is missing everything since uploads stalled. |
| `relay.db-wal` | Loses every write not yet folded into `relay.db`. The database still opens and still passes `PRAGMA integrity_check`, so nothing tells you the writes are gone. |
| `relay.db-shm` | Can corrupt the database if anything has it open. It is a few dozen KiB, so it frees nothing useful. |
| `.relay.db-litestream/` | Discards log segments that never reached the bucket and makes Litestream upload a full new snapshot. |
| `blobs/` | Deletes users' media. The blob mirror may not have copied the newest files yet. |

Don't run `VACUUM` either. It needs free space of its own, up to twice the size of the database.

## 1. Confirm the volume is full

Any one of these is enough:

- `GET /v1/admin/health` reports `dataVolume.freeBytes` at or near 0.
- The PDS logs `database or disk is full`.
- Litestream logs `sync error` ending in `no space left on device`, about once a second.

Then see what is using the space. These commands only read:

```sh
railway ssh                       # or a shell in the container on your own host
df -h /data
du -ah /data | sort -h | tail -20
```

Note the sizes. Don't restart the service to clear the error: a restart frees nothing.

## 2. Make room

**On Railway, grow the volume** with the steps in
[deploy.md → Volume size](../deploy.md#volume-size). Railway resizes a completely full
volume offline and restarts the service, so expect a short outage. A volume can't be shrunk
later, but Railway bills for the space used and not for the size you set.

**On your own host, grow the filesystem** behind the `/data` mount. The PDS and Litestream
can keep running.

**If the filesystem can't grow, move the data to a bigger disk.** Stop the container first,
so that the files are copied as one consistent set:

```sh
docker stop <container>
cp -a /old/data/. /new/data/      # -a keeps ownership and copies the hidden Litestream directory
diff -r /old/data /new/data       # prints nothing when the copy is complete
```

Start the container with `/new/data` mounted at `/data`. Keep the old directory until step 3
passes.

**Files that aren't part of the PDS**, such as a database copy left over from an earlier
investigation, can go if you know what they are. Copy them off the volume before you delete
them.

## 3. Check that it recovered

Litestream retries by itself once there is space, and needs no restart.

1. `dataVolume.freeBytes` in `GET /v1/admin/health` is well above 0.
2. The Litestream `sync error` lines have stopped.
3. Sign in to an account, or make a post. Both write to the database.
4. The backup has caught up. In the container, the newest generation's `end` time should be
   within a few minutes of now:

   ```sh
   litestream generations -config /etc/litestream.yml /data/relay.db
   ```

5. For a full check, restore a copy and query it:
   [debug kit → Runbook 1](debug-kit.md#runbook-1--litestream-restore-and-inspect).

`relay.db-wal` does not get smaller. SQLite reuses the file at the largest size it has
reached, so a high `sqlite_wal_bytes` after recovery is normal.

## If a file from the table is already gone

**Don't stop or restart the service.** While the PDS or Litestream still has the deleted file
open, its contents exist and can be copied out:

```sh
find /proc/[0-9]*/fd -lname '/data/relay.db*(deleted)' -exec ls -l {} + 2>/dev/null
```

Copy each file listed, such as `/proc/<pid>/fd/<n>`, off the volume under its original name,
next to a copy of the other `relay.db*` files. Then open that copy with `sqlite3` and check
that recent rows are there.

If nothing is listed, the contents are gone. Restore the backup to a scratch path with
[debug kit → Runbook 1](debug-kit.md#runbook-1--litestream-restore-and-inspect) and compare
it with what is left on the volume before choosing which one to run.

## How much room to leave

`max-checkpoint-page-count` in [`litestream.yml`](../../litestream.yml) limits how large the
log grows before Litestream forces it back into the database. It is checked once a second, so
a fast import overshoots it, and one very large transaction ignores it. In a local test
writing 20 MB/s, the log and its shadow copy together peaked at 86 MiB, down from 149 MiB
with Litestream's default. Leave several times that free on top of the database and blobs.
