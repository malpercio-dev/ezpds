-- V089: per-account blob takedown.
--
-- One row per (account, blob) the operator has taken down; no row means not taken down.
--
-- Its own table rather than a column on `blobs` or `blob_owners` (V039), because neither row
-- has the right scope or lifetime. One `blobs` row is shared by every account that uploaded
-- the same bytes, and blob GC deletes a `blob_owners` row once its account stops referencing
-- the blob. A flag there would vanish with the row, and re-uploading the same bytes or
-- re-referencing the CID would put the blob back online.
--
-- So `cid` deliberately has no foreign key to `blobs`: the takedown outlives the bytes. The
-- account foreign key makes it end with the account, like `accounts.taken_down_at`.
CREATE TABLE blob_takedowns (
    account_did   TEXT NOT NULL REFERENCES accounts (did),
    cid           TEXT NOT NULL,
    taken_down_at TEXT NOT NULL,
    PRIMARY KEY (account_did, cid)
) WITHOUT ROWID;
