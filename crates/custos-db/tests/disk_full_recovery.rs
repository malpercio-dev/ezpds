//! The pool must recover by itself after SQLite ends a transaction on a full disk.
//!
//! `SQLITE_FULL` on a single-row statement rolls back the whole transaction inside SQLite. sqlx
//! does not learn of it: its `ROLLBACK` then fails and its transaction depth stays at 1 for the
//! life of the connection. From then on `begin()` issues `SAVEPOINT`, and a rollback issues
//! `ROLLBACK TO`, which leaves a transaction open on the one pooled connection. Later writes
//! land in that transaction and are never committed, or fail with `SQLITE_BUSY_SNAPSHOT` once a
//! second writer (Litestream in production) has changed the database.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custos_db::open_pool;
use sqlx::{Connection, SqliteConnection, SqlitePool};

/// A file-backed pool that has just lost a transaction to `SQLITE_FULL` and has space again,
/// plus a second connection to the same file.
async fn pool_after_disk_full() -> (tempfile::TempDir, SqlitePool, SqliteConnection) {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("full.db").display());
    let pool = open_pool(&url).await.unwrap();
    sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        .execute(&pool)
        .await
        .unwrap();
    let other = SqliteConnection::connect(&url).await.unwrap();

    // Fill the disk: cap the file at its current size. The pragma is per connection, and the
    // pool has one.
    let (pages,): (i64,) = sqlx::query_as("PRAGMA page_count")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("PRAGMA max_page_count = {pages}"))
        .execute(&pool)
        .await
        .unwrap();

    let mut tx = pool.begin().await.unwrap();
    let err = sqlx::query("INSERT INTO t (body) VALUES (zeroblob(1000000))")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("13"), "expected SQLITE_FULL: {err}");
    drop(tx);

    // Space comes back.
    sqlx::query("PRAGMA max_page_count = 1073741823")
        .execute(&pool)
        .await
        .unwrap();

    // A later transaction rolls back, as a lost compare-and-swap or a failed write does.
    pool.begin().await.unwrap().rollback().await.unwrap();

    (dir, pool, other)
}

async fn rows(conn: &mut SqliteConnection) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM t")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn write_after_disk_full_is_durable() {
    let (_dir, pool, mut other) = pool_after_disk_full().await;

    sqlx::query("INSERT INTO t (body) VALUES (x'01')")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        rows(&mut other).await,
        1,
        "an acknowledged write must be visible to a second connection"
    );
}

#[tokio::test]
async fn write_after_disk_full_is_not_locked_out_by_a_second_writer() {
    let (_dir, pool, mut other) = pool_after_disk_full().await;

    // A read pins the pooled connection's snapshot, then the second writer moves past it.
    let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM t")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO t (body) VALUES (x'02')")
        .execute(&mut other)
        .await
        .unwrap();

    sqlx::query("INSERT INTO t (body) VALUES (x'03')")
        .execute(&pool)
        .await
        .expect("a write after the disk-full episode must not fail with SQLITE_BUSY_SNAPSHOT");

    assert_eq!(rows(&mut other).await, 2);
}
