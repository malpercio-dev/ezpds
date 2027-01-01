//! Fakes for every [`Platform`] adapter, and [`core`]/[`core_with_fakes`], which build a
//! [`Core`] over them. A test injects its own `Core`; nothing is installed process-wide, so
//! tests never share state.
//!
//! Compiled for this crate's tests and, through the `test-support` feature, for a dependent's
//! `[dev-dependencies]`. The feature refuses to compile without `debug_assertions`: an
//! in-memory key store in a release build would lose every key on exit.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use crate::backup_store::{BackupFolder, BackupIo, BackupLocation, BackupStore, Materialize};
use crate::events::EventSink;
use crate::keystore::{Accessibility, KeyStore, KeyStoreError};
use crate::oauth::Core;
use crate::platform::{Clock, Platform};
use crate::scheduler::{BackgroundJob, JobRequest, Scheduler};
use crate::signer::SoftwareSigner;

#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("obsign-core's `test-support` feature must never reach a release build");

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ── KeyStore ────────────────────────────────────────────────────────────────

type Item = (Vec<u8>, Accessibility);

/// An in-memory [`KeyStore`] with a cloud slot. Keys are `(cloud, account)`, modelling the
/// two-namespace split; each value carries the class its last write set, an attribute, never
/// part of the address. Deleting a missing item is [`KeyStoreError::NotFound`], as on iOS.
#[derive(Default)]
pub struct MemKeyStore {
    items: Mutex<HashMap<(bool, String), Item>>,
    failing: Mutex<Option<String>>,
}

impl MemKeyStore {
    /// Make reads of `account` fail, as a locked or faulty Keychain would; `None` ends it.
    pub fn fail_reads_of(&self, account: Option<&str>) {
        *lock(&self.failing) = account.map(String::from);
    }

    fn get_in(&self, cloud: bool, account: &str) -> Result<Vec<u8>, KeyStoreError> {
        if lock(&self.failing).as_deref() == Some(account) {
            return Err(KeyStoreError::Platform {
                code: -1,
                message: "told to fail".to_string(),
            });
        }
        lock(&self.items)
            .get(&(cloud, account.to_string()))
            .map(|(data, _)| data.clone())
            .ok_or(KeyStoreError::NotFound)
    }

    fn set_in(&self, cloud: bool, account: &str, data: &[u8], class: Accessibility) {
        lock(&self.items).insert((cloud, account.to_string()), (data.to_vec(), class));
    }

    fn delete_in(&self, cloud: bool, account: &str) -> Result<(), KeyStoreError> {
        lock(&self.items)
            .remove(&(cloud, account.to_string()))
            .map(|_| ())
            .ok_or(KeyStoreError::NotFound)
    }

    /// The class `account` was last written under in the device-local namespace. iOS applies
    /// the class on fetch and never reports it, so the fake is the only place it can be
    /// asserted.
    pub fn accessibility_of(&self, account: &str) -> Option<Accessibility> {
        lock(&self.items)
            .get(&(false, account.to_string()))
            .map(|(_, class)| *class)
    }
}

impl KeyStore for MemKeyStore {
    fn get(&self, account: &str) -> Result<Vec<u8>, KeyStoreError> {
        self.get_in(false, account)
    }
    fn set(&self, account: &str, data: &[u8], class: Accessibility) -> Result<(), KeyStoreError> {
        self.set_in(false, account, data, class);
        Ok(())
    }
    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        self.delete_in(false, account)
    }
    fn get_synced(&self, account: &str) -> Result<Vec<u8>, KeyStoreError> {
        self.get_in(true, account)
    }
    fn set_synced(&self, account: &str, data: &[u8]) -> Result<(), KeyStoreError> {
        self.set_in(true, account, data, Accessibility::WhenUnlocked);
        Ok(())
    }
    fn delete_synced(&self, account: &str) -> Result<(), KeyStoreError> {
        self.delete_in(true, account)
    }
}

// ── EventSink ───────────────────────────────────────────────────────────────

/// An [`EventSink`] that records every event and notification in order.
#[derive(Default)]
pub struct RecordingEvents {
    events: Mutex<Vec<(String, serde_json::Value)>>,
    notifications: Mutex<Vec<(String, String)>>,
}

impl RecordingEvents {
    pub fn events(&self) -> Vec<(String, serde_json::Value)> {
        lock(&self.events).clone()
    }

    /// Every `(title, body)` passed to [`EventSink::notify`].
    pub fn notifications(&self) -> Vec<(String, String)> {
        lock(&self.notifications).clone()
    }
}

impl EventSink for RecordingEvents {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        lock(&self.events).push((event.to_string(), payload));
    }

    fn notify(&self, title: &str, body: &str) {
        lock(&self.notifications).push((title.to_string(), body.to_string()));
    }
}

// ── BackupStore ─────────────────────────────────────────────────────────────

/// A [`BackupStore`] over the [`MemBackupFolder`] a test sets; none by default, which every
/// backup surface reads as "unavailable".
#[derive(Default)]
pub struct FakeBackupStore {
    folder: Mutex<Option<Arc<MemBackupFolder>>>,
}

impl FakeBackupStore {
    pub fn set_folder(&self, folder: Option<Arc<MemBackupFolder>>) {
        *lock(&self.folder) = folder;
    }
}

impl BackupStore for FakeBackupStore {
    fn open(&self) -> Option<Arc<dyn BackupFolder>> {
        let folder = lock(&self.folder).clone()?;
        Some(folder)
    }
}

/// An in-memory [`BackupFolder`], reported as [`BackupLocation::Local`].
///
/// A test plays the Files app with `put`/`get`/`remove`, and iCloud with the evicted
/// placeholders: a file with a placeholder is missing until it is materialized.
#[derive(Default)]
pub struct MemBackupFolder {
    files: Mutex<HashMap<String, Vec<u8>>>,
    writes: Mutex<Vec<String>>,
    placeholders: Mutex<HashMap<String, Result<Vec<u8>, String>>>,
}

impl MemBackupFolder {
    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        lock(&self.files).get(name).cloned()
    }

    pub fn put(&self, name: &str, bytes: &[u8]) {
        lock(&self.files).insert(name.to_string(), bytes.to_vec());
    }

    pub fn remove(&self, name: &str) {
        lock(&self.files).remove(name);
    }

    /// How many times the code under test wrote `name`.
    pub fn writes(&self, name: &str) -> usize {
        lock(&self.writes).iter().filter(|n| *n == name).count()
    }

    /// An evicted file whose download yields `bytes`.
    pub fn evicted(&self, name: &str, bytes: &[u8]) {
        lock(&self.placeholders).insert(name.to_string(), Ok(bytes.to_vec()));
    }

    /// An evicted file whose download fails with `reason`.
    pub fn evicted_failing(&self, name: &str, reason: &str) {
        lock(&self.placeholders).insert(name.to_string(), Err(reason.to_string()));
    }
}

impl BackupFolder for MemBackupFolder {
    fn location(&self) -> BackupLocation {
        BackupLocation::Local
    }

    fn read<'a>(&'a self, name: &'a str) -> BackupIo<'a, Vec<u8>> {
        Box::pin(async move { self.get(name).ok_or(std::io::ErrorKind::NotFound.into()) })
    }

    fn write<'a>(&'a self, name: &'a str, bytes: &'a [u8]) -> BackupIo<'a, ()> {
        Box::pin(async move {
            lock(&self.writes).push(name.to_string());
            self.put(name, bytes);
            Ok(())
        })
    }

    fn exists<'a>(&'a self, name: &'a str) -> BackupIo<'a, bool> {
        Box::pin(async move { Ok(self.get(name).is_some()) })
    }

    fn materialize<'a>(&'a self, name: &'a str) -> Materialize<'a> {
        Box::pin(async move {
            let placeholder = lock(&self.placeholders).remove(name);
            match placeholder {
                Some(Ok(bytes)) => {
                    self.put(name, &bytes);
                    Ok(true)
                }
                Some(Err(reason)) => Err(reason),
                None => Ok(false),
            }
        })
    }
}

// ── Scheduler ───────────────────────────────────────────────────────────────

/// What a [`RecordingScheduler`] was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedulerCall {
    Schedule(JobRequest),
    Cancel(BackgroundJob),
}

/// A [`Scheduler`] that records every request in order.
#[derive(Default)]
pub struct RecordingScheduler {
    calls: Mutex<Vec<SchedulerCall>>,
}

impl RecordingScheduler {
    pub fn calls(&self) -> Vec<SchedulerCall> {
        lock(&self.calls).clone()
    }
}

impl Scheduler for RecordingScheduler {
    fn schedule(&self, request: JobRequest) {
        lock(&self.calls).push(SchedulerCall::Schedule(request));
    }
    fn cancel(&self, job: BackgroundJob) {
        lock(&self.calls).push(SchedulerCall::Cancel(job));
    }
}

// ── Clock ───────────────────────────────────────────────────────────────────

/// A [`Clock`] that reads one instant until a test moves it.
pub struct FixedClock {
    now: Mutex<SystemTime>,
}

impl FixedClock {
    pub fn new(now: SystemTime) -> Self {
        Self {
            now: Mutex::new(now),
        }
    }

    pub fn set(&self, now: SystemTime) {
        *lock(&self.now) = now;
    }

    pub fn advance(&self, by: Duration) {
        *lock(&self.now) += by;
    }
}

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        *lock(&self.now)
    }
}

// ── Core ────────────────────────────────────────────────────────────────────

/// Handles on the fakes behind a [`core_with_fakes`] `Core`.
#[derive(Clone)]
pub struct Fakes {
    pub keys: Arc<MemKeyStore>,
    pub events: Arc<RecordingEvents>,
    pub backup: Arc<FakeBackupStore>,
    pub scheduler: Arc<RecordingScheduler>,
    pub clock: Arc<FixedClock>,
}

/// A [`Core`] over fresh fakes: an empty key store, the software signer over it, no backup
/// location, a clock fixed at the moment of the call, and an unroutable plc.directory.
pub fn core() -> Core {
    core_with_fakes().0
}

/// [`core`] with its clock fixed at `unix_secs`, for tests that pin a signed timestamp.
pub fn core_at(unix_secs: u64) -> Core {
    let (core, fakes) = core_with_fakes();
    fakes
        .clock
        .set(std::time::UNIX_EPOCH + Duration::from_secs(unix_secs));
    core
}

/// [`core`], plus handles to inspect or steer its fakes.
pub fn core_with_fakes() -> (Core, Fakes) {
    let fakes = Fakes {
        keys: Arc::default(),
        events: Arc::default(),
        backup: Arc::default(),
        scheduler: Arc::default(),
        clock: Arc::new(FixedClock::new(SystemTime::now())),
    };
    let core = Core::new(Platform {
        keys: fakes.keys.clone(),
        signer: Arc::new(SoftwareSigner::new(fakes.keys.clone())),
        events: fakes.events.clone(),
        backup: fakes.backup.clone(),
        scheduler: Some(fakes.scheduler.clone()),
        clock: fakes.clock.clone(),
    });
    // An unroutable plc.directory, so a test that forgot `with_pds_client` fails rather than
    // reaching the real directory.
    let core = core.with_pds_client(crate::pds_client::new_for_test(
        "http://127.0.0.1:9".to_string(),
    ));
    (core, fakes)
}
