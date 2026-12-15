use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;

const DEBOUNCE: Duration = Duration::from_millis(500);
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub(crate) struct FileWatcher {
    paths: Arc<Vec<PathBuf>>,
    poll_interval: Duration,
}

impl FileWatcher {
    /// Makes paths absolute without resolving symlinks, so native watch roots work.
    pub(crate) fn new(paths: Vec<PathBuf>, poll_interval: Duration) -> Self {
        let cwd = std::env::current_dir().unwrap_or_default();
        let mut unique = HashSet::new();
        let paths = paths
            .into_iter()
            .map(|path| {
                if path.is_absolute() {
                    path
                } else {
                    cwd.join(&path)
                }
            })
            .filter(|path| unique.insert(path.clone()))
            .collect();
        let poll_interval = if poll_interval < MIN_POLL_INTERVAL {
            tracing::debug!(
                configured_secs = poll_interval.as_secs_f64(),
                minimum_secs = MIN_POLL_INTERVAL.as_secs_f64(),
                "file watcher poll interval below minimum; clamping"
            );
            MIN_POLL_INTERVAL
        } else {
            poll_interval
        };
        Self {
            paths: Arc::new(paths),
            poll_interval,
        }
    }

    /// Debounced 500 ms; callbacks run one at a time.
    #[cfg(any(test, feature = "sqlite", feature = "postgres", feature = "mysql"))]
    pub(crate) fn spawn<F, Fut>(self, target: &'static str, on_change: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        self.spawn_internal(target, false, move || {
            let callback = on_change();
            async move {
                callback.await;
                None
            }
        });
    }

    /// Reconcile once both watcher baselines have been captured.
    pub(crate) fn spawn_with_initial_reconcile<F, Fut>(self, target: &'static str, on_change: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        self.spawn_internal(target, true, move || {
            let callback = on_change();
            async move {
                callback.await;
                None
            }
        });
    }

    /// Reconcile at startup and let each callback schedule its next attempt.
    #[cfg(not(feature = "acme"))]
    pub(crate) fn spawn_with_retry<F, Fut>(self, target: &'static str, on_change: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<Duration>> + Send + 'static,
    {
        self.spawn_internal(target, true, on_change);
    }

    fn spawn_internal<F, Fut>(self, target: &'static str, reconcile: bool, on_change: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<Duration>> + Send + 'static,
    {
        let paths = self.paths;
        let (tx, rx) = mpsc::channel(32);
        let ready = reconcile.then(|| Arc::new(tokio::sync::Barrier::new(2)));

        let _native_started = spawn_notify_watcher(paths.clone(), tx.clone(), target);
        // Polling the content fingerprint closes gaps in native notifications.
        spawn_poll_watcher(paths.clone(), tx, target, self.poll_interval, ready.clone());
        spawn_debouncer(paths, rx, Arc::new(on_change), target, ready, reconcile);
    }
}

fn spawn_notify_watcher(
    paths: Arc<Vec<PathBuf>>,
    tx: mpsc::Sender<()>,
    target: &'static str,
) -> bool {
    let (started_tx, started_rx) = std_mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let tx_events = tx.clone();
        let event_paths = paths.clone();
        let mut watcher = match RecommendedWatcher::new(
            move |event: notify::Result<Event>| match event {
                Ok(event) => {
                    // Our own reads emit IN_OPEN events, which would otherwise loop rotation.
                    if !is_content_change(&event.kind) {
                        return;
                    }
                    if event_matches(&event, &event_paths) {
                        let _ = tx_events.blocking_send(());
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        event = "file_watcher_error",
                        rotation.target = target,
                        error = %err,
                        "file watcher backend reported an error"
                    );
                }
            },
            notify::Config::default(),
        ) {
            Ok(watcher) => watcher,
            Err(err) => {
                tracing::warn!(
                    event = "file_watcher_fallback_polling",
                    rotation.target = target,
                    error = %err,
                    "native file watcher could not start; falling back to polling"
                );
                let _ = started_tx.send(false);
                return;
            }
        };

        let mut all_watched = true;
        for watched in watch_roots(&paths) {
            if let Err(err) = watcher.watch(&watched, RecursiveMode::NonRecursive) {
                all_watched = false;
                tracing::warn!(
                    event = "file_watcher_path_unavailable",
                    rotation.target = target,
                    path = %watched.display(),
                    error = %err,
                    "file watcher could not watch path; falling back to polling"
                );
            }
        }

        let _ = started_tx.send(all_watched);
        if !all_watched {
            return;
        }

        // Parks forever so the watcher lives as long as the process.
        loop {
            std::thread::park();
        }
    });

    started_rx.recv().unwrap_or(false)
}

fn spawn_poll_watcher(
    paths: Arc<Vec<PathBuf>>,
    tx: mpsc::Sender<()>,
    target: &'static str,
    poll_interval: Duration,
    ready: Option<Arc<tokio::sync::Barrier>>,
) {
    tokio::spawn(async move {
        let mut fingerprints = fingerprint_all(&paths).await;
        if let Some(ready) = ready {
            ready.wait().await;
        }
        let mut interval = tokio::time::interval_at(Instant::now() + poll_interval, poll_interval);
        loop {
            interval.tick().await;
            let next = fingerprint_all(&paths).await;
            if next != fingerprints {
                fingerprints = next;
                tracing::info!(
                    event = "file_change_detected",
                    rotation.target = target,
                    source = "poll",
                    "watched secret file changed"
                );
                if tx.send(()).await.is_err() {
                    break;
                }
            }
        }
    });
}

fn spawn_debouncer<F, Fut>(
    paths: Arc<Vec<PathBuf>>,
    mut rx: mpsc::Receiver<()>,
    callback: Arc<F>,
    target: &'static str,
    ready: Option<Arc<tokio::sync::Barrier>>,
    initial_reconcile: bool,
) where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Option<Duration>> + Send + 'static,
{
    tokio::spawn(async move {
        // Fingerprints catch spurious events the kind filter lets through.
        let mut last_fingerprints = fingerprint_all(&paths).await;
        if let Some(ready) = ready {
            ready.wait().await;
        }

        let mut retry_at = if initial_reconcile {
            tracing::info!(
                event = "file_change_detected",
                rotation.target = target,
                source = "startup",
                "reconciling watched file after watcher initialization"
            );
            callback().await.map(|delay| Instant::now() + delay)
        } else {
            None
        };

        loop {
            let event = match retry_at {
                Some(deadline) => tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => {
                        retry_at = callback().await.map(|delay| Instant::now() + delay);
                        continue;
                    }
                    event = rx.recv() => event,
                },
                None => rx.recv().await,
            };
            if event.is_none() {
                break;
            }
            loop {
                let quiet_until = Instant::now() + DEBOUNCE;
                let deadline = retry_at.map_or(quiet_until, |retry| retry.min(quiet_until));
                if !matches!(
                    tokio::time::timeout_at(deadline, rx.recv()).await,
                    Ok(Some(_))
                ) {
                    break;
                }
            }

            let current = fingerprint_all(&paths).await;
            if current == last_fingerprints {
                tracing::debug!(
                    event = "file_change_ignored",
                    rotation.target = target,
                    paths = ?paths,
                    "file change event did not alter content; skipping rotation"
                );
                continue;
            }
            last_fingerprints = current;

            tracing::info!(
                event = "file_change_detected",
                rotation.target = target,
                paths = ?paths,
                "watched secret file changed"
            );
            retry_at = callback().await.map(|delay| Instant::now() + delay);
        }
    });
}

fn watch_roots(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut unique = HashSet::new();
    let mut roots = Vec::new();
    for path in paths {
        for root in [Some(path.as_path()), path.parent()] {
            if let Some(root) = root
                && unique.insert(root.to_path_buf())
            {
                roots.push(root.to_path_buf());
            }
        }
    }
    roots
}

fn event_matches(event: &Event, watched_paths: &[PathBuf]) -> bool {
    event.paths.iter().any(|changed| {
        watched_paths
            .iter()
            .any(|watched| path_relevant(changed, watched))
    })
}

fn path_relevant(changed: &Path, watched: &Path) -> bool {
    changed == watched
        || changed.starts_with(watched)
        || watched.starts_with(changed)
        || (changed.file_name().is_some_and(|name| name == "..data")
            && changed.parent() == watched.parent())
}

fn is_content_change(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(ModifyKind::Data(_))
            | EventKind::Modify(ModifyKind::Name(_))
            | EventKind::Modify(ModifyKind::Any)
    )
}

async fn fingerprint_all(paths: &[PathBuf]) -> Vec<Option<[u8; 32]>> {
    let mut fingerprints = Vec::with_capacity(paths.len());
    for path in paths {
        fingerprints.push(fingerprint(path).await);
    }
    fingerprints
}

async fn fingerprint(path: &Path) -> Option<[u8; 32]> {
    let bytes = tokio::fs::read(path).await.ok()?;
    Some(Sha256::digest(bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::timeout;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "status-list-watcher-test-{}-{}",
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            let path = std::fs::canonicalize(&path).unwrap_or(path);
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test]
    async fn initial_reconciliation_runs_through_the_serial_callback_path() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "old").await.expect("write initial");

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let callback_active = active.clone();
        let callback_max = max_active.clone();
        let callback_completed = completed.clone();
        let callback_entered = entered.clone();
        let callback_release = release.clone();

        FileWatcher::new(vec![path.clone()], Duration::from_secs(1)).spawn_with_initial_reconcile(
            "test",
            move || {
                let active = callback_active.clone();
                let max_active = callback_max.clone();
                let completed = callback_completed.clone();
                let entered = callback_entered.clone();
                let release = callback_release.clone();
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(current, Ordering::SeqCst);
                    if completed.load(Ordering::SeqCst) == 0 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            },
        );

        entered.notified().await;
        tokio::fs::write(&path, "new").await.expect("write update");
        release.notify_one();

        timeout(Duration::from_secs(3), async {
            while completed.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("file change callback did not run after startup reconciliation");
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn change_between_load_and_watcher_start_is_reconciled_without_a_second_edit() {
        let dir = TempDir::new();
        let path = dir.path.join("issuers.yaml");
        std::fs::write(&path, "trusted-key").expect("write initial registry");
        let revoked = Arc::new(AtomicUsize::new(0));
        let callback_path = path.clone();
        let callback_revoked = revoked.clone();

        // Simulate a revocation after the startup load but before watcher tasks
        // get their first poll or debounce baseline.
        FileWatcher::new(vec![path.clone()], Duration::from_millis(10))
            .spawn_with_initial_reconcile("issuer_registry_startup_race", move || {
                let path = callback_path.clone();
                let revoked = callback_revoked.clone();
                async move {
                    let content = tokio::fs::read_to_string(path).await;
                    if content.as_deref().unwrap_or_default() == "empty-registry" {
                        revoked.store(1, Ordering::SeqCst);
                    }
                }
            });
        std::fs::write(&path, "empty-registry").expect("revoke key during startup");

        timeout(Duration::from_secs(2), async {
            while revoked.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("startup revocation was not reconciled without another edit");
    }

    #[tokio::test]
    async fn debouncer_coalesces_bursty_changes() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "v1").await.expect("write initial");

        let rotations = Arc::new(AtomicUsize::new(0));
        let seen = rotations.clone();
        let (tx, rx) = mpsc::channel(8);
        let paths = Arc::new(vec![path.clone()]);

        spawn_debouncer(
            paths,
            rx,
            Arc::new(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    None
                }
            }),
            "test",
            None,
            false,
        );

        tokio::time::sleep(Duration::from_millis(100)).await;

        tokio::fs::write(&path, "v2").await.expect("write update");
        tx.send(()).await.expect("first event");
        tx.send(()).await.expect("second event");
        tokio::time::sleep(Duration::from_millis(700)).await;

        assert_eq!(rotations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn debouncer_serializes_callbacks() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "v1").await.expect("write initial");

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(tokio::sync::Barrier::new(2));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(tokio::sync::Notify::new());
        let (tx, rx) = mpsc::channel(8);
        let paths = Arc::new(vec![path.clone()]);

        spawn_debouncer(
            paths,
            rx,
            Arc::new({
                let active = active.clone();
                let max_active = max_active.clone();
                let completed = completed.clone();
                let entered = entered.clone();
                let release = release.clone();
                let finished = finished.clone();
                move || {
                    let active = active.clone();
                    let max_active = max_active.clone();
                    let completed = completed.clone();
                    let entered = entered.clone();
                    let release = release.clone();
                    let finished = finished.clone();
                    async move {
                        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(current, Ordering::SeqCst);
                        if completed.load(Ordering::SeqCst) == 0 {
                            entered.notify_one();
                            release.notified().await;
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                        if completed.fetch_add(1, Ordering::SeqCst) == 1 {
                            finished.notify_one();
                        }
                        None
                    }
                }
            }),
            "test",
            Some(ready.clone()),
            false,
        );

        tokio::time::timeout(Duration::from_secs(5), ready.wait())
            .await
            .expect("initialize debouncer");

        tokio::fs::write(&path, "v2").await.expect("write update 1");
        tx.send(()).await.expect("first event");
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("start first callback");

        tokio::fs::write(&path, "v3").await.expect("write update 2");
        tx.send(()).await.expect("second event");
        // A concurrent callback could start after the second event's debounce window.
        tokio::time::sleep(DEBOUNCE + Duration::from_millis(500)).await;
        assert_eq!(
            max_active.load(Ordering::SeqCst),
            1,
            "the second callback started while the first was still blocked"
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), finished.notified())
            .await
            .expect("complete both callbacks");

        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        assert_eq!(completed.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn debouncer_skips_callback_when_content_unchanged() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "stable").await.expect("write");

        let rotations = Arc::new(AtomicUsize::new(0));
        let seen = rotations.clone();
        let (tx, rx) = mpsc::channel(8);
        let paths = Arc::new(vec![path.clone()]);

        spawn_debouncer(
            paths,
            rx,
            Arc::new(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    None
                }
            }),
            "test",
            None,
            false,
        );

        tokio::time::sleep(Duration::from_millis(100)).await;

        tx.send(()).await.expect("send spurious event");
        tokio::time::sleep(Duration::from_millis(1200)).await;

        assert_eq!(rotations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn debouncer_runs_callback_when_content_changed() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "old").await.expect("write initial");

        let rotations = Arc::new(AtomicUsize::new(0));
        let seen = rotations.clone();
        let (tx, rx) = mpsc::channel(8);
        let paths = Arc::new(vec![path.clone()]);

        spawn_debouncer(
            paths,
            rx,
            Arc::new(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    None
                }
            }),
            "test",
            None,
            false,
        );

        tokio::time::sleep(Duration::from_millis(100)).await;

        tokio::fs::write(&path, "new").await.expect("write update");
        tx.send(()).await.expect("send event");
        tokio::time::sleep(Duration::from_millis(1200)).await;

        assert_eq!(rotations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn access_and_metadata_events_are_not_content_changes() {
        use notify::event::{
            AccessKind, AccessMode, CreateKind, DataChange, MetadataKind, RemoveKind, RenameMode,
        };

        assert!(!is_content_change(&EventKind::Access(AccessKind::Open(
            AccessMode::Read
        ))));
        assert!(!is_content_change(&EventKind::Access(AccessKind::Read)));
        assert!(!is_content_change(&EventKind::Access(AccessKind::Close(
            AccessMode::Read
        ))));
        assert!(!is_content_change(&EventKind::Modify(
            ModifyKind::Metadata(MetadataKind::AccessTime)
        )));
        assert!(!is_content_change(&EventKind::Modify(
            ModifyKind::Metadata(MetadataKind::Any)
        )));

        assert!(is_content_change(&EventKind::Create(CreateKind::File)));
        assert!(is_content_change(&EventKind::Remove(RemoveKind::File)));
        assert!(is_content_change(&EventKind::Modify(ModifyKind::Data(
            DataChange::Content
        ))));
        assert!(is_content_change(&EventKind::Modify(ModifyKind::Name(
            RenameMode::To
        ))));
    }

    #[test]
    fn k8s_data_symlink_events_only_match_same_directory() {
        assert!(path_relevant(
            Path::new("/var/run/secrets/db/..data"),
            Path::new("/var/run/secrets/db/password")
        ));
        assert!(!path_relevant(
            Path::new("/var/run/secrets/other/..data"),
            Path::new("/var/run/secrets/db/password")
        ));
        assert!(!path_relevant(
            Path::new("/var/run/secrets/db/unrelated"),
            Path::new("/var/run/secrets/db/password")
        ));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn fingerprint_tracks_content_through_atomic_symlink_swap() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        let data = dir.path.join("..data");

        let dir1 = dir.path.join("..2024_01_01");
        let dir2 = dir.path.join("..2024_02_01");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir1.join("password"), "same").unwrap();
        std::fs::write(dir2.join("password"), "same").unwrap();

        symlink(&dir1, &data).unwrap();
        let watched = data.join("password");
        let before = fingerprint(&watched).await.unwrap();

        let tmp = dir.path.join("..data_tmp");
        symlink(&dir2, &tmp).unwrap();
        std::fs::remove_file(&data).unwrap();
        std::fs::rename(&tmp, &data).unwrap();
        let unchanged = fingerprint(&watched).await.unwrap();
        assert_eq!(before, unchanged);

        std::fs::write(dir2.join("password"), "new").unwrap();
        let tmp = dir.path.join("..data_tmp2");
        symlink(&dir2, &tmp).unwrap();
        std::fs::remove_file(&data).unwrap();
        std::fs::rename(&tmp, &data).unwrap();
        let changed = fingerprint(&watched).await.unwrap();
        assert_ne!(before, changed);
    }

    #[tokio::test]
    async fn spawn_dispatches_callback_after_file_write() {
        let dir = TempDir::new();
        let path = dir.path.join("secret");
        tokio::fs::write(&path, "first")
            .await
            .expect("write initial");

        let (tx, mut rx) = mpsc::channel(1);
        FileWatcher::new(vec![path.clone()], Duration::from_secs(1)).spawn("test", move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(()).await;
            }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        tokio::fs::write(&path, "second")
            .await
            .expect("write update");
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("watcher callback timed out")
            .expect("watcher callback");
    }
}
