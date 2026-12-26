//! Configuration file watching and change filtering.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use log::error;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use tokio::sync::mpsc::{Receiver, channel};

fn relevant_event(event: &Event, paths: &HashSet<PathBuf>) -> bool {
    matches!(
        event.kind,
        EventKind::Any | EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    ) && event.paths.iter().any(|path| paths.contains(path))
}

pub(super) struct ConfigWatcher {
    watcher: RecommendedWatcher,
    parents: HashSet<PathBuf>,
    paths: Arc<Mutex<HashSet<PathBuf>>>,
}

impl ConfigWatcher {
    pub(super) fn refresh(&mut self, config_paths: &[String]) -> io::Result<()> {
        let mut paths = HashSet::new();
        for config_path in config_paths {
            let with_path = |error: io::Error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot watch config file {config_path}: {error}"),
                )
            };
            let path = std::path::absolute(config_path).map_err(with_path)?;
            let parent = std::fs::canonicalize(path.parent().unwrap_or(Path::new("/")))
                .map_err(with_path)?;
            let name = path
                .file_name()
                .ok_or_else(|| with_path(io::Error::other("Invalid config path")))?;
            paths.insert(parent.join(name));
            paths.insert(std::fs::canonicalize(&path).map_err(with_path)?);
        }
        let parents: HashSet<_> = paths
            .iter()
            .filter_map(|path| path.parent().map(Path::to_path_buf))
            .collect();
        for parent in parents.difference(&self.parents) {
            self.watcher
                .watch(parent, RecursiveMode::NonRecursive)
                .map_err(io::Error::other)?;
        }
        *self.paths.lock() = paths;
        for parent in self.parents.difference(&parents) {
            // Deleted target directories may have already lost their OS watch.
            let _ = self.watcher.unwatch(parent);
        }
        self.parents = parents;
        Ok(())
    }
}

pub(super) fn watch_configs(
    config_paths: &[String],
) -> io::Result<(ConfigWatcher, Receiver<Event>)> {
    let (tx, rx) = channel(1);
    let paths = Arc::new(Mutex::new(HashSet::new()));
    let event_paths = paths.clone();
    let watcher = notify::recommended_watcher(move |result: notify::Result<Event>| match result {
        Ok(event) if relevant_event(&event, &event_paths.lock()) => {
            let _ = tx.try_send(event);
        }
        Ok(_) => {}
        Err(error) => error!("Config watch error: {error}"),
    })
    .map_err(io::Error::other)?;
    let mut watcher = ConfigWatcher {
        watcher,
        paths,
        parents: HashSet::new(),
    };
    watcher.refresh(config_paths)?;
    Ok((watcher, rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::Files;
    use notify::event::{CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind, RenameMode};
    use tokio::time::Duration;

    async fn assert_file_changes_observed(
        changes: &mut Receiver<Event>,
        path: &Path,
        contents: &str,
    ) {
        // Drain setup/retarget notifications before making a fresh content edit.
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(event) =
                tokio::time::timeout(Duration::from_millis(100), changes.recv()).await
            {
                event.expect("Config watcher stopped while settling");
            }
        })
        .await
        .expect("Config watcher did not settle before editing");
        let targets = HashSet::from([path.to_path_buf()]);
        std::fs::write(path, contents).unwrap();
        let mut last_event = None;
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            let mut retry = tokio::time::interval(Duration::from_millis(20));
            loop {
                tokio::select! {
                    // The production queue coalesces events. Retry a write if a stale
                    // rename notification occupied its single slot.
                    _ = retry.tick() => std::fs::write(path, contents).unwrap(),
                    event = changes.recv() => {
                        let event = event.unwrap();
                        // FSEvents can deliver Create/Metadata before Data for one write.
                        // The single-slot queue retains a reload trigger, not every kind.
                        if relevant_event(&event, &targets) {
                            break;
                        }
                        last_event = Some(event);
                    }
                }
            }
        })
        .await;
        assert!(
            result.is_ok(),
            "No reload event for {} after {contents:?}; last event: {last_event:?}",
            path.display()
        );
    }

    #[tokio::test]
    async fn config_watches_capture_changes_before_the_first_load() {
        let files = Files::new();
        let path = files.0.join("config.json");
        std::fs::write(&path, "old").unwrap();
        let (_watcher, mut changes) = watch_configs(&[path.to_str().unwrap().into()]).unwrap();
        let replacement = files.0.join("replacement.json");
        std::fs::write(&replacement, "new").unwrap();
        std::fs::rename(replacement, &path).unwrap();
        let event = tokio::time::timeout(Duration::from_secs(3), changes.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(event.paths.contains(&path));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "new");
    }

    #[tokio::test]
    async fn config_watches_follow_symlink_targets_and_retargeted_links() {
        let files = Files::new();
        std::fs::create_dir(files.0.join("a")).unwrap();
        std::fs::create_dir(files.0.join("b")).unwrap();
        let first = files.0.join("a/config.json");
        let second = files.0.join("b/config.json");
        let link = files.0.join("config.json");
        std::fs::write(&first, "first").unwrap();
        std::fs::write(&second, "second").unwrap();
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let paths = [link.to_str().unwrap().into()];
        let (mut watcher, mut changes) = watch_configs(&paths).unwrap();
        assert_file_changes_observed(&mut changes, &first, "initial target edited").await;
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "initial target edited"
        );

        let replacement = files.0.join("replacement.json");
        std::os::unix::fs::symlink(&second, &replacement).unwrap();
        std::fs::rename(&replacement, &link).unwrap();
        std::fs::remove_dir_all(files.0.join("a")).unwrap();
        watcher.refresh(&paths).unwrap();
        assert_eq!(
            *watcher.paths.lock(),
            HashSet::from([link.clone(), second.clone()])
        );
        assert_eq!(
            watcher.parents,
            HashSet::from([files.0.clone(), files.0.join("b")])
        );
        assert_file_changes_observed(&mut changes, &second, "retargeted to b").await;
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "retargeted to b");

        std::fs::create_dir(files.0.join("a")).unwrap();
        std::fs::write(&first, "recreated").unwrap();
        std::os::unix::fs::symlink(&first, &replacement).unwrap();
        std::fs::rename(replacement, &link).unwrap();
        std::fs::remove_dir_all(files.0.join("b")).unwrap();
        watcher.refresh(&paths).unwrap();
        assert_eq!(
            *watcher.paths.lock(),
            HashSet::from([link.clone(), first.clone()])
        );
        assert_eq!(
            watcher.parents,
            HashSet::from([files.0.clone(), files.0.join("a")])
        );
        assert_file_changes_observed(&mut changes, &first, "retargeted to recreated a").await;
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "retargeted to recreated a"
        );
    }

    #[test]
    fn watch_filter_handles_atomic_save_and_recreation() {
        let path = PathBuf::from("/srv/config.yaml");
        let paths = HashSet::from([path.clone()]);
        for kind in [
            EventKind::Any,
            EventKind::Create(CreateKind::File),
            EventKind::Modify(ModifyKind::Any),
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            EventKind::Remove(RemoveKind::File),
        ] {
            assert!(relevant_event(
                &Event::new(kind).add_path(path.clone()),
                &paths
            ));
            assert!(!relevant_event(
                &Event::new(kind).add_path("/srv/unrelated".into()),
                &paths
            ));
        }
        assert!(!relevant_event(
            &Event::new(EventKind::Access(notify::event::AccessKind::Any)).add_path(path),
            &paths
        ));
    }
}
