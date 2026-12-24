//! Approvals that last: "git may use the key GitHub for 15 minutes". One is
//! for a single item and a single program, picked in the askpass dialog.
//!
//! Locking ends them. The one exception is the idle lock and an SSH key with
//! a time on it: the vault closes, and that key alone stays usable until its
//! time is up (see `ui/agent.rs`). Nothing here reaches the disk.

use crate::askpass::Keep;
use crate::socket::App;
use std::collections::HashMap;
use std::time::Instant;

/// What may be used without asking, and until when; `None` until the lock.
#[derive(Default)]
pub struct Grants(HashMap<(App, String), Option<Instant>>);

impl Grants {
    /// Remember an approval for as long as the user said.
    pub fn add(&mut self, app: &App, item: &str, keep: Keep) {
        let until = match keep {
            Keep::Once => return,
            Keep::For(time) => Some(Instant::now() + time),
            Keep::UntilLocked => None,
        };
        self.0.insert((app.clone(), item.to_string()), until);
    }

    pub fn covers(&self, app: Option<&App>, item: &str) -> bool {
        app.and_then(|app| self.0.get(&(app.clone(), item.to_string())))
            .is_some_and(|until| running(*until))
    }

    /// Whether any program may use `item`.
    pub fn covers_item(&self, item: &str) -> bool {
        self.0
            .iter()
            .any(|((_, id), until)| id == item && running(*until))
    }

    /// Drop the ones whose time is up.
    pub fn expire(&mut self) {
        self.0.retain(|_, until| running(*until));
    }

    /// The idle lock: only the ones with time left go on.
    pub fn keep_timed(&mut self) {
        self.0.retain(|_, until| until.is_some() && running(*until));
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

fn running(until: Option<Instant>) -> bool {
    until.is_none_or(|until| Instant::now() < until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn for_one_program_and_one_item() {
        let (git, scp) = (App::test("git"), App::test("scp"));
        let mut grants = Grants::default();
        grants.add(&git, "github", Keep::For(Duration::from_secs(300)));
        grants.add(&scp, "once", Keep::Once);
        assert!(grants.covers(Some(&git), "github"));
        assert!(!grants.covers(Some(&scp), "github"));
        assert!(!grants.covers(Some(&git), "server"));
        assert!(!grants.covers(None, "github"));
        assert!(!grants.covers(Some(&scp), "once"));
        assert!(grants.covers_item("github") && !grants.covers_item("once"));
    }

    #[test]
    fn end_with_their_time_or_the_lock() {
        let git = App::test("git");
        let mut grants = Grants::default();
        grants.add(&git, "short", Keep::For(Duration::from_millis(20)));
        grants.add(&git, "long", Keep::For(Duration::from_secs(300)));
        grants.add(&git, "lock", Keep::UntilLocked);
        assert!(grants.covers(Some(&git), "short"));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!grants.covers(Some(&git), "short"));
        grants.expire();
        assert_eq!(grants.0.len(), 2);

        grants.keep_timed();
        assert!(grants.covers(Some(&git), "long"));
        assert!(!grants.covers(Some(&git), "lock"));
        grants.clear();
        assert!(!grants.covers_item("long"));
    }
}
