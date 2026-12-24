//! Preferences, as JSON in `~/.config/vord/settings.json`.

use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub follow_omarchy_theme: bool,
    /// Fetch website icons from the server's icon service.
    pub show_icons: bool,
    /// Lock after the window has been in the background this long; 0 never.
    pub lock_after_minutes: u32,
    /// Lock when the session locks (the lock screen) or the machine sleeps.
    pub lock_with_screen: bool,
    /// Empty the clipboard this long after copying a secret; 0 never.
    pub clear_clipboard_seconds: u32,
    /// What the login page fills in next time.
    pub last_server: String,
    pub last_email: String,
    /// The generator's options (never what it made).
    pub generator: crate::generator::Options,
    /// Serve the vault's SSH keys on an agent socket.
    pub ssh_agent: bool,
    /// When the agent asks before a key is used: 0 every time, 1 once per
    /// key until the vault locks, 2 never, 3 once per key (remembered across
    /// locks and restarts).
    pub ssh_agent_ask: u32,
    /// The account id (`Account::id`) whose SSH keys the agent serves, or
    /// `None` to follow whichever account is active in the window.
    pub ssh_agent_account: Option<String>,
    /// Show an icon in the tray.
    pub tray: bool,
    /// With the tray icon, closing the window keeps Vord running.
    pub close_to_tray: bool,
    /// Fade the sidebars' backgrounds so the desktop shows through (see `sidebar`).
    pub transparent_sidebar: bool,
    /// How opaque those backgrounds are, from 0 (clear) to 1 (solid).
    pub sidebar_opacity: f32,
    /// Closing the window hides it and Vord keeps running, tray icon or not;
    /// launching Vord again shows it.
    pub run_in_background: bool,
    /// Start hidden when the session starts (an XDG autostart entry).
    pub start_at_login: bool,
    /// The SSH agent asks through `$SSH_ASKPASS` (the PIN or master password
    /// to unlock, Allow or Deny for a key) rather than in Vord's window.
    pub ssh_agent_askpass: bool,
    /// Last `$SSH_ASKPASS` path seen while askpass was enabled, so XDG
    /// autostart launches (which don't read shell profiles) can still find it.
    pub ssh_agent_askpass_program: Option<String>,
    /// Answer the browser extension.
    pub browser: bool,
    /// The account id whose logins the browser gets, or `None` to follow
    /// whichever account is active in the window.
    pub browser_account: Option<String>,
    /// When Vord asks before the browser gets a login: the values of
    /// `ssh_agent_ask`, per login.
    pub browser_ask: u32,
    /// Unlock and ask for the browser through the askpass program, when there is
    /// one, rather than in Vord's window.
    pub browser_askpass: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            follow_omarchy_theme: true,
            show_icons: true,
            lock_after_minutes: 15,
            lock_with_screen: true,
            clear_clipboard_seconds: 30,
            last_server: String::new(),
            last_email: String::new(),
            generator: crate::generator::Options::default(),
            ssh_agent: false,
            ssh_agent_ask: 0,
            ssh_agent_account: None,
            tray: false,
            close_to_tray: true,
            transparent_sidebar: false,
            sidebar_opacity: 0.8,
            run_in_background: false,
            start_at_login: false,
            ssh_agent_askpass: false,
            ssh_agent_askpass_program: None,
            browser: false,
            browser_account: None,
            browser_ask: 1,
            browser_askpass: true,
        }
    }
}

pub fn path() -> PathBuf {
    directories::ProjectDirs::from("io.github", "turbinebmw", "vord")
        .map(|dirs| dirs.config_dir().join("settings.json"))
        .unwrap_or_else(|| PathBuf::from(".vord-settings.json"))
}

thread_local! {
    static SHARED: Rc<RefCell<Settings>> = Rc::new(RefCell::new(Settings::load()));
}

/// The UI's one copy. GTK thread only.
pub fn shared() -> Rc<RefCell<Settings>> {
    SHARED.with(Rc::clone)
}

/// Read the current settings.
pub fn get() -> Settings {
    shared().borrow().clone()
}

/// Change the settings and save them.
pub fn update(change: impl FnOnce(&mut Settings)) {
    let shared = shared();
    let mut settings = shared.borrow_mut();
    change(&mut settings);
    settings.save();
}

impl Settings {
    pub fn load() -> Self {
        let raw = std::fs::read(path()).ok();
        let mut settings: Self = raw
            .as_deref()
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .unwrap_or_default();
        if settings.adopt_theme_opacity(raw.as_deref(), crate::omarchy::legacy_sidebar_opacity) {
            settings.save();
        }
        settings
    }

    /// The sidebars' opacity used to come from the Omarchy theme's `vord.css`. The first time
    /// settings without `transparent_sidebar` load, a see-through sidebar the theme asked for
    /// is carried over, so nothing changes on screen; after that the theme has no say. Returns
    /// whether the settings need saving.
    fn adopt_theme_opacity(
        &mut self,
        raw: Option<&[u8]>,
        theme_opacity: impl FnOnce() -> Option<f32>,
    ) -> bool {
        let migrated = raw
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
            .is_some_and(|value| value.get("transparent_sidebar").is_some());
        if migrated {
            return false;
        }
        // Only a followed theme was ever applied.
        if self.follow_omarchy_theme {
            if let Some(opacity) = theme_opacity().filter(|opacity| *opacity < 1.0) {
                self.transparent_sidebar = true;
                self.sidebar_opacity = opacity;
            }
        }
        true
    }

    pub fn save(&self) {
        let path = path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let bytes = serde_json::to_vec_pretty(self).expect("serialisable");
        if let Err(error) = std::fs::write(&path, bytes) {
            log::warn!("could not save settings to {}: {error}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_theme_opacity_is_adopted_once() {
        let old = br#"{"tray":false}"#;
        let mut s: Settings = serde_json::from_slice(old).unwrap();
        assert!(!s.transparent_sidebar);
        assert_eq!(s.sidebar_opacity, 0.8);
        assert!(s.adopt_theme_opacity(Some(old), || Some(0.6)));
        assert!(s.transparent_sidebar && s.sidebar_opacity == 0.6);

        // Saved, the theme no longer matters, even if it changes.
        let saved = serde_json::to_vec(&s).unwrap();
        let mut again: Settings = serde_json::from_slice(&saved).unwrap();
        assert!(!again.adopt_theme_opacity(Some(&saved), || panic!("theme read after migration")));
        assert!(again.transparent_sidebar && again.sidebar_opacity == 0.6);

        // An opaque or absent theme value, or an unfollowed theme, leaves it off.
        for (theme, follow) in [(Some(1.0), true), (None, true), (Some(0.5), false)] {
            let mut s = Settings {
                follow_omarchy_theme: follow,
                ..Settings::default()
            };
            assert!(s.adopt_theme_opacity(None, || theme));
            assert!(!s.transparent_sidebar, "{theme:?} {follow}");
        }
    }

    #[test]
    fn missing_keys_take_defaults() {
        let settings: Settings = serde_json::from_str(r#"{"show_icons":false}"#).unwrap();
        assert!(!settings.show_icons);
        assert!(settings.follow_omarchy_theme);
        assert_eq!(settings.lock_after_minutes, 15);
        assert_eq!(settings.clear_clipboard_seconds, 30);
        assert_eq!(settings.ssh_agent_account, None);
        assert_eq!(settings.ssh_agent_askpass_program, None);
    }
}
