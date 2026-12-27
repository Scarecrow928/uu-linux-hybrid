//! Comparisons only. Never use a decoded unit name as a path or nft input.
use crate::protocol::{Targets, exact_name, valid_hint};
use std::{collections::BTreeSet, path::Path};

const SEPARATORS: [char; 4] = [' ', '.', '_', '-'];

fn stem(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("exe") => stem,
        _ => name,
    }
}

fn key(value: &str) -> Option<String> {
    if !valid_hint(value) {
        return None;
    }
    let mut name = value.replace(SEPARATORS, "");
    name.make_ascii_lowercase();
    (exact_name(&name)
        && !matches!(
            name.as_str(),
            "server" | "online" | "exe" | "uulinuxhybridcontrold" | "uulinuxhybridhostd"
        ))
    .then_some(name)
}

pub(super) fn image(name: &str) -> Option<String> {
    key(stem(name))
}

fn application(path: &Path) -> Option<String> {
    let unit = path.file_name()?.to_str()?.strip_prefix("app-")?;
    let app = if let Some(service) = unit.strip_suffix(".service") {
        match service.split_once('@') {
            Some((_, "")) => return None,
            Some((_, id)) if id.contains('@') => return None,
            Some((name, _)) => name,
            None => service,
        }
    } else {
        unit.strip_suffix(".scope")?
    };
    key(&app.replace(r"\x2d", "-"))
}

pub(super) fn same_application(name: &str, path: &Path) -> bool {
    image(name).is_some_and(|id| application(path).as_ref() == Some(&id))
}

// A word match may reveal another candidate but cannot activate a route.
pub(super) struct Suggestions {
    full: BTreeSet<String>,
    words: BTreeSet<String>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Match {
    Application,
    Image,
    Word,
}

impl Suggestions {
    pub(super) fn new(targets: &Targets) -> Option<Self> {
        let mut full = BTreeSet::new();
        let mut words = BTreeSet::new();
        for term in targets.names.iter().chain(&targets.hints) {
            if let Some(id) = image(term) {
                full.insert(id);
                words.extend(
                    stem(term)
                        .split(SEPARATORS)
                        .filter(|s| s.len() >= 3)
                        .filter_map(key),
                );
            }
        }
        (!full.is_empty()).then_some(Self { full, words })
    }

    pub(super) fn matches(&self, name: &str) -> bool {
        image(name).is_some_and(|id| {
            self.full.contains(&id)
                || stem(name)
                    .split(SEPARATORS)
                    .filter_map(key)
                    .any(|word| self.words.contains(&word))
        })
    }

    pub(super) fn rank(&self, name: &str, path: &Path) -> Match {
        match image(name) {
            Some(id) if self.full.contains(&id) => {
                if application(path).as_ref() == Some(&id) {
                    Match::Application
                } else {
                    Match::Image
                }
            }
            _ => Match::Word,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_whole_names_without_decoding_cgroup_paths() {
        let group = Path::new(r"app-games.slice/app-moon\x2dracer@abc.service");
        assert!(same_application("Moon_Racer.ExE", group));
        assert!(same_application(
            "moon.racer",
            Path::new("app-MOONRACER.scope")
        ));
        assert!(!same_application("moon-racer.exe.exe", group));
        for unit in [
            "app-moon-racer2.scope",
            "app-moon-racer-123.scope",
            "app-moon@racer.service",
            "app-moon-racer@.service",
            "app-moon-racer@a@b.service",
            r"app-moon\x2fracer.service",
            "run-moon-racer.scope",
        ] {
            assert!(!same_application("moon-racer", Path::new(unit)), "{unit}");
        }
    }

    #[test]
    fn suggestions_rank_whole_names_before_words() {
        let mut targets = Targets {
            manual: true,
            ..Default::default()
        };
        targets.add_hints(["Minecraft Launcher", "Lunar Client", "game", "JAVA.exe"].into_iter());
        let hints = Suggestions::new(&targets).unwrap();
        let group = Path::new(r"app-minecraft\x2dlauncher@abc.service");
        for image in ["minecraft-launcher", "LunarClient.exe", "minecraft-helper"] {
            assert!(hints.matches(image));
        }
        assert!(matches!(
            hints.rank("MinecraftLauncher", group),
            Match::Application
        ));
        assert!(matches!(hints.rank("LunarClient.exe", group), Match::Image));
        assert!(matches!(hints.rank("minecraft-helper", group), Match::Word));
        for unrelated in [
            "minecraft2",
            "other-launcher",
            "client",
            "java",
            "game.exe",
            "lunar*",
        ] {
            assert!(!hints.matches(unrelated), "{unrelated}");
        }
        assert!(targets.names.is_empty());
    }
}
