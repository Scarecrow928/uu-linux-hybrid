use std::{
    io::{self, Read},
    path::Path,
    process::Command,
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{Path as RoutePath, Query},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use serde::{Deserialize, Serialize};

const PAGE_SIZE: usize = 20;
const MAX_CATALOG: u64 = 48 * 1024 * 1024;

#[derive(Deserialize)]
struct Cache {
    result: u16,
    array: Vec<CacheGame>,
    #[serde(default)]
    list_timestamp: String,
}

#[derive(Deserialize)]
struct CacheGame {
    gid: String,
    #[serde(default)]
    launcher_gids: serde_json::Value,
    #[serde(default)]
    path: serde_json::Value,
    name: String,
    subname: String,
    #[serde(rename = "type")]
    platform: String,
    free: bool,
    forbid_search: bool,
    search_key: String,
    search_string: String,
    #[serde(default)]
    logo_url: Option<String>,
    #[serde(default)]
    card_url: Option<String>,
}

#[derive(Serialize)]
struct Game {
    #[serde(skip)]
    steam_id: Option<u32>,
    #[serde(skip)]
    search_key: String,
    #[serde(skip_serializing)]
    logo: Option<String>,
    #[serde(skip_serializing)]
    card: Option<String>,
    id: String,
    name: String,
    subtitle: String,
    platform: String,
    free: bool,
}

struct Entry {
    game: Game,
    terms: Vec<String>,
}

pub struct Catalog {
    entries: Vec<Entry>,
    list_timestamp: String,
}

#[derive(Default, Deserialize)]
struct Filters {
    #[serde(default)]
    q: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    free: bool,
    #[serde(default)]
    page: usize,
}

#[derive(Serialize)]
struct GamePage<'a> {
    games: Vec<&'a Game>,
    page: usize,
    pages: usize,
    total: usize,
}

pub fn load(source: &Path) -> io::Result<Arc<Catalog>> {
    Catalog::read(&source.join("cache.data")).map(Arc::new)
}

pub fn routes<S: Clone + Send + Sync + 'static>(
    components: crate::components::Components,
    journal: crate::journal::Journal,
    settings: &'static crate::config::Config,
    writable: bool,
) -> Router<S> {
    let recent = components.clone();
    let pictures = components.clone();
    let images = crate::images::Images::new(settings.cache_dir.join("images"));
    let search = components.clone();

    Router::new()
        .route(
            "/api/recent",
            get(move || async move {
                let catalog = current_catalog(&recent)?;
                let ids = crate::recent::list(&settings.state_dir)
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "无法读取最近加速记录。"))?;
                let games: Vec<_> = ids.iter().filter_map(|id| catalog.game(id)).collect();
                Ok::<_, (StatusCode, &str)>(Json(games).into_response())
            }),
        )
        .route(
            "/api/recent/{id}",
            axum::routing::delete(move |RoutePath(id): RoutePath<String>| async move {
                if !writable {
                    return Err((StatusCode::FORBIDDEN, "请在本机管理最近加速记录。"));
                }
                tokio::task::spawn_blocking(move || {
                    crate::recent::change(&settings.state_dir, &id, false)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or((StatusCode::CONFLICT, "无法移除最近加速记录。"))?;
                journal.notify();
                Ok::<_, (StatusCode, &str)>(StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/api/catalog/{id}/image/{kind}",
            get(
                move |RoutePath((id, kind)): RoutePath<(String, String)>| async move {
                    let catalog = current_catalog(&pictures)?;
                    let game = catalog
                        .game(&id)
                        .ok_or((StatusCode::NOT_FOUND, "未知游戏"))?;
                    let url = match kind.as_str() {
                        "logo" => &game.logo,
                        "card" => &game.card,
                        _ => &None,
                    }
                    .as_deref()
                    .filter(|url| crate::images::allowed(url))
                    .ok_or((StatusCode::NOT_FOUND, "无图片"))?;
                    let (mime, data) = images
                        .get(url.to_owned())
                        .await
                        .map_err(|_| (StatusCode::BAD_GATEWAY, "暂无图片"))?;
                    Ok::<_, (StatusCode, &str)>((
                        [
                            (axum::http::header::CONTENT_TYPE, mime),
                            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                        ],
                        data,
                    ))
                },
            ),
        )
        .route(
            "/api/catalog",
            get(move |Query(filters): Query<Filters>| async move {
                let catalog = current_catalog(&search)?;
                if filters.q.chars().count() > 80 {
                    return Err((StatusCode::BAD_REQUEST, "搜索词过长。"));
                }
                Ok(Json(catalog.search(&filters)).into_response())
            }),
        )
        .route(
            "/api/catalog/{id}",
            get(move |RoutePath(id): RoutePath<String>| async move {
                let catalog = current_catalog(&components)?;
                let game = catalog
                    .game(&id)
                    .ok_or((StatusCode::NOT_FOUND, "目录中没有这款游戏。"))?;
                Ok::<_, (StatusCode, &str)>(Json(game).into_response())
            }),
        )
}

fn current_catalog(
    components: &crate::components::Components,
) -> Result<Arc<Catalog>, (StatusCode, &'static str)> {
    components
        .require()
        .ok()
        .and_then(|component| component.catalog.clone())
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "暂无官方目录快照。"))
}

fn steam_id(launchers: &serde_json::Value, path: Option<&str>) -> Option<u32> {
    fn parse(text: &str) -> Option<u32> {
        let id = text.parse::<u32>().ok()?;
        (id != 0 && id.to_string() == text).then_some(id)
    }
    let field = &launchers["Steam"]["launcher_gid"];
    let primary = field.as_str().and_then(parse).or_else(|| {
        field
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v != 0)
    });
    let fallback = path
        .and_then(|p| p.strip_prefix("steam://rungameid/"))
        .and_then(parse);
    match (primary, fallback) {
        (Some(a), Some(b)) if a != b => {
            tracing::warn!(a, b, "Steam AppID 冲突，跳过 Steam 自动匹配");
            None
        }
        _ => primary.or(fallback),
    }
}

#[test]
fn steam_catalog_identity() {
    use serde_json::json;
    let field = json!({"Steam":{"launcher_gid":"2868840"}});
    let path = Some("steam://rungameid/2868840");
    assert_eq!(steam_id(&field, path), Some(2868840));
    assert_eq!(steam_id(&json!(null), path), Some(2868840));
    assert_eq!(steam_id(&field, Some("steam://rungameid/730")), None);
    for bad in ["0", "+123", "99999999999", "123/", "123?x"] {
        assert_eq!(
            steam_id(&json!(null), Some(&format!("steam://rungameid/{bad}"))),
            None
        );
    }
}

#[test]
fn only_unique_pc_launcher_aliases_are_automatic() {
    let row = |id: &str, terms: &str| {
        serde_json::json!({
            "gid":id,"name":"示例","subname":"","type":"client","free":false,
            "forbid_search":false,"search_key":terms,"search_string":""
        })
    };
    let game = row("one", "Minecraft Launcher;Lunar Client");
    let catalog = |rows| {
        Catalog::from_cache(
            serde_json::from_value(serde_json::json!({
                "result":200,"array":rows
            }))
            .unwrap(),
        )
    };
    let single = catalog(vec![game.clone()]);
    let hints = vec!["Minecraft Launcher".to_string(), "Lunar Client".to_string()];
    assert_eq!(
        single.unique_launcher("one", &hints).as_deref(),
        Some("Minecraft Launcher")
    );
    for duplicate in ["Minecraft-Launcher", "MinecraftLauncher.EXE"] {
        let shared = catalog(vec![game.clone(), row("two", duplicate)]);
        assert_eq!(shared.unique_launcher("one", &hints), None);
    }
    let mut capped = hints.clone();
    capped.resize(uu_linux_hybrid_hostd::protocol::MAX_NAMES, "other".into());
    assert_eq!(single.unique_launcher("one", &capped), None);
    assert_eq!(
        catalog(vec![game]).unique_launcher("one", &["A Launcher".into(), "B Launcher".into()]),
        None
    );
}

impl Catalog {
    pub fn list_timestamp(&self) -> &str {
        &self.list_timestamp
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn name(&self, id: &str) -> Option<&str> {
        self.game(id).map(|game| game.name.as_str())
    }

    pub fn targets(
        &self,
        id: &str,
        profile: &uu_linux_hybrid::acceleration::Profile,
    ) -> uu_linux_hybrid_hostd::protocol::Targets {
        match self.game(id) {
            Some(game) if game.platform == "client" => {
                let mut targets = profile.routing_targets(game.steam_id);
                targets.add_hints(
                    [&game.search_key, &game.name, &game.subtitle]
                        .into_iter()
                        .flat_map(|field| field.split(';')),
                );
                if targets.app.is_none() && targets.manual {
                    targets.launcher = self.unique_launcher(id, &targets.hints);
                }
                targets
            }
            _ => Default::default(),
        }
    }

    fn unique_launcher(&self, id: &str, hints: &[String]) -> Option<String> {
        use uu_linux_hybrid_hostd::protocol::{MAX_NAMES, launcher_alias};
        // At the preview limit we cannot tell whether other aliases were omitted.
        if hints.len() >= MAX_NAMES {
            return None;
        }
        let mut aliases = hints.iter().filter(|s| launcher_alias(s));
        let alias = aliases.next()?;
        if aliases.next().is_some() {
            return None;
        }
        // Catalog search drops punctuation, while hostd strips the .exe suffix.
        let key = normalize(alias);
        let exe = format!("{key}exe");
        if self.entries.iter().any(|e| {
            e.game.platform == "client"
                && e.game.id != id
                && e.terms.iter().any(|term| term == &key || term == &exe)
        }) {
            return None;
        }
        Some(alias.clone())
    }

    fn game(&self, id: &str) -> Option<&Game> {
        self.entries
            .iter()
            .find(|entry| entry.game.id == id)
            .map(|entry| &entry.game)
    }

    fn read(path: &Path) -> io::Result<Self> {
        if path.metadata()?.len() > MAX_CATALOG {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "目录文件过大"));
        }
        let decoded = Command::new("openssl")
            .args([
                "enc",
                "-d",
                "-rc2-ecb",
                "-provider",
                "legacy",
                "-K",
                "75755f6c6f63616c5f63616368655f6b",
                "-in",
            ])
            .arg(path)
            .output()?;
        if !decoded.status.success() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "目录解码失败"));
        }
        let mut bytes = Vec::new();
        flate2::read::ZlibDecoder::new(decoded.stdout.as_slice())
            .take(MAX_CATALOG + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CATALOG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "解压后的目录过大",
            ));
        }
        let cache: Cache = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if cache.result != 200 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "目录快照状态无效",
            ));
        }
        Ok(Self::from_cache(cache))
    }

    fn from_cache(cache: Cache) -> Self {
        let entries = cache
            .array
            .into_iter()
            .filter(|game| !game.forbid_search)
            .map(|game| {
                let mut terms = [
                    &game.name,
                    &game.subname,
                    &game.gid,
                    &game.search_key,
                    &game.search_string,
                ]
                .into_iter()
                .flat_map(|text| text.split(';'))
                .map(normalize)
                .filter(|term| !term.is_empty())
                .collect::<Vec<_>>();
                // Keep the name first so an exact title outranks an exact alias.
                if let Some((name, aliases)) = terms.split_first_mut() {
                    aliases.sort_unstable();
                    let name = name.clone();
                    terms.dedup();
                    if let Some(position) = terms[1..].iter().position(|alias| *alias == name) {
                        terms.remove(position + 1);
                    }
                }
                Entry {
                    terms,
                    game: Game {
                        steam_id: (game.platform == "client")
                            .then(|| steam_id(&game.launcher_gids, game.path.as_str()))
                            .flatten(),
                        id: game.gid,
                        search_key: game.search_key,
                        logo: game.logo_url,
                        card: game.card_url,
                        name: game.name,
                        subtitle: game.subname,
                        platform: game.platform,
                        free: game.free,
                    },
                }
            })
            .collect();
        Self {
            entries,
            list_timestamp: cache.list_timestamp,
        }
    }

    fn search(&self, filters: &Filters) -> GamePage<'_> {
        let q = normalize(&filters.q);
        let words: Vec<_> = filters
            .q
            .split_whitespace()
            .map(normalize)
            .filter(|term| !term.is_empty())
            .collect();
        let mut matches: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| filters.platform.is_empty() || entry.game.platform == filters.platform)
            .filter(|entry| !filters.free || entry.game.free)
            .filter_map(|entry| entry.rank(&q, &words).map(|rank| (rank, &entry.game)))
            .collect();
        // Stable sort retains the cache order for equally strong matches.
        matches.sort_by_key(|(rank, _)| *rank);
        let total = matches.len();
        let pages = total.div_ceil(PAGE_SIZE).max(1);
        let page = filters.page.clamp(1, pages);
        let games = matches
            .into_iter()
            .skip((page - 1) * PAGE_SIZE)
            .take(PAGE_SIZE)
            .map(|(_, game)| game)
            .collect();
        GamePage {
            games,
            page,
            pages,
            total,
        }
    }
}

impl Entry {
    fn rank(&self, query: &str, words: &[String]) -> Option<u8> {
        if query.is_empty() || self.terms.first().is_some_and(|name| name == query) {
            Some(0)
        } else if self.terms.iter().any(|term| term == query) {
            Some(1)
        } else if self.terms.iter().any(|term| term.starts_with(query)) {
            Some(2)
        } else if self.terms.iter().any(|term| term.contains(query))
            || (words.len() > 1
                && words
                    .iter()
                    .all(|word| self.terms.iter().any(|term| term.contains(word))))
        {
            Some(3)
        } else if query.chars().count() >= 3 && self.terms.iter().any(|term| fuzzy(query, term)) {
            Some(4)
        } else {
            None
        }
    }
}

fn normalize(text: &str) -> String {
    text.chars()
        .map(|character| {
            if ('\u{ff01}'..='\u{ff5e}').contains(&character) {
                char::from_u32(u32::from(character) - 0xfee0).unwrap_or(character)
            } else {
                character
            }
        })
        .filter(|character| character.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn fuzzy(query: &str, term: &str) -> bool {
    let length = query.chars().count();
    if term.chars().count() > length + 3 {
        return false;
    }
    let mut letters = term.chars();
    if query
        .chars()
        .all(|character| letters.by_ref().any(|letter| letter == character))
    {
        return true;
    }
    if length < 4 || length != term.chars().count() {
        return false;
    }
    let mut differences = query
        .chars()
        .zip(term.chars())
        .enumerate()
        .filter(|(_, (expected, actual))| expected != actual);
    let Some((left, (a, b))) = differences.next() else {
        return true;
    };
    let Some((right, (c, d))) = differences.next() else {
        return true;
    };
    right == left + 1 && a == d && b == c && differences.next().is_none()
}
