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
    name: String,
    subname: String,
    #[serde(rename = "type")]
    platform: String,
    free: bool,
    forbid_search: bool,
    search_key: String,
    search_string: String,
}

#[derive(Serialize)]
struct Game {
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

pub fn routes<S: Clone + Send + Sync + 'static>(catalog: Option<Arc<Catalog>>) -> Router<S> {
    let search = catalog.clone();

    Router::new()
        .route(
            "/api/catalog",
            get(move |Query(filters): Query<Filters>| async move {
                let catalog =
                    search.ok_or((StatusCode::SERVICE_UNAVAILABLE, "暂无官方目录快照。"))?;
                if filters.q.chars().count() > 80 {
                    return Err((StatusCode::BAD_REQUEST, "搜索词过长。"));
                }
                Ok(Json(catalog.search(&filters)).into_response())
            }),
        )
        .route(
            "/api/catalog/{id}",
            get(move |RoutePath(id): RoutePath<String>| async move {
                let catalog =
                    catalog.ok_or((StatusCode::SERVICE_UNAVAILABLE, "暂无官方目录快照。"))?;
                let game = catalog
                    .game(&id)
                    .ok_or((StatusCode::NOT_FOUND, "目录中没有这款游戏。"))?;
                Ok::<_, (StatusCode, &str)>(Json(game).into_response())
            }),
        )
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
                        id: game.gid,
                        name: game.name,
                        subtitle: game.subname,
                        platform: game.platform,
                        free: game.free,
                    },
                }
            })
            .collect();
        Ok(Self {
            entries,
            list_timestamp: cache.list_timestamp,
        })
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
