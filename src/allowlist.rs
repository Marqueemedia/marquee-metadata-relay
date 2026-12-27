use std::collections::{BTreeMap, BTreeSet};

use url::form_urlencoded;

use crate::cache::unix_now;

/// Bump whenever canonical cache key format or SQLite table layout changes so old L2 rows rebuild cleanly.
pub const CACHE_SCHEMA_VERSION: u32 = 3;

/// Caching TTL policy for a matched metadata route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachePolicy {
    /// Seconds the response is considered fresh in origin cache.
    pub fresh_ttl_secs: u64,
    /// Additional seconds after `fresh_ttl_secs` during which stale data can be served
    /// while revalidating in the background (or if upstream fails).
    pub swr_ttl_secs: u64,
    /// `s-maxage` value emitted for Cloudflare edge CDN caching.
    pub edge_s_maxage_secs: u64,
    /// Browser/client `max-age` hint.
    pub client_max_age_secs: u64,
    /// Negative cache TTL for upstream 404 responses.
    pub negative_404_ttl_secs: u64,
    /// Whether entries under this policy should persist in SQLite L2 (false = L1 RAM only).
    pub persist_l2: bool,
}

impl CachePolicy {
    pub const CONFIGURATION: Self = Self {
        fresh_ttl_secs: 24 * 3600,
        swr_ttl_secs: 7 * 24 * 3600,
        edge_s_maxage_secs: 24 * 3600,
        client_max_age_secs: 3600,
        negative_404_ttl_secs: 3600,
        persist_l2: true,
    };

    /// Extended policy for older catalog movies (> 1 year old) and ended/canceled TV series.
    pub const IMMUTABLE_7D: Self = Self {
        fresh_ttl_secs: 7 * 24 * 3600,
        swr_ttl_secs: 30 * 24 * 3600,
        edge_s_maxage_secs: 24 * 3600,
        client_max_age_secs: 3600,
        negative_404_ttl_secs: 6 * 3600,
        persist_l2: true,
    };

    pub const DETAIL_24H: Self = Self {
        fresh_ttl_secs: 24 * 3600,
        swr_ttl_secs: 7 * 24 * 3600,
        edge_s_maxage_secs: 6 * 3600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 6 * 3600,
        persist_l2: true,
    };

    pub const DETAIL_12H: Self = Self {
        fresh_ttl_secs: 12 * 3600,
        swr_ttl_secs: 7 * 24 * 3600,
        edge_s_maxage_secs: 4 * 3600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 6 * 3600,
        persist_l2: true,
    };

    pub const DISCOVER_2H: Self = Self {
        fresh_ttl_secs: 2 * 3600,
        swr_ttl_secs: 24 * 3600,
        edge_s_maxage_secs: 3600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 1800,
        persist_l2: true,
    };

    /// High-cardinality discover queries stay in L1 RAM only so arbitrary filter combinations never churn SQLite L2.
    pub const DISCOVER_L1_2H: Self = Self {
        fresh_ttl_secs: 2 * 3600,
        swr_ttl_secs: 24 * 3600,
        edge_s_maxage_secs: 3600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 1800,
        persist_l2: false,
    };

    /// Search responses stay in L1 RAM only so one-off queries/typos never churn SQLite L2.
    pub const SEARCH_L1_2H: Self = Self {
        fresh_ttl_secs: 2 * 3600,
        swr_ttl_secs: 24 * 3600,
        edge_s_maxage_secs: 3600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 1800,
        persist_l2: false,
    };

    /// 15-minute `/v4/updates` buckets expire in 75m total, so keep them in L1 RAM only to avoid disk churn.
    pub const UPDATES_15M: Self = Self {
        fresh_ttl_secs: 900,
        swr_ttl_secs: 3600,
        edge_s_maxage_secs: 600,
        client_max_age_secs: 300,
        negative_404_ttl_secs: 300,
        persist_l2: false,
    };

    pub fn cache_control_header(
        &self,
        status_code: u16,
        is_stale: bool,
        is_stale_if_error: bool,
        is_private: bool,
        remaining_fresh_secs: Option<u64>,
    ) -> String {
        if is_private {
            return "private, no-store".to_string();
        }
        if is_stale_if_error {
            return "public, max-age=60, s-maxage=60".to_string();
        }
        if is_stale {
            return "public, max-age=30, s-maxage=30".to_string();
        }
        if status_code == 404 {
            let s_maxage = remaining_fresh_secs
                .map(|rem| rem.min(self.negative_404_ttl_secs).max(60))
                .unwrap_or(self.negative_404_ttl_secs);
            return format!("public, max-age=300, s-maxage={s_maxage}");
        }
        let s_maxage = remaining_fresh_secs
            .map(|rem| rem.min(self.edge_s_maxage_secs).max(60))
            .unwrap_or(self.edge_s_maxage_secs);
        let client_max_age = self.client_max_age_secs.min(s_maxage);
        format!(
            "public, max-age={client_max_age}, s-maxage={s_maxage}, stale-while-revalidate={}, stale-if-error={}",
            self.swr_ttl_secs, self.swr_ttl_secs
        )
    }
}

/// Low-cardinality route family label for Prometheus / Grafana per-endpoint monitoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RouteFamily {
    Configuration = 0,
    MovieDetail = 1,
    MovieUpcoming = 2,
    MovieRecommendations = 3,
    TvDetail = 4,
    TvSeason = 5,
    TvEpisodeGroups = 6,
    TvEpisodeGroup = 7,
    TvRecommendations = 8,
    Collection = 9,
    Find = 10,
    Person = 11,
    TmdbSearch = 12,
    Trending = 13,
    Discover = 14,
    TvdbLanguages = 15,
    SeriesExtended = 16,
    SeriesEpisodes = 17,
    TvdbSearch = 18,
    RemoteId = 19,
    Updates = 20,
    MovieChart = 21,
    TvChart = 22,
    List = 23,
}

impl RouteFamily {
    pub const COUNT: usize = 24;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Configuration,
        Self::MovieDetail,
        Self::MovieUpcoming,
        Self::MovieRecommendations,
        Self::TvDetail,
        Self::TvSeason,
        Self::TvEpisodeGroups,
        Self::TvEpisodeGroup,
        Self::TvRecommendations,
        Self::Collection,
        Self::Find,
        Self::Person,
        Self::TmdbSearch,
        Self::Trending,
        Self::Discover,
        Self::TvdbLanguages,
        Self::SeriesExtended,
        Self::SeriesEpisodes,
        Self::TvdbSearch,
        Self::RemoteId,
        Self::Updates,
        Self::MovieChart,
        Self::TvChart,
        Self::List,
    ];

    pub const fn provider(self) -> &'static str {
        match self {
            Self::Configuration
            | Self::MovieDetail
            | Self::MovieUpcoming
            | Self::MovieRecommendations
            | Self::MovieChart
            | Self::TvDetail
            | Self::TvSeason
            | Self::TvEpisodeGroups
            | Self::TvEpisodeGroup
            | Self::TvRecommendations
            | Self::TvChart
            | Self::Collection
            | Self::List
            | Self::Find
            | Self::Person
            | Self::TmdbSearch
            | Self::Trending
            | Self::Discover => "tmdb",
            Self::TvdbLanguages
            | Self::SeriesExtended
            | Self::SeriesEpisodes
            | Self::TvdbSearch
            | Self::RemoteId
            | Self::Updates => "tvdb",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::MovieDetail => "movie_detail",
            Self::MovieUpcoming => "movie_upcoming",
            Self::MovieRecommendations => "movie_recommendations",
            Self::MovieChart => "movie_chart",
            Self::TvDetail => "tv_detail",
            Self::TvSeason => "tv_season",
            Self::TvEpisodeGroups => "tv_episode_groups",
            Self::TvEpisodeGroup => "tv_episode_group",
            Self::TvRecommendations => "tv_recommendations",
            Self::TvChart => "tv_chart",
            Self::Collection => "collection",
            Self::List => "list",
            Self::Find => "find",
            Self::Person => "person",
            Self::TmdbSearch => "search",
            Self::Trending => "trending",
            Self::Discover => "discover",
            Self::TvdbLanguages => "languages",
            Self::SeriesExtended => "series_extended",
            Self::SeriesEpisodes => "series_episodes",
            Self::TvdbSearch => "search",
            Self::RemoteId => "remoteid",
            Self::Updates => "updates",
        }
    }

    /// Returns `true` for high-cardinality search/discover endpoints subject to stricter per-IP limits.
    pub const fn is_high_cardinality(self) -> bool {
        matches!(self, Self::TmdbSearch | Self::Discover | Self::TvdbSearch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRequest {
    /// Normalized path starting with `/` (without `/3` or `/v4` prefix), e.g. `/movie/438631`.
    pub upstream_path: String,
    /// Sorted, validated `(key, value)` query pairs to forward upstream.
    pub query_pairs: Vec<(String, String)>,
    /// Canonical cache key string, e.g. `/movie/438631?append_to_response=credits,external_ids&language=en-US`.
    pub cache_key: String,
    /// Cache TTL policy for this route.
    pub policy: CachePolicy,
    /// Low-cardinality route family for Prometheus / Grafana telemetry.
    pub route_family: RouteFamily,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistError {
    NotFound(&'static str),
    BadRequest(String),
}

const ALLOWED_MOVIE_APPEND_TOKENS: &[&str] = &[
    "alternative_titles",
    "credits",
    "external_ids",
    "release_dates",
];
const ALLOWED_TV_APPEND_TOKENS: &[&str] = &[
    "aggregate_credits",
    "alternative_titles",
    "content_ratings",
    "credits",
    "external_ids",
];
const ALLOWED_PERSON_APPEND_TOKENS: &[&str] = &["combined_credits", "external_ids"];

const ALLOWED_EXTERNAL_SOURCES: &[&str] = &["imdb_id", "tvdb_id"];

const ALLOWED_SORT_BY: &[&str] = &[
    "popularity.desc",
    "popularity.asc",
    "primary_release_date.desc",
    "primary_release_date.asc",
    "first_air_date.desc",
    "first_air_date.asc",
    "vote_average.desc",
    "vote_count.desc",
];

const ALLOWED_TVDB_SEASON_TYPES: &[&str] = &[
    "default",
    "official",
    "dvd",
    "absolute",
    "alternate",
    "regional",
    "altdvd",
    "alttwo",
];
const ALLOWED_TVDB_META_TOKENS: &[&str] = &["translations", "episodes"];
const ALLOWED_TVDB_UPDATE_ACTIONS: &[&str] = &["create", "update", "delete"];
const ALLOWED_TVDB_UPDATE_TYPES: &[&str] = &["series", "episodes", "seasons"];

// Standard sorted ISO-639-1 two-letter language codes for binary_search validation.
const ISO_639_1_CODES: &[&str] = &[
    "aa", "ab", "ae", "af", "ak", "am", "an", "ar", "as", "av", "ay", "az", "ba", "be", "bg", "bh",
    "bi", "bm", "bn", "bo", "br", "bs", "ca", "ce", "ch", "co", "cr", "cs", "cu", "cv", "cy", "da",
    "de", "dv", "dz", "ee", "el", "en", "eo", "es", "et", "eu", "fa", "ff", "fi", "fj", "fo", "fr",
    "fy", "ga", "gd", "gl", "gn", "gu", "gv", "ha", "he", "hi", "ho", "hr", "ht", "hu", "hy", "hz",
    "ia", "id", "ie", "ig", "ii", "ik", "io", "is", "it", "iu", "ja", "jv", "ka", "kg", "ki", "kj",
    "kk", "kl", "km", "kn", "ko", "kr", "ks", "ku", "kv", "kw", "ky", "la", "lb", "lg", "li", "ln",
    "lo", "lt", "lu", "lv", "mg", "mh", "mi", "mk", "ml", "mn", "mr", "ms", "mt", "my", "na", "nb",
    "nd", "ne", "ng", "nl", "nn", "no", "nr", "nv", "ny", "oc", "oj", "om", "or", "os", "pa", "pi",
    "pl", "ps", "pt", "qu", "rm", "rn", "ro", "ru", "rw", "sa", "sc", "sd", "se", "sg", "si", "sk",
    "sl", "sm", "sn", "so", "sq", "sr", "ss", "st", "su", "sv", "sw", "ta", "te", "tg", "th", "ti",
    "tk", "tl", "tn", "to", "tr", "ts", "tt", "tw", "ty", "ug", "uk", "ur", "uz", "ve", "vi", "vo",
    "wa", "wo", "xh", "yi", "yo", "za", "zh", "zu",
];

// Sorted 3-letter ISO-639-2 / BCP-47 language codes used by TMDB.
const TMDB_ISO_639_3_CODES: &[&str] = &["ast", "cmn", "cnr", "fil", "haw", "pap", "sco", "yue"];

// Sorted ISO-15924 script subtags allowed in BCP-47 language tags.
const ALLOWED_BCP47_SCRIPTS: &[&str] = &[
    "Arab", "Cyrl", "Deva", "Grek", "Hans", "Hant", "Hebr", "Kana", "Kore", "Latn", "Thai",
];

// Sorted ISO-639-2/B+T 3-letter codes used by TheTVDB v4.
const TVDB_ISO_639_2_CODES: &[&str] = &[
    "afr", "alb", "amh", "ara", "arm", "aze", "baq", "bel", "ben", "bos", "bul", "bur", "cat",
    "ces", "chi", "cmn", "cym", "cze", "dan", "deu", "dut", "ell", "eng", "epo", "est", "eus",
    "fas", "fil", "fin", "fra", "fre", "geo", "ger", "gla", "gle", "glg", "gre", "guj", "heb",
    "hin", "hrv", "hun", "hye", "ice", "ind", "isl", "ita", "jpn", "kan", "kat", "kaz", "khm",
    "kor", "lao", "lat", "lav", "lit", "mac", "mal", "mar", "may", "mkd", "mlt", "mon", "msa",
    "mya", "nep", "nld", "nno", "nob", "nor", "pan", "per", "pol", "por", "ron", "rum", "rus",
    "sin", "slk", "slo", "slv", "som", "spa", "sqi", "srp", "swa", "swe", "tam", "tel", "tgl",
    "tha", "tur", "ukr", "und", "urd", "uzb", "vie", "wel", "xho", "yue", "zho", "zul",
];

// Sorted official TVDB 4-letter language tags.
const TVDB_4_LETTER_LANGS: &[&str] = &["pobr", "ptbr", "zhcn", "zhtw"];
/// Floor `/v4/updates?since=` timestamps to 15-minute buckets so all Marquee instances share cache entries.
const TVDB_UPDATES_SINCE_BUCKET_SECS: i64 = 900;
/// Maximum historical age accepted for `/v4/updates?since=` (90 days) to prevent `since=0` / cache-busting.
const TVDB_UPDATES_MAX_AGE_SECS: i64 = 90 * 24 * 3600;
/// Maximum future clock skew tolerated on `/v4/updates?since=` (1 hour; clamped to `now`).
const TVDB_UPDATES_MAX_FUTURE_SKEW_SECS: i64 = 3600;
/// Reject absurdly large raw query strings before parsing to prevent CPU churn from garbage params.
const MAX_RAW_QUERY_BYTES: usize = 2048;

/// Validates and canonicalizes a TMDB v3 path (without the leading `/3`) and raw query string.
pub fn canonicalize_tmdb_request(
    raw_path: &str,
    raw_query: Option<&str>,
) -> Result<CanonicalRequest, AllowlistError> {
    if let Some(qs) = raw_query
        && qs.len() > MAX_RAW_QUERY_BYTES
    {
        return Err(AllowlistError::BadRequest(
            "Query string exceeds maximum length".to_string(),
        ));
    }
    let trimmed = raw_path.trim_matches('/');
    let segments: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    let (upstream_path, allowed_params, allowed_append, policy, route_family): (
        String,
        &[&str],
        &[&str],
        CachePolicy,
        RouteFamily,
    ) = match segments.as_slice() {
        ["configuration"] => (
            "/configuration".to_string(),
            &[],
            &[],
            CachePolicy::CONFIGURATION,
            RouteFamily::Configuration,
        ),
        [
            "movie",
            chart @ ("popular" | "upcoming" | "top_rated" | "now_playing"),
        ] => (
            format!("/movie/{chart}"),
            &["language", "region", "page"],
            &[],
            CachePolicy::DISCOVER_2H,
            if *chart == "upcoming" {
                RouteFamily::MovieUpcoming
            } else {
                RouteFamily::MovieChart
            },
        ),
        ["movie", id] => {
            let id = parse_positive_i32(id, "movie id")?;
            (
                format!("/movie/{id}"),
                &["append_to_response", "language"],
                ALLOWED_MOVIE_APPEND_TOKENS,
                CachePolicy::DETAIL_24H,
                RouteFamily::MovieDetail,
            )
        }
        ["movie", id, "recommendations"] => {
            let id = parse_positive_i32(id, "movie id")?;
            (
                format!("/movie/{id}/recommendations"),
                &["language", "page"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::MovieRecommendations,
            )
        }
        [
            "tv",
            chart @ ("popular" | "top_rated" | "on_the_air" | "airing_today"),
        ] => (
            format!("/tv/{chart}"),
            &["language", "page"],
            &[],
            CachePolicy::DISCOVER_2H,
            RouteFamily::TvChart,
        ),
        ["tv", "episode_group", group_id] => {
            let clean_id = validate_token_id(group_id, "episode group id")?;
            (
                format!("/tv/episode_group/{clean_id}"),
                &["language"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::TvEpisodeGroup,
            )
        }
        ["tv", id] => {
            let id = parse_positive_i32(id, "tv id")?;
            (
                format!("/tv/{id}"),
                &["append_to_response", "language"],
                ALLOWED_TV_APPEND_TOKENS,
                CachePolicy::DETAIL_12H,
                RouteFamily::TvDetail,
            )
        }
        ["tv", id, "season", season] => {
            let id = parse_positive_i32(id, "tv id")?;
            let season = parse_bounded_non_negative_i32(season, "season number", 2100)?;
            (
                format!("/tv/{id}/season/{season}"),
                &["language"],
                &[],
                CachePolicy::DETAIL_12H,
                RouteFamily::TvSeason,
            )
        }
        ["tv", id, "episode_groups"] => {
            let id = parse_positive_i32(id, "tv id")?;
            (
                format!("/tv/{id}/episode_groups"),
                &["language"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::TvEpisodeGroups,
            )
        }
        ["tv", id, "recommendations"] => {
            let id = parse_positive_i32(id, "tv id")?;
            (
                format!("/tv/{id}/recommendations"),
                &["language", "page"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::TvRecommendations,
            )
        }
        ["collection", id] => {
            let id = parse_positive_i32(id, "collection id")?;
            (
                format!("/collection/{id}"),
                &["language"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::Collection,
            )
        }
        ["list", id] => {
            let id = parse_positive_i32(id, "list id")?;
            (
                format!("/list/{id}"),
                &["language", "page"],
                &[],
                CachePolicy::DISCOVER_2H,
                RouteFamily::List,
            )
        }
        ["find", external_id] => {
            let clean_id = validate_token_id(external_id, "external id")?;
            (
                format!("/find/{clean_id}"),
                &["external_source", "language"],
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::Find,
            )
        }
        ["person", id] => {
            let id = parse_positive_i32(id, "person id")?;
            (
                format!("/person/{id}"),
                &["append_to_response", "language"],
                ALLOWED_PERSON_APPEND_TOKENS,
                CachePolicy::DETAIL_24H,
                RouteFamily::Person,
            )
        }
        ["search", kind @ ("movie" | "tv" | "multi" | "person")] => {
            let params: &[&str] = match *kind {
                "movie" => &[
                    "query",
                    "language",
                    "include_adult",
                    "region",
                    "primary_release_year",
                    "page",
                ],
                "tv" => &[
                    "query",
                    "language",
                    "include_adult",
                    "first_air_date_year",
                    "page",
                ],
                "multi" | "person" => &["query", "language", "include_adult", "page"],
                _ => unreachable!(),
            };
            (
                format!("/search/{kind}"),
                params,
                &[],
                CachePolicy::SEARCH_L1_2H,
                RouteFamily::TmdbSearch,
            )
        }
        ["trending", media @ ("all" | "tv"), "week"] => (
            format!("/trending/{media}/week"),
            &["language", "page"],
            &[],
            CachePolicy::DISCOVER_2H,
            RouteFamily::Trending,
        ),
        ["discover", "movie"] => (
            "/discover/movie".to_string(),
            &[
                "language",
                "region",
                "include_adult",
                "page",
                "with_release_type",
                "release_date.lte",
                "release_date.gte",
                "sort_by",
                "vote_count.gte",
                "with_companies",
                "with_keywords",
            ],
            &[],
            CachePolicy::DISCOVER_L1_2H,
            RouteFamily::Discover,
        ),
        ["discover", "tv"] => (
            "/discover/tv".to_string(),
            &[
                "language",
                "include_adult",
                "page",
                "sort_by",
                "vote_count.gte",
                "with_companies",
                "with_keywords",
            ],
            &[],
            CachePolicy::DISCOVER_L1_2H,
            RouteFamily::Discover,
        ),
        _ => {
            return Err(AllowlistError::NotFound(
                "Endpoint not allowed on this relay",
            ));
        }
    };

    // Parse and filter query parameters; BTreeMap guarantees deterministic key ordering.
    let mut normalized = BTreeMap::<String, String>::new();
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            let key = k.as_ref();
            // Always ignore client api_key and any parameter outside the route's allowlist.
            if key == "api_key" || !allowed_params.contains(&key) {
                continue;
            }
            match normalize_param(key, v.as_ref(), allowed_append)? {
                Some(clean_val) => {
                    normalized.insert(key.to_string(), clean_val);
                }
                None => {
                    normalized.remove(key);
                }
            }
        }
    }

    let mut upstream_path = upstream_path;
    // Require `query` on `/search/*` and validate `/find/{external_id}` format against `external_source`.
    if upstream_path.starts_with("/search/") && !normalized.contains_key("query") {
        return Err(AllowlistError::BadRequest(
            "Missing required 'query' parameter".to_string(),
        ));
    }
    if let Some(ext_id) = upstream_path.strip_prefix("/find/") {
        let Some(source) = normalized.get("external_source").map(String::as_str) else {
            return Err(AllowlistError::BadRequest(
                "Missing required 'external_source' parameter".to_string(),
            ));
        };
        match source {
            "imdb_id" => {
                if !is_valid_imdb_id(ext_id) {
                    return Err(AllowlistError::BadRequest(
                        "Invalid IMDb external_id (expected tt followed by 6-10 digits)"
                            .to_string(),
                    ));
                }
            }
            "tvdb_id" => {
                let parsed_tvdb = parse_positive_i32(ext_id, "tvdb external id")?;
                upstream_path = format!("/find/{parsed_tvdb}");
            }
            _ => {}
        }
    }

    let query_pairs: Vec<(String, String)> = normalized.into_iter().collect();
    let cache_key = if query_pairs.is_empty() {
        upstream_path.clone()
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &query_pairs {
            ser.append_pair(k, v);
        }
        format!("{}?{}", upstream_path, ser.finish())
    };

    Ok(CanonicalRequest {
        upstream_path,
        query_pairs,
        cache_key,
        policy,
        route_family,
    })
}

/// Validates and canonicalizes a TVDB v4 path (without the leading `/v4`) and raw query string.
///
/// Cache keys are prefixed with `tvdb:` so they never collide with TMDB L1/L2 entries.
pub fn canonicalize_tvdb_request(
    raw_path: &str,
    raw_query: Option<&str>,
) -> Result<CanonicalRequest, AllowlistError> {
    canonicalize_tvdb_request_at(raw_path, raw_query, unix_now())
}

/// Deterministic variant of [`canonicalize_tvdb_request`] accepting the current Unix timestamp.
pub fn canonicalize_tvdb_request_at(
    raw_path: &str,
    raw_query: Option<&str>,
    now_unix: i64,
) -> Result<CanonicalRequest, AllowlistError> {
    if let Some(qs) = raw_query
        && qs.len() > MAX_RAW_QUERY_BYTES
    {
        return Err(AllowlistError::BadRequest(
            "Query string exceeds maximum length".to_string(),
        ));
    }
    let trimmed = raw_path.trim_matches('/');
    let segments: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    let mut is_episodes_route = false;
    let (upstream_path, allowed_params, policy, route_family): (
        String,
        &[&str],
        CachePolicy,
        RouteFamily,
    ) = match segments.as_slice() {
        ["languages"] => (
            "/languages".to_string(),
            &[],
            CachePolicy::CONFIGURATION,
            RouteFamily::TvdbLanguages,
        ),
        ["series", id, "extended"] => {
            let id = parse_positive_i32(id, "series id")?;
            (
                format!("/series/{id}/extended"),
                &["meta", "short"],
                CachePolicy::DETAIL_12H,
                RouteFamily::SeriesExtended,
            )
        }
        ["series", id, "episodes", season_type] => {
            is_episodes_route = true;
            let id = parse_positive_i32(id, "series id")?;
            let clean_type = validate_tvdb_season_type(season_type)?;
            (
                format!("/series/{id}/episodes/{clean_type}"),
                &["page", "season", "episodeNumber", "airDate"],
                CachePolicy::DETAIL_12H,
                RouteFamily::SeriesEpisodes,
            )
        }
        ["series", id, "episodes", season_type, lang] => {
            is_episodes_route = true;
            let id = parse_positive_i32(id, "series id")?;
            let clean_type = validate_tvdb_season_type(season_type)?;
            let clean_lang = validate_tvdb_lang(lang)?;
            (
                format!("/series/{id}/episodes/{clean_type}/{clean_lang}"),
                &["page"],
                CachePolicy::DETAIL_12H,
                RouteFamily::SeriesEpisodes,
            )
        }
        ["search"] => (
            "/search".to_string(),
            &[
                "query",
                "q",
                "type",
                "year",
                "limit",
                "offset",
                "primaryLanguage",
            ],
            CachePolicy::SEARCH_L1_2H,
            RouteFamily::TvdbSearch,
        ),
        ["search", "remoteid", remote_id] => {
            let clean_id = validate_token_id(remote_id, "remote id")?;
            (
                format!("/search/remoteid/{clean_id}"),
                &[],
                CachePolicy::DETAIL_24H,
                RouteFamily::RemoteId,
            )
        }
        ["updates"] => (
            "/updates".to_string(),
            &["since", "type", "action", "page"],
            CachePolicy::UPDATES_15M,
            RouteFamily::Updates,
        ),
        _ => {
            return Err(AllowlistError::NotFound(
                "Endpoint not allowed on this relay",
            ));
        }
    };

    let mut normalized = BTreeMap::<String, String>::new();
    let mut legacy_q: Option<String> = None;
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            let key = k.as_ref();
            if key == "apikey" || key == "token" || !allowed_params.contains(&key) {
                continue;
            }
            if key == "q" {
                match normalize_tvdb_param(&upstream_path, "query", v.as_ref(), now_unix)? {
                    Some(clean_val) => legacy_q = Some(clean_val),
                    None => legacy_q = None,
                }
                continue;
            }
            match normalize_tvdb_param(&upstream_path, key, v.as_ref(), now_unix)? {
                Some(clean_val) => {
                    normalized.insert(key.to_string(), clean_val);
                }
                None => {
                    normalized.remove(key);
                }
            }
        }
    }

    if upstream_path == "/search" {
        if !normalized.contains_key("query")
            && let Some(q_val) = legacy_q
        {
            normalized.insert("query".to_string(), q_val);
        }
        if !normalized.contains_key("query") {
            return Err(AllowlistError::BadRequest(
                "Missing required 'query' parameter".to_string(),
            ));
        }
        // Always scope TVDB search through this relay to `type=series`.
        normalized
            .entry("type".to_string())
            .or_insert_with(|| "series".to_string());
    }

    let mut policy = policy;
    if is_episodes_route {
        // TVDB v4 OpenAPI marks `page` (0-indexed) as required; normalize missing `page` -> `0`
        // so omitted and explicit `page=0` share a single cache entry.
        normalized
            .entry("page".to_string())
            .or_insert_with(|| "0".to_string());
        // Filtered episode queries (season/episodeNumber/airDate) are high-cardinality; keep L1-only.
        if normalized.contains_key("season")
            || normalized.contains_key("episodeNumber")
            || normalized.contains_key("airDate")
        {
            policy.persist_l2 = false;
        }
    }

    if upstream_path == "/updates" {
        if !normalized.contains_key("since") {
            return Err(AllowlistError::BadRequest(
                "Missing required 'since' parameter".to_string(),
            ));
        }
        normalized
            .entry("type".to_string())
            .or_insert_with(|| "series".to_string());
        normalized
            .entry("page".to_string())
            .or_insert_with(|| "0".to_string());
    }

    let query_pairs: Vec<(String, String)> = normalized.into_iter().collect();
    let cache_key = if query_pairs.is_empty() {
        format!("tvdb:{upstream_path}")
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &query_pairs {
            ser.append_pair(k, v);
        }
        format!("tvdb:{}?{}", upstream_path, ser.finish())
    };

    Ok(CanonicalRequest {
        upstream_path,
        query_pairs,
        cache_key,
        policy,
        route_family,
    })
}

fn validate_tvdb_season_type(raw: &str) -> Result<String, AllowlistError> {
    let low = raw.trim().to_ascii_lowercase();
    if !ALLOWED_TVDB_SEASON_TYPES.contains(&low.as_str()) {
        return Err(AllowlistError::BadRequest(format!(
            "Unsupported TVDB season_type '{raw}'"
        )));
    }
    Ok(low)
}

fn validate_tvdb_lang(raw: &str) -> Result<String, AllowlistError> {
    let low = raw.trim().to_ascii_lowercase();
    let valid = match low.len() {
        2 => ISO_639_1_CODES.binary_search(&low.as_str()).is_ok(),
        3 => TVDB_ISO_639_2_CODES.binary_search(&low.as_str()).is_ok(),
        4 => TVDB_4_LETTER_LANGS.binary_search(&low.as_str()).is_ok(),
        _ => false,
    };
    if !valid {
        return Err(AllowlistError::BadRequest(format!(
            "Invalid TVDB language code '{raw}'"
        )));
    }
    Ok(low)
}

fn normalize_tvdb_param(
    upstream_path: &str,
    key: &str,
    raw: &str,
    now_unix: i64,
) -> Result<Option<String>, AllowlistError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(AllowlistError::BadRequest(format!(
            "Invalid value for parameter '{key}'"
        )));
    }

    match key {
        "meta" => {
            let low = trimmed.to_ascii_lowercase();
            if !ALLOWED_TVDB_META_TOKENS.contains(&low.as_str()) {
                return Err(AllowlistError::BadRequest(format!(
                    "Unsupported TVDB meta value '{trimmed}'"
                )));
            }
            Ok(Some(low))
        }
        "short" => match trimmed.to_ascii_lowercase().as_str() {
            "true" => Ok(Some("true".to_string())),
            // `short=false` is TVDB's default; omit so `short=false` and omitted share one cache key.
            "false" => Ok(None),
            _ => Err(AllowlistError::BadRequest(
                "Invalid 'short' parameter".to_string(),
            )),
        },
        "page" => {
            let page: u32 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest("Invalid 'page' parameter".to_string()))?;
            let max_page = if upstream_path == "/updates" { 20 } else { 49 };
            if page > max_page {
                return Err(AllowlistError::BadRequest(format!(
                    "'page' must be between 0 and {max_page}"
                )));
            }
            Ok(Some(page.to_string()))
        }
        "season" => {
            let val = parse_bounded_non_negative_i32(trimmed, key, 2100)?;
            Ok(Some(val.to_string()))
        }
        "episodeNumber" => {
            let val = parse_bounded_non_negative_i32(trimmed, key, 5000)?;
            Ok(Some(val.to_string()))
        }
        "airDate" => {
            if !is_iso_date(trimmed) {
                return Err(AllowlistError::BadRequest(
                    "Invalid 'airDate' parameter (expected YYYY-MM-DD)".to_string(),
                ));
            }
            Ok(Some(trimmed.to_string()))
        }
        "query" => {
            let collapsed = trimmed
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            if collapsed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(collapsed))
            }
        }
        "primaryLanguage" => Ok(Some(validate_tvdb_lang(trimmed)?)),
        "type" => {
            let low = trimmed.to_ascii_lowercase();
            if upstream_path == "/updates" {
                if !ALLOWED_TVDB_UPDATE_TYPES.contains(&low.as_str()) {
                    return Err(AllowlistError::BadRequest(format!(
                        "Unsupported TVDB updates type '{trimmed}' (allowed: series, episodes, seasons)"
                    )));
                }
            } else if low != "series" {
                return Err(AllowlistError::BadRequest(format!(
                    "Unsupported TVDB type '{trimmed}' (only 'series' is allowed)"
                )));
            }
            Ok(Some(low))
        }
        "year" => {
            let year: i32 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest("Invalid 'year' parameter".to_string()))?;
            if !(1870..=2100).contains(&year) {
                return Err(AllowlistError::BadRequest(
                    "'year' out of valid range".to_string(),
                ));
            }
            Ok(Some(year.to_string()))
        }
        "limit" => {
            let limit: u32 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest("Invalid 'limit' parameter".to_string()))?;
            if !(1..=50).contains(&limit) {
                return Err(AllowlistError::BadRequest(
                    "'limit' must be between 1 and 50".to_string(),
                ));
            }
            Ok(Some(limit.to_string()))
        }
        "offset" => {
            let offset: u32 = trimmed.parse().map_err(|_| {
                AllowlistError::BadRequest("Invalid 'offset' parameter".to_string())
            })?;
            if offset > 200 {
                return Err(AllowlistError::BadRequest(
                    "'offset' must be between 0 and 200".to_string(),
                ));
            }
            if offset == 0 {
                Ok(None)
            } else {
                Ok(Some(offset.to_string()))
            }
        }
        "since" => {
            let ts: i64 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest("Invalid 'since' timestamp".to_string()))?;
            let min_since = now_unix
                .saturating_sub(TVDB_UPDATES_MAX_AGE_SECS)
                .max(TVDB_UPDATES_SINCE_BUCKET_SECS);
            let max_since = now_unix.saturating_add(TVDB_UPDATES_MAX_FUTURE_SKEW_SECS);
            if ts < min_since || ts > max_since {
                return Err(AllowlistError::BadRequest(
                    "'since' must be a unix timestamp within the last 90 days".to_string(),
                ));
            }
            let clamped = ts.min(now_unix);
            let bucketed =
                (clamped / TVDB_UPDATES_SINCE_BUCKET_SECS) * TVDB_UPDATES_SINCE_BUCKET_SECS;
            Ok(Some(bucketed.to_string()))
        }
        "action" => {
            let low = trimmed.to_ascii_lowercase();
            if !ALLOWED_TVDB_UPDATE_ACTIONS.contains(&low.as_str()) {
                return Err(AllowlistError::BadRequest(format!(
                    "Unsupported TVDB action '{trimmed}'"
                )));
            }
            Ok(Some(low))
        }
        _ => Ok(None),
    }
}

fn normalize_param(
    key: &str,
    raw: &str,
    allowed_append: &[&str],
) -> Result<Option<String>, AllowlistError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(AllowlistError::BadRequest(format!(
            "Invalid value for parameter '{key}'"
        )));
    }

    match key {
        "append_to_response" => {
            let mut tokens = BTreeSet::new();
            for part in trimmed.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                if !allowed_append.contains(&p) {
                    return Err(AllowlistError::BadRequest(format!(
                        "Unsupported append_to_response token '{p}'"
                    )));
                }
                tokens.insert(p);
            }
            if tokens.is_empty() {
                Ok(None)
            } else {
                Ok(Some(tokens.into_iter().collect::<Vec<_>>().join(",")))
            }
        }
        "language" => Ok(Some(normalize_bcp47_language(trimmed)?)),
        "region" => {
            if trimmed.len() != 2 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(AllowlistError::BadRequest(
                    "Invalid 'region' parameter".to_string(),
                ));
            }
            Ok(Some(trimmed.to_ascii_uppercase()))
        }
        "include_adult" => match trimmed.to_ascii_lowercase().as_str() {
            "true" => Ok(Some("true".to_string())),
            // `include_adult=false` is TMDB's default; omit to avoid splitting cache keys.
            "false" => Ok(None),
            _ => Err(AllowlistError::BadRequest(
                "Invalid 'include_adult' parameter".to_string(),
            )),
        },
        "page" => {
            let page: u32 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest("Invalid 'page' parameter".to_string()))?;
            if !(1..=100).contains(&page) {
                return Err(AllowlistError::BadRequest(
                    "'page' must be between 1 and 100".to_string(),
                ));
            }
            // `page=1` is TMDB's default; omit so `page=1` and omitted share one cache key.
            if page == 1 {
                Ok(None)
            } else {
                Ok(Some(page.to_string()))
            }
        }
        "primary_release_year" | "first_air_date_year" => {
            let year: i32 = trimmed
                .parse()
                .map_err(|_| AllowlistError::BadRequest(format!("Invalid '{key}' parameter")))?;
            if !(1870..=2100).contains(&year) {
                return Err(AllowlistError::BadRequest(format!(
                    "'{key}' out of valid range"
                )));
            }
            Ok(Some(year.to_string()))
        }
        "external_source" => {
            if !ALLOWED_EXTERNAL_SOURCES.contains(&trimmed) {
                return Err(AllowlistError::BadRequest(format!(
                    "Unsupported external_source '{trimmed}'"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
        "query" => {
            // Collapse whitespace and lowercase so "Dune  " and "dune" share one cache entry.
            let collapsed = trimmed
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            if collapsed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(collapsed))
            }
        }
        "with_release_type" => Ok(Some(normalize_release_types(trimmed)?)),
        "with_companies" | "with_keywords" => Ok(Some(normalize_positive_id_list(key, trimmed)?)),
        "release_date.lte" | "release_date.gte" => {
            if !is_iso_date(trimmed) {
                return Err(AllowlistError::BadRequest(format!(
                    "Invalid '{key}' date (expected YYYY-MM-DD)"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
        "sort_by" => {
            if !ALLOWED_SORT_BY.contains(&trimmed) {
                return Err(AllowlistError::BadRequest(format!(
                    "Unsupported sort_by '{trimmed}'"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
        "vote_count.gte" => {
            let v: u32 = trimmed.parse().map_err(|_| {
                AllowlistError::BadRequest("Invalid 'vote_count.gte' parameter".to_string())
            })?;
            if v > 100_000 {
                return Err(AllowlistError::BadRequest(
                    "'vote_count.gte' out of range".to_string(),
                ));
            }
            if v == 0 {
                Ok(None)
            } else {
                Ok(Some(v.to_string()))
            }
        }
        _ => Ok(None),
    }
}

/// Validates and canonicalizes comma-separated (AND) or pipe-separated (OR) positive integer
/// TMDB ID lists (`with_companies`, `with_keywords`), sorting and deduplicating IDs so
/// `420|2` and `2|420` share one cache entry while rejecting mixed delimiters or > 10 IDs.
fn normalize_positive_id_list(key: &str, trimmed: &str) -> Result<String, AllowlistError> {
    let has_pipe = trimmed.contains('|');
    let has_comma = trimmed.contains(',');
    if has_pipe && has_comma {
        return Err(AllowlistError::BadRequest(format!(
            "Invalid '{key}' parameter (cannot mix '|' and ',')"
        )));
    }
    let sep = if has_pipe { '|' } else { ',' };
    let mut ids = BTreeSet::new();
    for part in trimmed.split(sep) {
        let p = part.trim();
        let id = parse_positive_i32(p, key)?;
        ids.insert(id);
        if ids.len() > 10 {
            return Err(AllowlistError::BadRequest(format!(
                "Too many IDs in '{key}' parameter (max 10)"
            )));
        }
    }
    if ids.is_empty() {
        return Err(AllowlistError::BadRequest(format!(
            "Invalid '{key}' parameter"
        )));
    }
    Ok(ids
        .into_iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(&sep.to_string()))
}

/// Validates and canonicalizes TMDB `with_release_type` (values `1..=6` joined by `|` OR `,`),
/// sorting and deduplicating tokens so `3|2` and `2|3` share one cache entry while preserving
/// TMDB's OR (`|`) vs AND (`,`) semantics.
fn normalize_release_types(trimmed: &str) -> Result<String, AllowlistError> {
    if trimmed.len() > 16 {
        return Err(AllowlistError::BadRequest(
            "Invalid 'with_release_type' parameter".to_string(),
        ));
    }
    let has_pipe = trimmed.contains('|');
    let has_comma = trimmed.contains(',');
    if has_pipe && has_comma {
        return Err(AllowlistError::BadRequest(
            "Invalid 'with_release_type' parameter (cannot mix '|' and ',')".to_string(),
        ));
    }
    let sep = if has_comma { ',' } else { '|' };
    let mut values = BTreeSet::new();
    for part in trimmed.split(sep) {
        let p = part.trim();
        let n: u8 = p.parse().map_err(|_| {
            AllowlistError::BadRequest("Invalid 'with_release_type' parameter".to_string())
        })?;
        if !(1..=6).contains(&n) {
            return Err(AllowlistError::BadRequest(
                "'with_release_type' values must be between 1 and 6".to_string(),
            ));
        }
        values.insert(n);
    }
    if values.is_empty() {
        return Err(AllowlistError::BadRequest(
            "Invalid 'with_release_type' parameter".to_string(),
        ));
    }
    Ok(values
        .into_iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(&sep.to_string()))
}

/// Normalizes BCP-47 language tags (e.g. `en-us` -> `en-US`, `zh-hant-tw` -> `zh-Hant-TW`,
/// `es-419` -> `es-419`) while rejecting arbitrary high-cardinality cache-busting strings.
fn normalize_bcp47_language(trimmed: &str) -> Result<String, AllowlistError> {
    if trimmed.len() > 16
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AllowlistError::BadRequest(
            "Invalid 'language' parameter".to_string(),
        ));
    }

    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(AllowlistError::BadRequest(
            "Invalid 'language' parameter".to_string(),
        ));
    }

    // Subtag 0: primary language (real ISO-639-1 2-letter or TMDB-used 3-letter code).
    let lang = parts[0].to_ascii_lowercase();
    let valid_lang = match lang.len() {
        2 => ISO_639_1_CODES.binary_search(&lang.as_str()).is_ok(),
        3 => TMDB_ISO_639_3_CODES.binary_search(&lang.as_str()).is_ok(),
        _ => false,
    };
    if !valid_lang {
        return Err(AllowlistError::BadRequest(
            "Invalid 'language' parameter".to_string(),
        ));
    }
    let mut out = vec![lang];

    let mut has_script = false;
    let mut has_region = false;
    for part in &parts[1..] {
        if !has_script
            && !has_region
            && part.len() == 4
            && part.chars().all(|c| c.is_ascii_alphabetic())
        {
            has_script = true;
            let mut chars = part.chars();
            let first = chars.next().unwrap().to_ascii_uppercase();
            let rest: String = chars.map(|c| c.to_ascii_lowercase()).collect();
            let normalized_script = format!("{first}{rest}");
            if ALLOWED_BCP47_SCRIPTS
                .binary_search(&normalized_script.as_str())
                .is_err()
            {
                return Err(AllowlistError::BadRequest(
                    "Invalid 'language' parameter".to_string(),
                ));
            }
            out.push(normalized_script);
        } else if !has_region
            && ((part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()))
                || *part == "419")
        {
            has_region = true;
            out.push(part.to_ascii_uppercase());
        } else {
            return Err(AllowlistError::BadRequest(
                "Invalid 'language' parameter".to_string(),
            ));
        }
    }

    Ok(out.join("-"))
}

fn parse_positive_i32(raw: &str, label: &str) -> Result<i32, AllowlistError> {
    let v: i32 = raw
        .parse()
        .map_err(|_| AllowlistError::BadRequest(format!("Invalid {label}")))?;
    if v <= 0 {
        return Err(AllowlistError::BadRequest(format!(
            "{label} must be positive"
        )));
    }
    Ok(v)
}

fn parse_bounded_non_negative_i32(raw: &str, label: &str, max: i32) -> Result<i32, AllowlistError> {
    let v: i32 = raw
        .parse()
        .map_err(|_| AllowlistError::BadRequest(format!("Invalid {label}")))?;
    if v < 0 || v > max {
        return Err(AllowlistError::BadRequest(format!(
            "{label} must be between 0 and {max}"
        )));
    }
    Ok(v)
}

fn validate_token_id(raw: &str, label: &str) -> Result<String, AllowlistError> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AllowlistError::BadRequest(format!("Invalid {label}")));
    }
    Ok(raw.to_ascii_lowercase())
}

fn is_valid_imdb_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix("tt") else {
        return false;
    };
    (6..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if !(b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if !(1870..=2100).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_movie_details_and_strips_api_key() {
        let req = canonicalize_tmdb_request(
            "movie/438631",
            Some("api_key=secret123&language=en-us&append_to_response=credits,external_ids,release_dates&foo=bar"),
        )
        .unwrap();

        assert_eq!(req.upstream_path, "/movie/438631");
        assert_eq!(
            req.cache_key,
            "/movie/438631?append_to_response=credits%2Cexternal_ids%2Crelease_dates&language=en-US"
        );
        assert_eq!(req.policy, CachePolicy::DETAIL_24H);
    }

    #[test]
    fn canonicalizes_defaults_and_search_query_case_and_whitespace() {
        let a = canonicalize_tmdb_request(
            "search/movie",
            Some("query=Dune%20%20Part%20Two&language=en-US&include_adult=false&page=1"),
        )
        .unwrap();
        let b =
            canonicalize_tmdb_request("search/movie", Some("language=EN-us&query=dune+part+two"))
                .unwrap();
        assert_eq!(a.cache_key, b.cache_key);
        assert_eq!(
            a.cache_key,
            "/search/movie?language=en-US&query=dune+part+two"
        );
    }

    #[test]
    fn strips_unused_tmdb_params_to_avoid_cache_splits() {
        let t1 =
            canonicalize_tmdb_request("trending/all/week", Some("language=en-US&page=1")).unwrap();
        let t2 = canonicalize_tmdb_request(
            "trending/all/week",
            Some("language=en-us&region=US&include_adult=false"),
        )
        .unwrap();
        assert_eq!(t1.cache_key, t2.cache_key);

        let u1 =
            canonicalize_tmdb_request("movie/upcoming", Some("language=en-US&region=US")).unwrap();
        let u2 = canonicalize_tmdb_request(
            "movie/upcoming",
            Some("language=en-US&region=us&include_adult=false&page=1"),
        )
        .unwrap();
        assert_eq!(u1.cache_key, u2.cache_key);
    }

    #[test]
    fn rejects_non_allowlisted_endpoints_and_cross_resource_append_tokens() {
        assert!(matches!(
            canonicalize_tmdb_request("account/123", None),
            Err(AllowlistError::NotFound(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("movie/550/videos", None),
            Err(AllowlistError::NotFound(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("movie/550", Some("append_to_response=account_states")),
            Err(AllowlistError::BadRequest(_))
        ));
        // TV-only token rejected on movie route; movie-only token rejected on person route.
        assert!(matches!(
            canonicalize_tmdb_request("movie/550", Some("append_to_response=content_ratings")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("person/287", Some("append_to_response=release_dates")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("person/287", Some("append_to_response=alternative_titles")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("discover/movie", Some("release_date.lte=2026-99-99")),
            Err(AllowlistError::BadRequest(_))
        ));
    }

    #[test]
    fn allows_all_marquee_endpoints() {
        let samples = [
            ("configuration", None),
            (
                "movie/550",
                Some(
                    "append_to_response=alternative_titles,credits,external_ids,release_dates&language=en-US",
                ),
            ),
            (
                "tv/1396",
                Some(
                    "append_to_response=aggregate_credits,alternative_titles,content_ratings,external_ids&language=en-US",
                ),
            ),
            ("tv/1396/season/0", Some("language=en-US")),
            ("collection/10", Some("language=en-US")),
            (
                "find/tt0137523",
                Some("external_source=imdb_id&language=en-US"),
            ),
            ("tv/1396/episode_groups", Some("language=en-US")),
            ("tv/episode_group/5e9f1234", Some("language=en-US")),
            (
                "person/287",
                Some("append_to_response=combined_credits,external_ids&language=en-US"),
            ),
            ("movie/550/recommendations", Some("language=en-US&page=1")),
            ("tv/1396/recommendations", Some("language=en-US&page=1")),
            (
                "search/movie",
                Some("query=Matrix&primary_release_year=1999&language=en-US"),
            ),
            (
                "search/tv",
                Some("query=Breaking+Bad&first_air_date_year=2008"),
            ),
            ("search/multi", Some("query=Dune")),
            ("search/person", Some("query=Denis+Villeneuve")),
            ("trending/all/week", Some("language=en-US&region=US&page=1")),
            ("trending/tv/week", Some("language=en-US&page=1")),
            ("movie/upcoming", Some("language=en-US&region=US&page=1")),
            (
                "discover/movie",
                Some(
                    "with_release_type=4&release_date.lte=2026-12-15&release_date.gte=2026-09-16&sort_by=popularity.desc&vote_count.gte=20&language=en-US&region=US&include_adult=false&page=1",
                ),
            ),
        ];

        for (path, qs) in samples {
            assert!(
                canonicalize_tmdb_request(path, qs).is_ok(),
                "Expected allowed endpoint: {path} ? {qs:?}"
            );
        }
    }

    #[test]
    fn allows_and_canonicalizes_tvdb_v4_endpoints() {
        let now = 1_700_001_000i64;

        // `short=false` is TVDB's default and is stripped to match omitted `short`.
        let ext = canonicalize_tvdb_request_at(
            "series/81189/extended",
            Some("meta=TRANSLATIONS&short=FALSE&apikey=leak"),
            now,
        )
        .unwrap();
        let ext_default =
            canonicalize_tvdb_request_at("series/81189/extended", Some("meta=translations"), now)
                .unwrap();
        assert_eq!(ext.upstream_path, "/series/81189/extended");
        assert_eq!(ext.cache_key, ext_default.cache_key);
        assert_eq!(
            ext.cache_key,
            "tvdb:/series/81189/extended?meta=translations"
        );
        assert_eq!(ext.policy, CachePolicy::DETAIL_12H);

        // 4-letter language code (`zhtw`), alternate season types, and missing `page` -> `page=0`.
        let eps_invalid =
            canonicalize_tvdb_request_at("series/81189/episodes/ALT_INVALID/zhtw", None, now);
        assert!(matches!(eps_invalid, Err(AllowlistError::BadRequest(_))));

        let eps_a = canonicalize_tvdb_request_at("series/81189/episodes/ALTERNATE/ZHTW", None, now)
            .unwrap();
        let eps_b = canonicalize_tvdb_request_at(
            "series/81189/episodes/alternate/zhtw",
            Some("page=0"),
            now,
        )
        .unwrap();
        assert_eq!(eps_a.upstream_path, "/series/81189/episodes/alternate/zhtw");
        assert_eq!(eps_a.cache_key, eps_b.cache_key);
        assert_eq!(
            eps_a.cache_key,
            "tvdb:/series/81189/episodes/alternate/zhtw?page=0"
        );

        let eps_filtered = canonicalize_tvdb_request_at(
            "series/81189/episodes/regional",
            Some("season=1&episodeNumber=2&airDate=2008-01-20"),
            now,
        )
        .unwrap();
        assert_eq!(
            eps_filtered.cache_key,
            "tvdb:/series/81189/episodes/regional?airDate=2008-01-20&episodeNumber=2&page=0&season=1"
        );

        let s1 = canonicalize_tvdb_request_at(
            "search",
            Some("q=Breaking  Bad&year=2008&primaryLanguage=ENG"),
            now,
        )
        .unwrap();
        let s2 = canonicalize_tvdb_request_at(
            "search",
            Some("type=series&year=2008&query=breaking+bad&primaryLanguage=eng"),
            now,
        )
        .unwrap();
        assert_eq!(s1.cache_key, s2.cache_key);

        let rem = canonicalize_tvdb_request_at("search/remoteid/tt0903747", None, now).unwrap();
        assert_eq!(rem.cache_key, "tvdb:/search/remoteid/tt0903747");

        let u1 = canonicalize_tvdb_request_at(
            "updates",
            Some("since=1700000100&action=create&type=episodes"),
            now,
        )
        .unwrap();
        let u2 = canonicalize_tvdb_request_at(
            "updates",
            Some("since=1700000899&action=create&type=episodes&page=0"),
            now,
        )
        .unwrap();
        assert_eq!(u1.cache_key, u2.cache_key);
        assert_eq!(u1.policy, CachePolicy::UPDATES_15M);

        let u_skew =
            canonicalize_tvdb_request_at("updates", Some("since=1700001500"), now).unwrap();
        assert_eq!(
            u_skew.cache_key,
            "tvdb:/updates?page=0&since=1700001000&type=series"
        );
        assert!(matches!(
            canonicalize_tvdb_request_at("updates", Some("since=1"), now),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("updates", Some("since=1600000000"), now),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("updates", Some("since=2000000000"), now),
            Err(AllowlistError::BadRequest(_))
        ));

        assert!(canonicalize_tvdb_request_at("languages", None, now).is_ok());

        assert!(matches!(
            canonicalize_tvdb_request_at("login", None, now),
            Err(AllowlistError::NotFound(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("movies/123/extended", None, now),
            Err(AllowlistError::NotFound(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("search", Some("query=Dune&type=movie"), now),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("updates", Some("since=1700000100&type=movies"), now),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("series/81189/episodes/custom", None, now),
            Err(AllowlistError::BadRequest(_))
        ));
    }

    #[test]
    fn cache_control_respects_private_stale_and_stale_if_error_modes() {
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(200, false, false, true, None),
            "private, no-store"
        );
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(200, true, false, false, None),
            "public, max-age=30, s-maxage=30"
        );
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(200, false, true, false, None),
            "public, max-age=60, s-maxage=60"
        );
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(404, false, false, false, None),
            "public, max-age=300, s-maxage=21600"
        );
        // Caps s-maxage to remaining fresh TTL with 60s floor.
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(200, false, false, false, Some(1200)),
            "public, max-age=300, s-maxage=1200, stale-while-revalidate=604800, stale-if-error=604800"
        );
        assert_eq!(
            CachePolicy::DETAIL_24H.cache_control_header(200, false, false, false, Some(10)),
            "public, max-age=60, s-maxage=60, stale-while-revalidate=604800, stale-if-error=604800"
        );
    }

    #[test]
    fn hardens_bcp47_release_types_calendar_dates_and_season_bounds() {
        // Valid BCP-47 tags normalize cleanly.
        let r1 = canonicalize_tmdb_request("movie/550", Some("language=zh-hant-tw")).unwrap();
        assert_eq!(r1.cache_key, "/movie/550?language=zh-Hant-TW");
        let r2 = canonicalize_tmdb_request("movie/550", Some("language=es-419")).unwrap();
        assert_eq!(r2.cache_key, "/movie/550?language=es-419");

        // Arbitrary cache-busting language tags are rejected.
        assert!(canonicalize_tmdb_request("movie/550", Some("language=aaaa-bbbb-cccc")).is_err());
        assert!(canonicalize_tmdb_request("movie/550", Some("language=en-US-extra")).is_err());
        assert!(canonicalize_tmdb_request("movie/550", Some("language=en-12")).is_err());

        // with_release_type sorts/dedups while preserving OR vs AND and rejecting > 6 or mixed.
        let d1 =
            canonicalize_tmdb_request("discover/movie", Some("with_release_type=3|2|3")).unwrap();
        let d2 =
            canonicalize_tmdb_request("discover/movie", Some("with_release_type=2|3")).unwrap();
        assert_eq!(d1.cache_key, d2.cache_key);
        assert_eq!(d1.policy, CachePolicy::DISCOVER_L1_2H);
        assert!(canonicalize_tmdb_request("discover/movie", Some("with_release_type=7")).is_err());
        assert!(
            canonicalize_tmdb_request("discover/movie", Some("with_release_type=2|3,4")).is_err()
        );

        // Calendar dates validate leap years & month lengths.
        assert!(
            canonicalize_tmdb_request("discover/movie", Some("release_date.gte=2024-02-29"))
                .is_ok()
        );
        assert!(
            canonicalize_tmdb_request("discover/movie", Some("release_date.gte=2026-02-29"))
                .is_err()
        );
        assert!(
            canonicalize_tmdb_request("discover/movie", Some("release_date.gte=2026-04-31"))
                .is_err()
        );

        // Season / episode bounds reject absurd numbers while allowing year-based seasons.
        assert!(canonicalize_tmdb_request("tv/1396/season/2025", None).is_ok());
        assert!(canonicalize_tmdb_request("tv/1396/season/999999", None).is_err());
        assert!(
            canonicalize_tvdb_request_at(
                "series/81189/episodes/default",
                Some("episodeNumber=99999"),
                1_700_001_000
            )
            .is_err()
        );
    }

    #[test]
    fn allows_tmdb_import_list_charts_lists_and_discover_filters() {
        // Movie charts match before numeric /movie/{id} and accept language, region, page.
        for chart in ["popular", "upcoming", "top_rated", "now_playing"] {
            let req = canonicalize_tmdb_request(
                &format!("movie/{chart}"),
                Some("language=en-us&region=us&page=1"),
            )
            .unwrap();
            assert_eq!(req.upstream_path, format!("/movie/{chart}"));
            assert_eq!(
                req.cache_key,
                format!("/movie/{chart}?language=en-US&region=US")
            );
            assert_eq!(req.policy, CachePolicy::DISCOVER_2H);
        }

        // TV charts match before numeric /tv/{id} and accept language, page.
        for chart in ["popular", "top_rated", "on_the_air", "airing_today"] {
            let req = canonicalize_tmdb_request(
                &format!("tv/{chart}"),
                Some("language=en-US&page=2&region=US"),
            )
            .unwrap();
            assert_eq!(req.upstream_path, format!("/tv/{chart}"));
            assert_eq!(req.cache_key, format!("/tv/{chart}?language=en-US&page=2"));
            assert_eq!(req.policy, CachePolicy::DISCOVER_2H);
        }

        // Public TMDB v3 lists validate positive numeric IDs.
        let list_req = canonicalize_tmdb_request("list/1", Some("language=en-US&page=1")).unwrap();
        assert_eq!(list_req.upstream_path, "/list/1");
        assert_eq!(list_req.cache_key, "/list/1?language=en-US");
        assert_eq!(list_req.policy, CachePolicy::DISCOVER_2H);
        assert!(matches!(
            canonicalize_tmdb_request("list/0", None),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("list/-5", None),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("list/abc", None),
            Err(AllowlistError::BadRequest(_))
        ));

        // Discover movie & TV support with_companies and with_keywords with distinct cache keys.
        let dm_420 = canonicalize_tmdb_request(
            "discover/movie",
            Some("language=en-US&sort_by=popularity.desc&with_companies=420"),
        )
        .unwrap();
        let dm_2 = canonicalize_tmdb_request(
            "discover/movie",
            Some("language=en-US&sort_by=popularity.desc&with_companies=2"),
        )
        .unwrap();
        let dm_kw = canonicalize_tmdb_request(
            "discover/movie",
            Some("language=en-US&sort_by=popularity.desc&with_keywords=9715"),
        )
        .unwrap();
        let dm_unfiltered = canonicalize_tmdb_request(
            "discover/movie",
            Some("language=en-US&sort_by=popularity.desc"),
        )
        .unwrap();
        assert_ne!(dm_420.cache_key, dm_2.cache_key);
        assert_ne!(dm_420.cache_key, dm_kw.cache_key);
        assert_ne!(dm_420.cache_key, dm_unfiltered.cache_key);
        assert!(dm_420.cache_key.contains("with_companies=420"));
        assert!(dm_kw.cache_key.contains("with_keywords=9715"));

        // Pipe/comma ID lists are sorted & deduplicated while preserving OR vs AND semantics.
        let dm_or_a =
            canonicalize_tmdb_request("discover/movie", Some("with_companies=420|2|420")).unwrap();
        let dm_or_b =
            canonicalize_tmdb_request("discover/movie", Some("with_companies=2|420")).unwrap();
        assert_eq!(dm_or_a.cache_key, dm_or_b.cache_key);
        assert!(
            canonicalize_tmdb_request("discover/movie", Some("with_companies=420|2,3")).is_err()
        );
        assert!(canonicalize_tmdb_request("discover/movie", Some("with_keywords=0")).is_err());
        assert!(
            canonicalize_tmdb_request(
                "discover/movie",
                Some("with_keywords=1,2,3,4,5,6,7,8,9,10,11")
            )
            .is_err()
        );

        // /3/discover/tv supports company/keyword filters and first_air_date sorting.
        let dtv = canonicalize_tmdb_request(
            "discover/tv",
            Some(
                "language=en-US&sort_by=first_air_date.desc&with_companies=420&with_keywords=9715",
            ),
        )
        .unwrap();
        assert_eq!(dtv.upstream_path, "/discover/tv");
        assert_eq!(dtv.policy, CachePolicy::DISCOVER_L1_2H);
        assert_eq!(
            dtv.cache_key,
            "/discover/tv?language=en-US&sort_by=first_air_date.desc&with_companies=420&with_keywords=9715"
        );
    }

    #[test]
    fn rejects_oversized_raw_query_strings() {
        let huge_qs = format!("query=matrix&junk={}", "a".repeat(MAX_RAW_QUERY_BYTES + 1));
        assert!(matches!(
            canonicalize_tmdb_request("search/movie", Some(&huge_qs)),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("search", Some(&huge_qs), 1_700_000_000),
            Err(AllowlistError::BadRequest(_))
        ));
    }

    #[test]
    fn duplicate_default_query_param_overrides_previous_value() {
        let page_reset =
            canonicalize_tmdb_request("movie/popular", Some("page=2&page=1&language=en-US"))
                .unwrap();
        assert_eq!(page_reset.cache_key, "/movie/popular?language=en-US");

        let adult_reset = canonicalize_tmdb_request(
            "search/movie",
            Some("query=dune&include_adult=true&include_adult=false"),
        )
        .unwrap();
        assert_eq!(adult_reset.cache_key, "/search/movie?query=dune");

        let short_reset = canonicalize_tvdb_request_at(
            "series/81189/extended",
            Some("short=true&short=false"),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(short_reset.cache_key, "tvdb:/series/81189/extended");
    }

    #[test]
    fn enforces_sorted_lang_tables_find_formats_l1_episodes_and_zero_defaults() {
        for table in [
            ISO_639_1_CODES,
            TMDB_ISO_639_3_CODES,
            ALLOWED_BCP47_SCRIPTS,
            TVDB_ISO_639_2_CODES,
            TVDB_4_LETTER_LANGS,
        ] {
            assert!(
                table.windows(2).all(|w| w[0] < w[1]),
                "language/script table must stay strictly sorted: {table:?}"
            );
        }

        // Synthetic cache-busting language tags are rejected.
        assert!(matches!(
            canonicalize_tmdb_request("movie/550", Some("language=xx-Aaaa-000")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("movie/550", Some("language=en-Zzzz-US")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tmdb_request("movie/550", Some("language=es-999")),
            Err(AllowlistError::BadRequest(_))
        ));
        assert!(matches!(
            canonicalize_tvdb_request_at("series/81189/episodes/default/zzzz", None, 1_700_000_000),
            Err(AllowlistError::BadRequest(_))
        ));

        // /3/find validates external_id format against external_source and lowercases tokens.
        let imdb =
            canonicalize_tmdb_request("find/TT0137523", Some("external_source=imdb_id")).unwrap();
        assert_eq!(imdb.upstream_path, "/find/tt0137523");
        assert!(matches!(
            canonicalize_tmdb_request("find/randomnonce", Some("external_source=imdb_id")),
            Err(AllowlistError::BadRequest(_))
        ));
        let tvdb_num =
            canonicalize_tmdb_request("find/0081189", Some("external_source=tvdb_id")).unwrap();
        assert_eq!(tvdb_num.upstream_path, "/find/81189");
        assert!(matches!(
            canonicalize_tmdb_request("find/notanumber", Some("external_source=tvdb_id")),
            Err(AllowlistError::BadRequest(_))
        ));

        // Filtered TVDB episodes stay L1-only; unfiltered stays L2-persistent.
        let eps_plain = canonicalize_tvdb_request_at(
            "series/81189/episodes/default",
            Some("page=0"),
            1_700_000_000,
        )
        .unwrap();
        assert!(eps_plain.policy.persist_l2);
        let eps_filtered = canonicalize_tvdb_request_at(
            "series/81189/episodes/default",
            Some("airDate=2008-01-20"),
            1_700_000_000,
        )
        .unwrap();
        assert!(!eps_filtered.policy.persist_l2);

        // Default offset=0 and vote_count.gte=0 are stripped from canonical cache keys.
        let tvdb_search = canonicalize_tvdb_request_at(
            "search",
            Some("query=breaking+bad&offset=0"),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(
            tvdb_search.cache_key,
            "tvdb:/search?query=breaking+bad&type=series"
        );
        let disc = canonicalize_tmdb_request(
            "discover/movie",
            Some("sort_by=popularity.desc&vote_count.gte=0"),
        )
        .unwrap();
        assert_eq!(disc.cache_key, "/discover/movie?sort_by=popularity.desc");

        // Token IDs are lowercased to prevent case-split cache keys.
        let eg = canonicalize_tmdb_request("tv/episode_group/5E9F1234", None).unwrap();
        assert_eq!(eg.upstream_path, "/tv/episode_group/5e9f1234");
        let rem =
            canonicalize_tvdb_request_at("search/remoteid/TT0903747", None, 1_700_000_000).unwrap();
        assert_eq!(rem.upstream_path, "/search/remoteid/tt0903747");
    }
}
