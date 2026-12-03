pub mod projection;
pub mod query;
pub mod safety;
pub mod wd_vocab;

pub use projection::{
    MASK_NO_UNLOCK_MARKER, MaskMetadata, MediaKind, MediaVisibility, PlaceholderPreset,
    ProjectedImage, ProjectedVideo, RenderedMedia, RenderedPost, RevealRequest, RevealResponse,
    SafetyProjection, SimilarityThresholdError, clamp_min_similarity, validate_min_similarity,
};
pub use query::{
    ClipClause, DinoClause, ThresholdError, UploadClause, VectorClause, VectorTarget,
    format_threshold_hundredths, parse_threshold_hundredths, validate_threshold_hundredths_f32,
    validate_threshold_range,
};
pub use safety::{
    TriBool, collect_catalog_refs, parse_safety_rule, parse_safety_rule_legacy_precision,
    validate_policy_expr_pair, validate_wd_tags_in_expr,
};
pub use wd_vocab::{
    BUILTIN_SAFETY_PRESET_TAGS, PRESET_EXTREME_QUERY, PRESET_EXTREME_TAGS, PRESET_R18_QUERY,
    PRESET_R18_TAGS, PRESET_SENSITIVE_QUERY, PRESET_SENSITIVE_TAGS, WD_VOCAB_COUNT,
    WD_VOCAB_DIGEST, canonical_wd_vocab_bytes, is_canonical_wd_tag, wd_vocab_count,
    wd_vocab_tags,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Image {
    pub id: i64,
    pub name: String,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Post {
    pub id: i64,
    pub title: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Tag {
    pub id: i64,
    pub name: String,
    /// Multilingual aliases/translations (e.g. from `wd_tag_translations`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub aliases: Vec<String>,
    /// Model confidence score in `[0.0, 1.0]` when attached to an image.
    #[cfg_attr(feature = "serde", serde(default))]
    pub score: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Author {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ImageDetails {
    pub image: Image,
    pub post: Option<Post>,
    pub authors: Vec<Author>,
    pub tags: Vec<Tag>,
}

/// Details authorized for one caller. Only clear images can carry tags or an OG image.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProjectedImageDetails {
    pub image: ProjectedImage,
    pub post: Option<Post>,
    pub authors: Vec<Author>,
    pub tags: Vec<Tag>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub og_image_allowed: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub noindex: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PostMeta {
    pub authors: Vec<Author>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Video {
    pub id: i64,
    pub name: String,
    pub width: i32,
    pub height: i32,
    pub duration: i32,
}

#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VideoDetails {
    pub video: Video,
    pub post: Option<Post>,
    pub authors: Vec<Author>,
    pub tags: Vec<Tag>,
}

/// Snapshot ID range `[min, max]` for deterministic random browsing.
///
/// Recording `total = max - min + 1` (and `min` when `min != 1`) in a random
/// query URL pins the ID pool so the same URL reproduces the same collection
/// across users even after newer rows are inserted or early rows are removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RandomBounds {
    pub min: i64,
    pub max: i64,
}

impl RandomBounds {
    /// Default lower ID bound for `BIGSERIAL` tables when `min` is omitted from a URL.
    pub const DEFAULT_MIN: i64 = 1;

    /// Construct bounds directly from an inclusive `(min, max)` ID interval.
    pub const fn new(min: i64, max: i64) -> Option<Self> {
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    /// Construct bounds from a positive `total` slot count and optional `min`
    /// (defaulting to [`Self::DEFAULT_MIN`]). Returns `None` if `total <= 0`
    /// or `min + total - 1` overflows `i64::MAX`.
    pub fn from_total_and_min(total: i64, min: Option<i64>) -> Option<Self> {
        if total <= 0 {
            return None;
        }
        let min = min.unwrap_or(Self::DEFAULT_MIN);
        let max_i128 = i128::from(min) + i128::from(total) - 1;
        if max_i128 < i128::from(min) || max_i128 > i128::from(i64::MAX) {
            return None;
        }
        Some(Self {
            min,
            max: max_i128 as i64,
        })
    }

    /// Number of ID slots in `[min, max]` (`max - min + 1`), if representable as `i64`.
    pub fn total(self) -> Option<i64> {
        if self.max < self.min {
            return None;
        }
        let span = i128::from(self.max) - i128::from(self.min) + 1;
        i64::try_from(span).ok()
    }
}

#[cfg(test)]
mod random_bounds_tests {
    use super::RandomBounds;

    #[test]
    fn round_trips_default_and_shifted_bounds_and_rejects_invalid_values() {
        let standard = RandomBounds::from_total_and_min(5000, None).unwrap();
        assert_eq!(standard, RandomBounds { min: 1, max: 5000 });
        assert_eq!(standard.total(), Some(5000));

        let shifted = RandomBounds::from_total_and_min(4001, Some(1000)).unwrap();
        assert_eq!(
            shifted,
            RandomBounds {
                min: 1000,
                max: 5000
            }
        );
        assert_eq!(shifted.total(), Some(4001));

        let single = RandomBounds::from_total_and_min(1, Some(i64::MAX)).unwrap();
        assert_eq!(
            single,
            RandomBounds {
                min: i64::MAX,
                max: i64::MAX
            }
        );
        assert_eq!(single.total(), Some(1));

        let max_span = RandomBounds::from_total_and_min(i64::MAX, None).unwrap();
        assert_eq!(
            max_span,
            RandomBounds {
                min: 1,
                max: i64::MAX
            }
        );
        assert_eq!(max_span.total(), Some(i64::MAX));

        assert_eq!(RandomBounds::from_total_and_min(0, None), None);
        assert_eq!(RandomBounds::from_total_and_min(-10, None), None);
        assert_eq!(RandomBounds::from_total_and_min(2, Some(i64::MAX)), None);
        assert_eq!(RandomBounds::new(10, 5), None);
        assert_eq!(RandomBounds { min: 10, max: 5 }.total(), None);
        assert_eq!(
            RandomBounds {
                min: i64::MIN,
                max: i64::MAX
            }
            .total(),
            None
        );
    }
}
