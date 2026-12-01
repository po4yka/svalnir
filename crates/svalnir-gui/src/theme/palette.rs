//! Categorical palette of `DESIGN.md` section 2.

use super::tokens::hex;
use gpui_kit::Rgba;
use svalnir_core::storage::StorageCategory;

/// Number of ordered categorical colors; the neutral color is separate.
pub const CATEGORY_COUNT: usize = 9;

/// Colors 1 to 9 of the dark theme. Color 9 is the bronze of the owner
/// decision of 2026-11-30 (`DESIGN.md` section 2).
const DARK: [u32; CATEGORY_COUNT] = [
    0x0a_84ff, 0x5e_5ce6, 0xbf_5af2, 0x40_c8e0, 0xff_375f, 0xff_d60a, 0x30_d158, 0xff_9f0a,
    0xa0_8850,
];
/// Colors 1 to 9 of the light theme.
const LIGHT: [u32; CATEGORY_COUNT] = [
    0x00_71e3, 0x4b_49c8, 0x9a_3fc9, 0x0a_7ea4, 0xd8_1e5b, 0x8f_6a00, 0x24_8a3d, 0xc9_3400,
    0x6b_4226,
];
const NEUTRAL_DARK: u32 = 0x98_989d;
const NEUTRAL_LIGHT: u32 = 0x6e_6e73;

/// Returns the category color at `index` (0-based, wraps after nine).
pub fn category_color(index: usize, dark: bool) -> Rgba {
    let row: &[u32; CATEGORY_COUNT] = if dark { &DARK } else { &LIGHT };
    hex(row[index % CATEGORY_COUNT])
}

/// Returns the neutral color for system-managed and unclassified data.
pub fn neutral_color(dark: bool) -> Rgba {
    hex(if dark { NEUTRAL_DARK } else { NEUTRAL_LIGHT })
}

/// The color of a storage category (`DESIGN.md` section 2): the first nine
/// categories of the list take colors 1 to 9 in the order of the list, and
/// `trash`, `system`, and `other` take the neutral color.
pub fn storage_category_color(category: StorageCategory, dark: bool) -> Rgba {
    let index: usize = category.index();
    if index < CATEGORY_COUNT {
        category_color(index, dark)
    } else {
        neutral_color(dark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::tokens::Tokens;

    #[test]
    fn colors_1_7_8_equal_brand_positive_warning() {
        for dark in [true, false] {
            let tokens = Tokens::for_dark(dark);
            assert_eq!(category_color(0, dark), tokens.brand);
            assert_eq!(category_color(6, dark), tokens.positive);
            assert_eq!(category_color(7, dark), tokens.warning);
        }
    }

    #[test]
    fn index_wraps() {
        assert_eq!(category_color(9, true), category_color(0, true));
    }

    #[test]
    fn color_9_is_the_value_of_the_design_table() {
        assert_eq!(category_color(8, true), hex(0x00a0_8850));
        assert_eq!(category_color(8, false), hex(0x006b_4226));
    }

    /// The relative luminance of WCAG 2 for an opaque color.
    fn luminance(color: Rgba) -> f32 {
        let channel = |value: f32| -> f32 {
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
    }

    fn contrast(first: Rgba, second: Rgba) -> f32 {
        let (a, b) = (luminance(first), luminance(second));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn each_palette_color_has_3_to_1_contrast_against_surface_and_inset() {
        for dark in [true, false] {
            let tokens = Tokens::for_dark(dark);
            let colors = (0..CATEGORY_COUNT)
                .map(|index| category_color(index, dark))
                .chain([neutral_color(dark)]);
            for color in colors {
                for surface in [tokens.surface, tokens.surface_inset] {
                    let ratio: f32 = contrast(color, surface);
                    assert!(ratio >= 3.0, "{color:?} on {surface:?}: {ratio}");
                }
            }
        }
    }

    #[test]
    fn categories_take_the_palette_in_list_order_and_three_are_neutral() {
        for dark in [true, false] {
            for (index, category) in StorageCategory::ALL.into_iter().enumerate() {
                let expected: Rgba = if index < 9 {
                    category_color(index, dark)
                } else {
                    neutral_color(dark)
                };
                assert_eq!(storage_category_color(category, dark), expected);
            }
            assert_eq!(
                storage_category_color(StorageCategory::CloudFolders, dark),
                category_color(8, dark)
            );
            assert_eq!(
                storage_category_color(StorageCategory::Trash, dark),
                neutral_color(dark)
            );
        }
    }
}
