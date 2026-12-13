//! Country outlines, Japanese names and label points, from Natural Earth (public domain), built
//! into the binary (`data/world.bin`, made by `scripts/worldmap.py`). Outlines are 1:110m; small
//! countries have a label point and no outline.

use std::sync::OnceLock;

/// One country, in degrees: `[longitude, latitude]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Country {
    /// ISO 3166 alpha-2, e.g. "JP"; "--" for land without a code (disputed areas).
    pub code: String,
    /// Japanese name, e.g. "日本".
    pub name: String,
    /// Where a marker for the whole country goes.
    pub label: [f32; 2],
    /// Outer rings and holes; fill them even-odd.
    pub rings: Vec<Vec<[f32; 2]>>,
}

const DATA: &[u8] = include_bytes!("../data/world.bin");

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at + n)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    fn deg(&mut self) -> Option<f32> {
        self.take(2)
            .map(|s| f32::from(i16::from_le_bytes([s[0], s[1]])) / 100.0)
    }
    fn point(&mut self) -> Option<[f32; 2]> {
        Some([self.deg()?, self.deg()?])
    }
}

/// Parses the format `scripts/worldmap.py` writes; `None` when it is malformed.
pub fn parse(data: &[u8]) -> Option<Vec<Country>> {
    let mut r = Reader { b: data, at: 0 };
    if r.take(4)? != b"N4WM" {
        return None;
    }
    let count = r.u16()?;
    let mut out = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let code = String::from_utf8(r.take(2)?.to_vec()).ok()?;
        let len = r.u8()?;
        let name = String::from_utf8(r.take(usize::from(len))?.to_vec()).ok()?;
        let label = r.point()?;
        let ring_count = r.u16()?;
        let mut rings = Vec::with_capacity(usize::from(ring_count));
        for _ in 0..ring_count {
            let n = r.u16()?;
            rings.push((0..n).map(|_| r.point()).collect::<Option<Vec<_>>>()?);
        }
        out.push(Country {
            code,
            name,
            label,
            rings,
        });
    }
    (r.at == data.len()).then_some(out)
}

/// Every country, parsed once.
pub fn countries() -> &'static [Country] {
    static ALL: OnceLock<Vec<Country>> = OnceLock::new();
    ALL.get_or_init(|| parse(DATA).unwrap_or_default())
}

/// The country with ISO code `code` ("jp" works too).
pub fn country(code: &str) -> Option<&'static Country> {
    if code.len() != 2 {
        return None;
    }
    countries()
        .iter()
        .find(|c| c.code.eq_ignore_ascii_case(code))
}

/// Equirectangular projection onto a `width` × `height` box spanning [`LON`] × [`LAT`]
/// (Antarctica is cut off).
pub const LON: [f32; 2] = [-180.0, 180.0];
pub const LAT: [f32; 2] = [-58.0, 84.0];

/// Width over height of the projected map.
pub fn aspect() -> f32 {
    (LON[1] - LON[0]) / (LAT[1] - LAT[0])
}

/// `[longitude, latitude]` → a point in a `size` box.
pub fn project([lon, lat]: [f32; 2], [w, h]: [f32; 2]) -> [f32; 2] {
    [
        (lon - LON[0]) / (LON[1] - LON[0]) * w,
        (LAT[1] - lat.clamp(LAT[0], LAT[1])) / (LAT[1] - LAT[0]) * h,
    ]
}

/// A point in a `size` box → `[longitude, latitude]`.
pub fn unproject([x, y]: [f32; 2], [w, h]: [f32; 2]) -> [f32; 2] {
    [
        LON[0] + x / w * (LON[1] - LON[0]),
        LAT[1] - y / h * (LAT[1] - LAT[0]),
    ]
}

/// Whether `p` is inside the outline of `c` (even-odd over all rings).
pub fn contains(c: &Country, p: [f32; 2]) -> bool {
    let mut inside = false;
    for ring in &c.rings {
        let mut j = ring.len() - 1;
        for i in 0..ring.len() {
            let (a, b) = (ring[i], ring[j]);
            if (a[1] > p[1]) != (b[1] > p[1])
                && p[0] < (b[0] - a[0]) * (p[1] - a[1]) / (b[1] - a[1]) + a[0]
            {
                inside = !inside;
            }
            j = i;
        }
    }
    inside
}

/// The country at `[longitude, latitude]`: a country too small to have an outline whose label
/// point is within `radius` degrees, else the outline that contains it.
pub fn country_at(p: [f32; 2], radius: f32) -> Option<&'static Country> {
    let all = countries();
    all.iter()
        .filter(|c| c.code != "--" && c.rings.is_empty())
        .map(|c| {
            let (dx, dy) = (c.label[0] - p[0], c.label[1] - p[1]);
            (c, dx * dx + dy * dy)
        })
        .filter(|(_, d)| *d <= radius * radius)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(c, _)| c)
        .or_else(|| all.iter().find(|c| c.code != "--" && contains(c, p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_map_parses() {
        let all = countries();
        assert!(all.len() > 200, "{} countries", all.len());
        let jp = country("jp").unwrap();
        assert_eq!(jp.name, "日本");
        assert!(!jp.rings.is_empty());
        assert!((135.0..142.0).contains(&jp.label[0]));
        // Small countries have a label but no outline at 1:110m.
        let sg = country("SG").unwrap();
        assert!(sg.rings.is_empty());
        assert!(country("XX").is_none());
    }

    #[test]
    fn finds_countries_by_point() {
        assert_eq!(country_at([139.7, 35.7], 2.0).unwrap().code, "JP"); // Tokyo
        assert_eq!(country_at([2.35, 48.85], 2.0).unwrap().code, "FR"); // Paris
        assert_eq!(country_at([-98.0, 39.0], 2.0).unwrap().code, "US");
        assert_eq!(country_at([103.85, 1.3], 2.0).unwrap().code, "SG"); // by label, over Malaysia
        assert_eq!(country_at([102.0, 4.0], 1.0).unwrap().code, "MY");
        assert!(country_at([-150.0, -30.0], 2.0).is_none()); // Pacific
    }

    #[test]
    fn projects_both_ways() {
        let size = [720.0, 284.0];
        assert_eq!(project([-180.0, 84.0], size), [0.0, 0.0]);
        assert_eq!(project([180.0, -58.0], size), size);
        let p = unproject(project([139.7, 35.7], size), size);
        assert!((p[0] - 139.7).abs() < 0.01 && (p[1] - 35.7).abs() < 0.01);
    }

    #[test]
    fn rejects_bad_data() {
        assert!(parse(b"nope").is_none());
        assert!(parse(&DATA[..DATA.len() - 1]).is_none());
    }
}
