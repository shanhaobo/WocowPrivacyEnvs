use crate::geo_data::{geo_id_for_country, iana_to_windows};
use crate::models::RegionPreset;

fn built_in(
    id: &str,
    name: &str,
    region_code: &str,
    iana_timezone: &str,
    locale: &str,
    default_latitude: f64,
    default_longitude: f64,
) -> RegionPreset {
    let timezone_id = iana_to_windows(iana_timezone)
        .unwrap_or_else(|| panic!("Missing Windows time zone for {id}: {iana_timezone}"))
        .to_string();
    let geo_id = geo_id_for_country(region_code)
        .unwrap_or_else(|| panic!("Missing GeoID for {id}: {region_code}"));
    let preferred_languages = if locale.starts_with("en-") {
        vec![locale.to_string()]
    } else {
        vec![locale.to_string(), "en-US".to_string()]
    };
    RegionPreset {
        id: id.to_string(),
        name: name.to_string(),
        region_code: region_code.to_string(),
        built_in: true,
        timezone_id,
        iana_timezone: iana_timezone.to_string(),
        geo_id,
        locale: locale.to_string(),
        preferred_languages,
        ntp_server: "time.windows.com".to_string(),
        dns_servers: ["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        default_latitude,
        default_longitude,
    }
}

pub fn built_in_presets() -> Vec<RegionPreset> {
    vec![
        built_in("us-la", "美西洛杉矶", "US", "America/Los_Angeles", "en-US", 34.0522, -118.2437),
        built_in("us-ny", "美东纽约", "US", "America/New_York", "en-US", 40.7128, -74.0060),
        built_in("sg", "新加坡", "SG", "Asia/Singapore", "en-SG", 1.3521, 103.8198),
        built_in("jp-tyo", "日本东京", "JP", "Asia/Tokyo", "ja-JP", 35.6762, 139.6503),
        built_in("gb-lon", "英国伦敦", "GB", "Europe/London", "en-GB", 51.5074, -0.1278),
        built_in("de-fra", "德国法兰克福", "DE", "Europe/Berlin", "de-DE", 50.1109, 8.6821),
        built_in("kr-sel", "韩国首尔", "KR", "Asia/Seoul", "ko-KR", 37.5665, 126.9780),
        built_in("hk", "中国香港", "HK", "Asia/Hong_Kong", "zh-HK", 22.3193, 114.1694),
        built_in("tw", "中国台湾", "TW", "Asia/Taipei", "zh-TW", 25.0330, 121.5654),
    ]
}

pub fn match_preset_by_geo<'a>(
    country_code: &str,
    iana_timezone: &str,
    presets: &'a [RegionPreset],
) -> Option<&'a RegionPreset> {
    let country = country_code.trim().to_ascii_uppercase();
    let zone = iana_timezone.trim().to_ascii_lowercase();
    let candidates: Vec<&RegionPreset> = presets
        .iter()
        .filter(|p| p.region_code.eq_ignore_ascii_case(&country))
        .collect();
    if let Some(exact) = candidates
        .iter()
        .find(|p| p.iana_timezone.to_ascii_lowercase() == zone)
    {
        return Some(*exact);
    }
    if zone.is_empty() {
        return if candidates.len() == 1 {
            Some(candidates[0])
        } else {
            None
        };
    }
    let win_id = iana_to_windows(&zone)?;
    candidates
        .iter()
        .find(|p| p.timezone_id == win_id)
        .copied()
}
