use std::collections::HashSet;

use crate::config::CandidatesConfig;
use crate::db::RuleEntry;
use crate::intel::IpInfo;

const BUILTIN_DC_CITIES: &[&str] = &[
    "fremont",
    "alviso",
    "ashburn",
    "san jose",
    "santa clara",
    "sunnyvale",
    "los angeles",
    "chicago",
    "dallas",
    "new york",
    "seattle",
    "atlanta",
    "phoenix",
    "las vegas",
    "denver",
    "miami",
    "houston",
    "kansas city",
    "detroit",
    "dulles",
    "secaucus",
    "ogden",
    "salt lake city",
    "portland",
    "hillsboro",
    "elk grove village",
    "cedar knolls",
    "washington",
    "tukwila",
    "milpitas",
    "fontana",
    "columbus",
    "malvern",
    "boise",
    "southfield",
    "north kansas city",
];

const BUILTIN_HOSTING_KEYWORDS: &[&str] = &[
    "amazon",
    "aws",
    "google cloud",
    "microsoft",
    "azure",
    "ovh",
    "hetzner",
    "digitalocean",
    "linode",
    "akamai",
    "vultr",
    "cloudflare",
    "oracle",
    "alibaba",
    "tencent",
    "m247",
    "datacamp",
    "hosting",
    "data center",
    "datacenter",
    "leaseweb",
    "choopa",
    "psychz",
    "gcore",
    "fastly",
    "contabo",
    "ionos",
    "racknerd",
    "quadranet",
    "hivelocity",
    "cogent",
    "hurricane electric",
    "zayo",
    "lumen",
    "limestone",
    "interserver",
    "frantech",
    "routerhosting",
    "colocation",
    "colo ",
];

const BUILTIN_RESI_ALLOW_ISPS: &[&str] = &[
    "google fiber",
    "comcast",
    "xfinity",
    "verizon",
    "at&t",
    "charter",
    "spectrum",
    "cox communications",
    "frontier",
    "centurylink",
    "quantum fiber",
    "sonic.net",
    "ting fiber",
    "metronet",
    "optimum",
    "altice",
    "rcn",
    "astound",
    "mediacom",
    "suddenlink",
    "windstream",
    "kinetic",
    "ziply",
    "starlink",
    "t-mobile",
    "earthlink",
    "cincinnati bell",
    "altafiber",
    "wow!",
    "sparklight",
];

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub dc_cities: HashSet<String>,
    pub hosting_keywords: Vec<String>,
    pub hosting_asns: HashSet<String>,
    pub resi_allow_isps: Vec<String>,
    pub resi_allow_asns: HashSet<String>,
}

impl RuleSet {
    pub fn from_db_entries(entries: &[RuleEntry]) -> Self {
        let mut dc_cities: HashSet<String> = BUILTIN_DC_CITIES.iter().map(|s| s.to_string()).collect();
        let mut hosting_keywords: Vec<String> = BUILTIN_HOSTING_KEYWORDS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut hosting_asns = HashSet::new();
        let mut resi_allow_isps: Vec<String> = BUILTIN_RESI_ALLOW_ISPS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut resi_allow_asns = HashSet::new();

        for entry in entries.iter().filter(|e| e.enabled) {
            let v = entry.value.trim().to_ascii_lowercase();
            if v.is_empty() {
                continue;
            }
            match entry.kind.as_str() {
                "dc_city" => {
                    dc_cities.insert(v);
                }
                "hosting_keyword" => {
                    if !hosting_keywords.contains(&v) {
                        hosting_keywords.push(v);
                    }
                }
                "hosting_asn" => {
                    hosting_asns.insert(v);
                }
                "resi_allow_isp" => {
                    if !resi_allow_isps.contains(&v) {
                        resi_allow_isps.push(v);
                    }
                }
                "resi_allow_asn" => {
                    resi_allow_asns.insert(v);
                }
                _ => {}
            }
        }

        Self {
            dc_cities,
            hosting_keywords,
            hosting_asns,
            resi_allow_isps,
            resi_allow_asns,
        }
    }

    pub fn is_dc_city(&self, city: Option<&str>) -> bool {
        let Some(c) = city else {
            return false;
        };
        self.dc_cities.contains(&c.trim().to_ascii_lowercase())
    }

    pub fn is_known_residential_isp(&self, info: &IpInfo) -> bool {
        let text = format!("{} {} {}", info.isp, info.org, info.asn).to_ascii_lowercase();
        let asn_tok = info
            .asn
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !asn_tok.is_empty() && self.resi_allow_asns.contains(&asn_tok) {
            return true;
        }
        self.resi_allow_isps.iter().any(|w| text.contains(w))
    }

    /// Hard ISP check: known residential allowlist (e.g. Google Fiber) wins; otherwise reject hosting keywords/ASNs.
    pub fn is_isp_allowed(&self, info: &IpInfo) -> bool {
        if self.is_known_residential_isp(info) {
            return true;
        }
        let text = format!("{} {} {}", info.isp, info.org, info.asn).to_ascii_lowercase();
        let asn_tok = info
            .asn
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !asn_tok.is_empty() && self.hosting_asns.contains(&asn_tok) {
            return false;
        }
        !self.hosting_keywords.iter().any(|w| text.contains(w))
    }

    /// Returns true if a node passed all deterministic hard checks yet warrants post-verification scoring
    /// (obscure ISP not on residential allowlist, or annotated region differs from exit region).
    pub fn is_fuzzy_case(
        &self,
        info: &IpInfo,
        annotated_city: Option<&str>,
        annotated_region: Option<&str>,
    ) -> bool {
        if !self.is_known_residential_isp(info) {
            return true;
        }
        if let Some(ar) = annotated_region {
            if !ar.is_empty()
                && !info.region.is_empty()
                && !ar.eq_ignore_ascii_case(&info.region)
            {
                return true;
            }
        }
        if let Some(ac) = annotated_city {
            if !ac.is_empty()
                && !info.city.is_empty()
                && self.is_dc_city(Some(&info.city))
                && !ac.eq_ignore_ascii_case(&info.city)
            {
                return true;
            }
        }
        false
    }
}

/// Goldilocks bandwidth score for residential broadband (default >= 8 Mbps / 1 MB/s sweetspot 1-15 MB/s).
pub fn bandwidth_sweetspot_score(estimated_bps: Option<u64>, cfg: &CandidatesConfig) -> f64 {
    let Some(bps) = estimated_bps else {
        return 0.0;
    };
    if bps == 0 {
        return -0.5;
    }
    if bps < cfg.bw_low_penalty_bps {
        return -1.5;
    }
    if bps < cfg.bw_sweetspot_min_bps {
        return 0.2;
    }
    if bps <= cfg.bw_sweetspot_max_bps {
        return 2.0;
    }
    if bps <= cfg.bw_datacenter_penalty_bps {
        return 0.5;
    }
    -2.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_info(isp: &str, org: &str, asn: &str) -> IpInfo {
        IpInfo {
            ip: "136.61.22.225".into(),
            country: "United States".into(),
            region: "North Carolina".into(),
            city: "Raleigh".into(),
            isp: isp.into(),
            org: org.into(),
            asn: asn.into(),
            proxy: false,
            hosting: false,
            vpn: false,
            tor: false,
            net_coffee_proxy: None,
            net_coffee_vpn: None,
            net_coffee_tor: None,
            net_coffee_datacenter: None,
            net_coffee_score: None,
        }
    }

    #[test]
    fn google_fiber_is_allowed_while_google_cloud_is_blocked() {
        let rules = RuleSet::from_db_entries(&[]);
        assert!(rules.is_isp_allowed(&mk_info(
            "Google Fiber Inc.",
            "Google Fiber Inc",
            "AS16591 Google Fiber Inc."
        )));
        assert!(!rules.is_isp_allowed(&mk_info(
            "Google Cloud",
            "Google LLC",
            "AS396982 Google Cloud"
        )));
        assert!(!rules.is_isp_allowed(&mk_info(
            "Hetzner Online GmbH",
            "Hetzner",
            "AS24940"
        )));
    }

    #[test]
    fn bandwidth_sweetspot_prefers_1_to_15_mb_s() {
        let cfg = CandidatesConfig::default();
        let sweet = bandwidth_sweetspot_score(Some(2_884_725), &cfg); // Raleigh Google Fiber
        let slow = bandwidth_sweetspot_score(Some(400_000), &cfg);
        let dc = bandwidth_sweetspot_score(Some(90_000_000), &cfg);
        assert!(sweet > slow);
        assert!(sweet > dc);
    }
}
