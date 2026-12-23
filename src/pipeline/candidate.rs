use std::collections::HashSet;

use crate::config::CandidatesConfig;
use crate::db::{Database, ProviderUpsert};
use crate::error::UrNetworkError;
use crate::intel::rules::{bandwidth_sweetspot_score, RuleSet};
use crate::scorer::CandidateFeature;
use crate::urnetwork::client::UrNetworkClient;
use crate::urnetwork::types::{FindProviders2Request, ProviderSpec};

pub async fn generate_candidates(
    client: &UrNetworkClient,
    cfg: &CandidatesConfig,
    rules: &RuleSet,
    db: &Database,
) -> Result<Vec<CandidateFeature>, UrNetworkError> {
    let excluded = db.active_cooldown_provider_ids().unwrap_or_default();
    let mut pool: Vec<CandidateFeature> = Vec::new();
    let mut seen_providers: HashSet<String> = excluded.clone();
    let mut seen_city_locs: HashSet<String> = HashSet::new();
    let mut small_cities = Vec::new();
    let mut any_query_ok = false;
    let mut last_err: Option<UrNetworkError> = None;

    // 1) Small-town targeted pool by state queries (provider_count <= threshold)
    for state in &cfg.states {
        match client.find_provider_locations(state).await {
            Ok(resp) => {
                any_query_ok = true;
                for loc in resp.locations {
                    let is_us = loc
                        .country_code
                        .as_deref()
                        .map(|c| c.eq_ignore_ascii_case("us"))
                        .unwrap_or(false);
                    let is_city = loc.location_type.as_deref() == Some("city");
                    let pcount = loc.provider_count.unwrap_or(99);
                    if is_us
                        && is_city
                        && pcount <= cfg.small_city_max_provider_count
                        && !rules.is_dc_city(loc.city.as_deref())
                        && seen_city_locs.insert(loc.location_id.clone())
                    {
                        small_cities.push(loc);
                    }
                }
            }
            Err(UrNetworkError::AuthFailed { status, message }) => {
                return Err(UrNetworkError::AuthFailed { status, message });
            }
            Err(UrNetworkError::RateLimited { message }) => {
                return Err(UrNetworkError::RateLimited { message });
            }
            Err(e) => {
                tracing::debug!(state = %state, error = %e, "small-city state query skipped");
                last_err = Some(e);
            }
        }
    }

    for city in small_cities {
        let req = FindProviders2Request {
            specs: vec![ProviderSpec {
                location_id: city.location_id.clone(),
            }],
            count: 10,
            strict: Some(true),
            exclude_client_ids: None,
        };
        match client.find_providers2(&req).await {
            Ok(resp) => {
                let mut cands: Vec<_> = resp
                    .providers
                    .into_iter()
                    .filter(|p| !seen_providers.contains(&p.client_id))
                    .collect();
                cands.sort_by(|a, b| {
                    let sa = bandwidth_sweetspot_score(a.estimated_bytes_per_second, cfg);
                    let sb = bandwidth_sweetspot_score(b.estimated_bytes_per_second, cfg);
                    sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
                });
                for p in cands.into_iter().take(cfg.small_city_per_city_limit) {
                    if !seen_providers.insert(p.client_id.clone()) {
                        continue;
                    }
                    let city_name = city
                        .city
                        .clone()
                        .or_else(|| p.location.as_ref().and_then(|l| l.city.clone()));
                    let region_name = city
                        .region
                        .clone()
                        .or_else(|| p.location.as_ref().and_then(|l| l.region.clone()));
                    let source = format!(
                        "city:{},{}",
                        city_name.as_deref().unwrap_or("Unknown"),
                        region_name.as_deref().unwrap_or("")
                    );
                    let feat = CandidateFeature {
                        provider_id: p.client_id,
                        source_pool: source,
                        annotated_city: city_name,
                        annotated_region: region_name,
                        country_code: Some("US".to_string()),
                        provider_count: city.provider_count,
                        estimated_bps: p.estimated_bytes_per_second,
                        tier: p.tier,
                    };
                    let _ = db.upsert_provider(&to_upsert(&feat));
                    pool.push(feat);
                }
            }
            Err(UrNetworkError::AuthFailed { status, message }) => {
                return Err(UrNetworkError::AuthFailed { status, message });
            }
            Err(UrNetworkError::RateLimited { message }) => {
                return Err(UrNetworkError::RateLimited { message });
            }
            Err(e) => {
                tracing::debug!(city = ?city.city, error = %e, "small-city provider query skipped");
            }
        }
    }

    // 2) National US fallback pool (excluding known DC cities and active cooldowns)
    match client.find_provider_locations("United States").await {
        Ok(us_locs) => {
            any_query_ok = true;
            if let Some(us_country_id) = us_locs.locations.into_iter().find_map(|l| {
                let is_us = l
                    .country_code
                    .as_deref()
                    .map(|c| c.eq_ignore_ascii_case("us"))
                    .unwrap_or(false);
                if is_us {
                    l.country_location_id.or(Some(l.location_id))
                } else {
                    None
                }
            }) {
                let exclude_vec: Vec<String> = excluded.iter().take(500).cloned().collect();
                for _ in 0..cfg.national_fetch_rounds {
                    let req = FindProviders2Request {
                        specs: vec![ProviderSpec {
                            location_id: us_country_id.clone(),
                        }],
                        count: cfg.national_fetch_count,
                        strict: None,
                        exclude_client_ids: if exclude_vec.is_empty() {
                            None
                        } else {
                            Some(exclude_vec.clone())
                        },
                    };
                    match client.find_providers2(&req).await {
                        Ok(resp) => {
                            let mut cands: Vec<_> = resp
                                .providers
                                .into_iter()
                                .filter(|p| {
                                    !seen_providers.contains(&p.client_id)
                                        && !rules.is_dc_city(
                                            p.location.as_ref().and_then(|l| l.city.as_deref()),
                                        )
                                })
                                .collect();
                            cands.sort_by(|a, b| {
                                let sa =
                                    bandwidth_sweetspot_score(a.estimated_bytes_per_second, cfg);
                                let sb =
                                    bandwidth_sweetspot_score(b.estimated_bytes_per_second, cfg);
                                sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
                            });
                            for p in cands {
                                if !seen_providers.insert(p.client_id.clone()) {
                                    continue;
                                }
                                let city_name = p.location.as_ref().and_then(|l| l.city.clone());
                                let region_name =
                                    p.location.as_ref().and_then(|l| l.region.clone());
                                let source = format!(
                                    "national:{}",
                                    city_name.as_deref().unwrap_or("Unknown")
                                );
                                let feat = CandidateFeature {
                                    provider_id: p.client_id,
                                    source_pool: source,
                                    annotated_city: city_name,
                                    annotated_region: region_name,
                                    country_code: p
                                        .location
                                        .as_ref()
                                        .and_then(|l| l.country_code.clone())
                                        .or_else(|| Some("US".to_string())),
                                    provider_count: None,
                                    estimated_bps: p.estimated_bytes_per_second,
                                    tier: p.tier,
                                };
                                let _ = db.upsert_provider(&to_upsert(&feat));
                                pool.push(feat);
                            }
                        }
                        Err(UrNetworkError::AuthFailed { status, message }) => {
                            return Err(UrNetworkError::AuthFailed { status, message });
                        }
                        Err(UrNetworkError::RateLimited { message }) => {
                            return Err(UrNetworkError::RateLimited { message });
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "national pool round failed");
                            last_err = Some(e);
                        }
                    }
                }
            }
        }
        Err(UrNetworkError::AuthFailed { status, message }) => {
            return Err(UrNetworkError::AuthFailed { status, message });
        }
        Err(UrNetworkError::RateLimited { message }) => {
            return Err(UrNetworkError::RateLimited { message });
        }
        Err(e) => {
            tracing::warn!(error = %e, "national US location query failed");
            last_err = Some(e);
        }
    }

    if pool.is_empty() && !any_query_ok {
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    Ok(pool)
}

fn to_upsert(f: &CandidateFeature) -> ProviderUpsert {
    ProviderUpsert {
        provider_id: f.provider_id.clone(),
        annotated_city: f.annotated_city.clone(),
        annotated_region: f.annotated_region.clone(),
        country_code: f.country_code.clone(),
        provider_count: f.provider_count,
        estimated_bps: f.estimated_bps,
        tier: f.tier,
        source_pool: f.source_pool.clone(),
    }
}
