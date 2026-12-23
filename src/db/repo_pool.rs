use std::collections::HashSet;

use rusqlite::{params, OptionalExtension, Row};

use crate::db::{now_rfc3339, Database, NewPoolNode, PoolNodeRecord};
use crate::error::ResiPoolError;
use crate::secret::SecretString;

fn map_pool_node(row: &Row<'_>) -> rusqlite::Result<PoolNodeRecord> {
    let slot_raw: Option<i64> = row.get(1)?;
    let port_raw: i64 = row.get(7)?;
    let token_raw: String = row.get(8)?;
    let latency_raw: Option<i64> = row.get(17)?;
    let g_raw: Option<i64> = row.get(18)?;
    let x_raw: Option<i64> = row.get(19)?;
    let edge_tls_raw: i32 = row.get(31)?;
    let edge_http_raw: Option<i64> = row.get(32)?;
    let edge_https_raw: Option<i64> = row.get(33)?;
    let data_route_name: Option<String> = row.get(34)?;
    let data_proxy_raw: Option<String> = row.get(35)?;
    let last_speed_test_at: Option<String> = row.get(36)?;
    let suspected_reason: Option<String> = row.get(37)?;
    let slow_speed_strikes: u32 = row.get::<_, i64>(38).unwrap_or(0).max(0) as u32;
    Ok(PoolNodeRecord {
        id: row.get(0)?,
        slot_no: slot_raw.map(|s| s as usize),
        lane_id: row.get(2)?,
        provider_id: row.get(3)?,
        origin_attempt_id: row.get(4)?,
        proxy_client_id: row.get(5)?,
        delivery_kind: row.get(6)?,
        proxy_host: row.get(9)?,
        proxy_port: port_raw as u16,
        edge_use_tls: edge_tls_raw != 0,
        edge_http_port: edge_http_raw.map(|v| v as u16),
        edge_https_port: edge_https_raw.map(|v| v as u16),
        data_route_name,
        data_proxy_url: data_proxy_raw.filter(|s| !s.is_empty()).map(SecretString::new),
        auth_token: SecretString::new(token_raw),
        exit_ip: row.get(10)?,
        exit_country: row.get(11)?,
        exit_region: row.get(12)?,
        exit_city: row.get(13)?,
        exit_isp: row.get(14)?,
        exit_org: row.get(15)?,
        exit_as: row.get(16)?,
        exit_proxy: row.get::<_, i32>(20)? != 0,
        exit_hosting: row.get::<_, i32>(21)? != 0,
        latency_ms: latency_raw.map(|v| v as u64),
        google_204_ms: g_raw.map(|v| v as u64),
        x_200_ms: x_raw.map(|v| v as u64),
        steady_mb_s: row.get(22)?,
        post_verdict: row.get(23)?,
        post_resi_prob: row.get(24)?,
        state: row.get(25)?,
        admitted_at: row.get(26)?,
        last_probed_at: row.get(27)?,
        last_speed_test_at,
        suspected_since: row.get(28)?,
        suspected_reason,
        slow_speed_strikes,
        retired_at: row.get(29)?,
        retire_reason: row.get(30)?,
    })
}

const SELECT_POOL_NODE_COLS: &str = "
    id, slot_no, lane_id, provider_id, origin_attempt_id, proxy_client_id, delivery_kind,
    proxy_port, auth_token, proxy_host, exit_ip, exit_country, exit_region, exit_city,
    exit_isp, exit_org, exit_as, latency_ms, google_204_ms, x_200_ms, exit_proxy, exit_hosting,
    steady_mb_s, post_verdict, post_resi_prob, state, admitted_at, last_probed_at,
    suspected_since, retired_at, retire_reason,
    edge_use_tls, edge_http_port, edge_https_port, data_route_name, data_proxy_url,
    last_speed_test_at, suspected_reason, slow_speed_strikes
";

#[derive(Debug, Clone)]
pub enum AdmitResult {
    Admitted(PoolNodeRecord),
    ReplacedSuspected {
        admitted: PoolNodeRecord,
        replaced: PoolNodeRecord,
    },
    PoolFull,
}

impl Database {
    pub fn list_active_pool_nodes(&self) -> Result<Vec<PoolNodeRecord>, ResiPoolError> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE state IN ('ready', 'observe', 'suspected_down', 'standby')
             ORDER BY COALESCE(slot_no, 9999) ASC, id ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], map_pool_node)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn count_ready_nodes(&self) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pool_nodes WHERE state IN ('ready', 'suspected_down')",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt as usize)
    }

    pub fn count_suspected_down_nodes(&self) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pool_nodes WHERE state = 'suspected_down'",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt as usize)
    }

    pub fn count_standby_nodes(&self) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pool_nodes WHERE state = 'standby'",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt as usize)
    }

    pub fn list_standby_nodes(&self) -> Result<Vec<PoolNodeRecord>, ResiPoolError> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE state = 'standby'
             ORDER BY id ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], map_pool_node)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn count_observe_nodes(&self) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pool_nodes WHERE state = 'observe'",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt as usize)
    }

    pub fn get_active_node_by_slot(&self, slot: usize) -> Result<Option<PoolNodeRecord>, ResiPoolError> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE slot_no = ?1 AND state IN ('ready', 'suspected_down')"
        );
        conn.query_row(&sql, params![slot as i64], map_pool_node)
            .optional()
            .map_err(Into::into)
    }

    pub fn get_active_node_by_lane(&self, lane_id: &str) -> Result<Option<PoolNodeRecord>, ResiPoolError> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE lane_id = ?1 AND state IN ('ready', 'observe', 'suspected_down', 'standby')"
        );
        conn.query_row(&sql, params![lane_id], map_pool_node)
            .optional()
            .map_err(Into::into)
    }

    /// Atomically admit a newly verified node inside a transaction.
    /// Returns `Ok(Some(PoolNodeRecord))` if admitted (assigning lowest free slot `1..=target_watermark`
    /// for `ready` nodes), or `Ok(None)` if watermark / max_observe is already full (concurrent hit overflow).
    pub fn admit_pool_node_atomic(
        &self,
        node: &NewPoolNode,
        target_watermark: usize,
        max_observe: usize,
    ) -> Result<Option<PoolNodeRecord>, ResiPoolError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let slot_no: Option<i64> = if node.state == "ready" {
            let mut stmt = tx.prepare(
                "SELECT slot_no FROM pool_nodes
                 WHERE slot_no IS NOT NULL AND state IN ('ready', 'suspected_down')",
            )?;
            let used: HashSet<usize> = stmt
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as usize))?
                .collect::<Result<HashSet<_>, _>>()?;
            drop(stmt);

            let free = (1..=target_watermark).find(|s| !used.contains(s));
            match free {
                Some(s) => Some(s as i64),
                None => {
                    tx.rollback()?;
                    return Ok(None);
                }
            }
        } else {
            let obs_cnt: i64 = tx.query_row(
                "SELECT COUNT(*) FROM pool_nodes WHERE state = 'observe'",
                [],
                |r| r.get(0),
            )?;
            if (obs_cnt as usize) >= max_observe {
                tx.rollback()?;
                return Ok(None);
            }
            None
        };

        let now = now_rfc3339();
        tx.execute(
            "INSERT INTO pool_nodes (
                slot_no, lane_id, provider_id, origin_attempt_id, proxy_client_id, delivery_kind,
                proxy_host, proxy_port, edge_use_tls, edge_http_port, edge_https_port,
                data_route_name, data_proxy_url, auth_token, exit_ip, exit_country, exit_region, exit_city,
                exit_isp, exit_org, exit_as, exit_proxy, exit_hosting, latency_ms, google_204_ms,
                x_200_ms, steady_mb_s, post_verdict, post_resi_prob, state, admitted_at, last_probed_at,
                last_speed_test_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23, ?24, ?25,
                ?26, ?27, ?28, ?29, ?30, ?31, ?31, ?31
             )",
            params![
                slot_no,
                node.lane_id,
                node.provider_id,
                node.origin_attempt_id,
                node.proxy_client_id,
                node.delivery_kind,
                node.proxy_host,
                node.proxy_port as i64,
                i32::from(node.edge_use_tls),
                node.edge_http_port.map(|v| v as i64),
                node.edge_https_port.map(|v| v as i64),
                node.data_route_name,
                node.data_proxy_url.as_ref().map(|s| s.expose()),
                node.auth_token.expose(),
                node.exit_ip,
                node.exit_country,
                node.exit_region,
                node.exit_city,
                node.exit_isp,
                node.exit_org,
                node.exit_as,
                i32::from(node.exit_proxy),
                i32::from(node.exit_hosting),
                node.latency_ms.map(|v| v as i64),
                node.google_204_ms.map(|v| v as i64),
                node.x_200_ms.map(|v| v as i64),
                node.steady_mb_s,
                node.post_verdict,
                node.post_resi_prob,
                node.state,
                now,
            ],
        )?;
        let id = tx.last_insert_rowid();
        let lane_state = match node.state.as_str() {
            "ready" => "holding",
            "standby" => "standby",
            _ => "observing",
        };
        tx.execute(
            "UPDATE lanes SET state = ?2, last_error = NULL, updated_at = ?3 WHERE lane_id = ?1",
            params![node.lane_id, lane_state, now],
        )?;

        let sql = format!("SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes WHERE id = ?1");
        let inserted = tx.query_row(&sql, params![id], map_pool_node)?;
        tx.commit()?;
        Ok(Some(inserted))
    }

    /// Atomically admit a newly verified node under the N+2 scheme:
    /// 1. If a primary slot `1..=target_watermark` is free, admit directly as `ready`.
    /// 2. Else if a primary slot is currently `suspected_down` (not yet recovered), immediately replace it
    ///    with the new node (`ready`, same `slot_no`), marking the old node `dead`.
    /// 3. Else if `standby_count < standby_slots` (e.g. `suspected_down` already recovered in the meantime),
    ///    retain the verified node in the warm standby pool (`state = 'standby'`, `slot_no = NULL`, keepalive only).
    /// 4. Else return `AdmitResult::PoolFull`.
    pub fn admit_or_replace_suspected_atomic(
        &self,
        node: &NewPoolNode,
        target_watermark: usize,
        standby_slots: usize,
        max_observe: usize,
    ) -> Result<AdmitResult, ResiPoolError> {
        if node.state == "observe" {
            return match self.admit_pool_node_atomic(node, target_watermark, max_observe)? {
                Some(n) => Ok(AdmitResult::Admitted(n)),
                None => Ok(AdmitResult::PoolFull),
            };
        }

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        // Ensure this lane does not already hold an active node (including standby).
        let lane_busy: i64 = tx.query_row(
            "SELECT COUNT(*) FROM pool_nodes
             WHERE lane_id = ?1 AND state IN ('ready', 'observe', 'suspected_down', 'standby')",
            params![node.lane_id],
            |r| r.get(0),
        )?;
        if lane_busy > 0 {
            tx.rollback()?;
            return Ok(AdmitResult::PoolFull);
        }

        let mut stmt = tx.prepare(
            "SELECT slot_no FROM pool_nodes
             WHERE slot_no IS NOT NULL AND state IN ('ready', 'suspected_down')",
        )?;
        let used: HashSet<usize> = stmt
            .query_map([], |r| Ok(r.get::<_, i64>(0)? as usize))?
            .collect::<Result<HashSet<_>, _>>()?;
        drop(stmt);

        let now = now_rfc3339();
        let (target_slot, target_state, replaced_node): (Option<i64>, &str, Option<PoolNodeRecord>) =
            if let Some(free) = (1..=target_watermark).find(|s| !used.contains(s)) {
                (Some(free as i64), "ready", None)
            } else {
                let sql_sus = format!(
                    "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
                     WHERE state = 'suspected_down' AND slot_no IS NOT NULL
                     ORDER BY COALESCE(suspected_since, last_probed_at, admitted_at) ASC, id ASC
                     LIMIT 1"
                );
                let sus_opt: Option<PoolNodeRecord> =
                    tx.query_row(&sql_sus, [], map_pool_node).optional()?;
                if let Some(old) = sus_opt {
                    let slot = old.slot_no.map(|s| s as i64);
                    tx.execute(
                        "UPDATE pool_nodes
                         SET state = 'dead',
                             slot_no = NULL,
                             retired_at = ?2,
                             retire_reason = 'replaced_while_suspected_down'
                         WHERE id = ?1",
                        params![old.id, now],
                    )?;
                    tx.execute(
                        "UPDATE lanes
                         SET state = CASE WHEN state IN ('holding', 'observing', 'standby') THEN 'idle' ELSE state END,
                             updated_at = ?2
                         WHERE lane_id = ?1",
                        params![old.lane_id, now],
                    )?;
                    (slot, "ready", Some(old))
                } else {
                    let st_cnt: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM pool_nodes WHERE state = 'standby'",
                        [],
                        |r| r.get(0),
                    )?;
                    if (st_cnt as usize) < standby_slots {
                        (None, "standby", None)
                    } else {
                        tx.rollback()?;
                        return Ok(AdmitResult::PoolFull);
                    }
                }
            };

        tx.execute(
            "INSERT INTO pool_nodes (
                slot_no, lane_id, provider_id, origin_attempt_id, proxy_client_id, delivery_kind,
                proxy_host, proxy_port, edge_use_tls, edge_http_port, edge_https_port,
                data_route_name, data_proxy_url, auth_token, exit_ip, exit_country, exit_region, exit_city,
                exit_isp, exit_org, exit_as, exit_proxy, exit_hosting, latency_ms, google_204_ms,
                x_200_ms, steady_mb_s, post_verdict, post_resi_prob, state, admitted_at, last_probed_at,
                last_speed_test_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23, ?24, ?25,
                ?26, ?27, ?28, ?29, ?30, ?31, ?31, ?31
             )",
            params![
                target_slot,
                node.lane_id,
                node.provider_id,
                node.origin_attempt_id,
                node.proxy_client_id,
                node.delivery_kind,
                node.proxy_host,
                node.proxy_port as i64,
                i32::from(node.edge_use_tls),
                node.edge_http_port.map(|v| v as i64),
                node.edge_https_port.map(|v| v as i64),
                node.data_route_name,
                node.data_proxy_url.as_ref().map(|s| s.expose()),
                node.auth_token.expose(),
                node.exit_ip,
                node.exit_country,
                node.exit_region,
                node.exit_city,
                node.exit_isp,
                node.exit_org,
                node.exit_as,
                i32::from(node.exit_proxy),
                i32::from(node.exit_hosting),
                node.latency_ms.map(|v| v as i64),
                node.google_204_ms.map(|v| v as i64),
                node.x_200_ms.map(|v| v as i64),
                node.steady_mb_s,
                node.post_verdict,
                node.post_resi_prob,
                target_state,
                now,
            ],
        )?;
        let id = tx.last_insert_rowid();
        let lane_state = if target_state == "ready" {
            "holding"
        } else {
            "standby"
        };
        tx.execute(
            "UPDATE lanes SET state = ?2, last_error = NULL, updated_at = ?3 WHERE lane_id = ?1",
            params![node.lane_id, lane_state, now],
        )?;

        let sql = format!("SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes WHERE id = ?1");
        let inserted = tx.query_row(&sql, params![id], map_pool_node)?;
        tx.commit()?;
        match replaced_node {
            Some(old) => Ok(AdmitResult::ReplacedSuspected {
                admitted: inserted,
                replaced: old,
            }),
            None => Ok(AdmitResult::Admitted(inserted)),
        }
    }

    /// Promotes the oldest healthy warm `standby` node to immediately replace a `suspected_down` primary node.
    pub fn promote_standby_for_suspected(
        &self,
        suspected_id: i64,
    ) -> Result<Option<(PoolNodeRecord, PoolNodeRecord)>, ResiPoolError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let sql_sus = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE id = ?1 AND state = 'suspected_down' AND slot_no IS NOT NULL"
        );
        let Some(old): Option<PoolNodeRecord> =
            tx.query_row(&sql_sus, params![suspected_id], map_pool_node).optional()?
        else {
            return Ok(None);
        };
        let sql_st = format!(
            "SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes
             WHERE state = 'standby' AND suspected_since IS NULL
             ORDER BY slow_speed_strikes ASC, COALESCE(steady_mb_s, 0.0) DESC, id ASC LIMIT 1"
        );
        let Some(st): Option<PoolNodeRecord> =
            tx.query_row(&sql_st, [], map_pool_node).optional()?
        else {
            return Ok(None);
        };

        let now = now_rfc3339();
        let slot = old.slot_no.expect("checked IS NOT NULL") as i64;
        tx.execute(
            "UPDATE pool_nodes
             SET state = 'dead', slot_no = NULL, retired_at = ?2,
                 retire_reason = 'replaced_by_warm_standby'
             WHERE id = ?1",
            params![old.id, now],
        )?;
        tx.execute(
            "UPDATE lanes
             SET state = CASE WHEN state IN ('holding', 'observing', 'standby') THEN 'idle' ELSE state END,
                 updated_at = ?2
             WHERE lane_id = ?1",
            params![old.lane_id, now],
        )?;
        tx.execute(
            "UPDATE pool_nodes SET state = 'ready', slot_no = ?2, last_probed_at = ?3 WHERE id = ?1",
            params![st.id, slot, now],
        )?;
        tx.execute(
            "UPDATE lanes SET state = 'holding', updated_at = ?2 WHERE lane_id = ?1",
            params![st.lane_id, now],
        )?;
        let sql_get = format!("SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes WHERE id = ?1");
        let promoted = tx.query_row(&sql_get, params![st.id], map_pool_node)?;
        tx.commit()?;
        Ok(Some((promoted, old)))
    }

    pub fn promote_observe_to_ready(
        &self,
        node_id: i64,
        target_watermark: usize,
    ) -> Result<Option<PoolNodeRecord>, ResiPoolError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let mut stmt = tx.prepare(
            "SELECT slot_no FROM pool_nodes
             WHERE slot_no IS NOT NULL AND state IN ('ready', 'suspected_down')",
        )?;
        let used: HashSet<usize> = stmt
            .query_map([], |r| Ok(r.get::<_, i64>(0)? as usize))?
            .collect::<Result<HashSet<_>, _>>()?;
        drop(stmt);

        let free = match (1..=target_watermark).find(|s| !used.contains(s)) {
            Some(s) => s as i64,
            None => {
                tx.rollback()?;
                return Ok(None);
            }
        };

        let now = now_rfc3339();
        tx.execute(
            "UPDATE pool_nodes SET state = 'ready', slot_no = ?2, last_probed_at = ?3 WHERE id = ?1 AND state = 'observe'",
            params![node_id, free, now],
        )?;
        let sql = format!("SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes WHERE id = ?1");
        let node = tx.query_row(&sql, params![node_id], map_pool_node)?;
        tx.execute(
            "UPDATE lanes SET state = 'holding', updated_at = ?2 WHERE lane_id = ?1",
            params![node.lane_id, now],
        )?;
        tx.commit()?;
        Ok(Some(node))
    }

    pub fn update_node_probe_ok(
        &self,
        node_id: i64,
        latency_ms: u64,
        new_exit: Option<(&str, &str, Option<&str>, Option<&str>, Option<&str>, Option<&str>, Option<&str>)>,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        if let Some((ip, country, region, city, isp, org, asn)) = new_exit {
            conn.execute(
                "UPDATE pool_nodes
                 SET state = CASE
                        WHEN state = 'standby' THEN 'standby'
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN 'suspected_down'
                        ELSE 'ready'
                     END,
                     suspected_since = CASE
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN suspected_since
                        ELSE NULL
                     END,
                     suspected_reason = CASE
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN suspected_reason
                        ELSE NULL
                     END,
                     latency_ms = ?2,
                     last_probed_at = ?3,
                     exit_ip = ?4,
                     exit_country = ?5,
                     exit_region = ?6,
                     exit_city = ?7,
                     exit_isp = ?8,
                     exit_org = ?9,
                     exit_as = ?10
                 WHERE id = ?1",
                params![node_id, latency_ms as i64, now, ip, country, region, city, isp, org, asn],
            )?;
        } else {
            conn.execute(
                "UPDATE pool_nodes
                 SET state = CASE
                        WHEN state = 'standby' THEN 'standby'
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN 'suspected_down'
                        ELSE 'ready'
                     END,
                     suspected_since = CASE
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN suspected_since
                        ELSE NULL
                     END,
                     suspected_reason = CASE
                        WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN suspected_reason
                        ELSE NULL
                     END,
                     latency_ms = ?2,
                     last_probed_at = ?3
                 WHERE id = ?1",
                params![node_id, latency_ms as i64, now],
            )?;
        }
        Ok(())
    }

    pub fn update_node_speed_test(
        &self,
        node_id: i64,
        steady_mb_s: f64,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pool_nodes
             SET steady_mb_s = ?2,
                 last_speed_test_at = ?3
             WHERE id = ?1",
            params![node_id, steady_mb_s, now],
        )?;
        Ok(())
    }

    pub fn record_node_speed_ok(
        &self,
        node_id: i64,
        steady_mb_s: f64,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pool_nodes
             SET steady_mb_s = ?2,
                 last_speed_test_at = ?3,
                 slow_speed_strikes = 0,
                 state = CASE
                    WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN 'ready'
                    ELSE state
                 END,
                 suspected_since = CASE
                    WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN NULL
                    ELSE suspected_since
                 END,
                 suspected_reason = CASE
                    WHEN state = 'suspected_down' AND suspected_reason = 'slow' THEN NULL
                    ELSE suspected_reason
                 END
             WHERE id = ?1",
            params![node_id, steady_mb_s, now],
        )?;
        Ok(())
    }

    pub fn increment_node_slow_strikes(&self, node_id: i64) -> Result<u32, ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pool_nodes
             SET slow_speed_strikes = slow_speed_strikes + 1,
                 last_speed_test_at = ?2
             WHERE id = ?1",
            params![node_id, now],
        )?;
        let strikes: i64 = conn.query_row(
            "SELECT slow_speed_strikes FROM pool_nodes WHERE id = ?1",
            params![node_id],
            |r| r.get(0),
        )?;
        Ok(strikes.max(0) as u32)
    }

    pub fn mark_node_suspected_down_with_reason(
        &self,
        node_id: i64,
        reason: &str,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pool_nodes
             SET state = 'suspected_down',
                 suspected_since = COALESCE(suspected_since, ?2),
                 suspected_reason = ?3,
                 last_probed_at = ?2
             WHERE id = ?1 AND state IN ('ready', 'suspected_down')",
            params![node_id, now, reason],
        )?;
        Ok(())
    }

    pub fn mark_standby_suspected(&self, node_id: i64) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE pool_nodes
             SET suspected_since = COALESCE(suspected_since, ?2),
                 last_probed_at = ?2
             WHERE id = ?1 AND state = 'standby'",
            params![node_id, now],
        )?;
        Ok(())
    }

    pub fn update_node_data_route(
        &self,
        node_id: i64,
        proxy_port: u16,
        edge_use_tls: bool,
        route_name: &str,
        data_proxy_url: Option<&SecretString>,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE pool_nodes
             SET proxy_port = ?2,
                 edge_use_tls = ?3,
                 data_route_name = ?4,
                 data_proxy_url = ?5
             WHERE id = ?1",
            params![
                node_id,
                proxy_port as i64,
                i32::from(edge_use_tls),
                route_name,
                data_proxy_url.map(|s| s.expose()),
            ],
        )?;
        Ok(())
    }

    pub fn mark_node_suspected_down(&self, node_id: i64) -> Result<(), ResiPoolError> {
        self.mark_node_suspected_down_with_reason(node_id, "offline")
    }

    pub fn deactivate_pool_node(
        &self,
        node_id: i64,
        final_state: &str, // "dead" | "retired"
        reason: &str,
    ) -> Result<Option<PoolNodeRecord>, ResiPoolError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let sql = format!("SELECT {SELECT_POOL_NODE_COLS} FROM pool_nodes WHERE id = ?1");
        let existing: Option<PoolNodeRecord> = tx
            .query_row(&sql, params![node_id], map_pool_node)
            .optional()?;
        let Some(node) = existing else {
            return Ok(None);
        };
        let now = now_rfc3339();
        tx.execute(
            "UPDATE pool_nodes
             SET state = ?2,
                 slot_no = NULL,
                 retired_at = ?3,
                 retire_reason = ?4
             WHERE id = ?1",
            params![node_id, final_state, now, reason],
        )?;
        tx.execute(
            "UPDATE lanes
             SET state = CASE WHEN state IN ('holding', 'observing', 'standby') THEN 'idle' ELSE state END,
                 updated_at = ?2
             WHERE lane_id = ?1",
            params![node.lane_id, now],
        )?;
        tx.commit()?;
        Ok(Some(node))
    }
}
