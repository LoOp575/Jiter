//! Physical network route intelligence.
//!
//! This module evaluates independently measured physical paths (for example Wi-Fi
//! and cellular). It deliberately does not open sockets, change Android routes,
//! or select Native versus Relay. Android supplies validated network candidates
//! and per-network probe measurements; the caller applies the returned decision.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::scoring::TrafficProfile;

pub const DEFAULT_MAX_METRIC_AGE_MS: i64 = 10_000;
pub const DEFAULT_ROUTE_COOLDOWN_MS: i64 = 5_000;
pub const DEFAULT_ROUTE_HYSTERESIS_COST: f64 = 0.05;
pub const GRAPH_SOURCE: u32 = 0;
pub const GRAPH_DESTINATION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteHealth {
    Unknown,
    Healthy,
    Degraded,
    Down,
}

#[derive(Debug, Clone, Copy)]
pub struct PhysicalRouteMetrics {
    pub srtt_ms: f64,
    pub jitter_ms: f64,
    /// TCP connect probe failures, a reachability signal, NOT packet loss.
    pub probe_failure_pct: f64,
    /// True packet loss, only when measured at packet level.
    pub packet_loss_pct: Option<f64>,
    /// Loaded-minus-idle latency, only when actively measured.
    pub bufferbloat_ms: Option<f64>,
    pub bandwidth_mbps: Option<f64>,
    pub sample_count: u32,
    pub last_probe_ms: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct PhysicalRouteCandidate {
    pub route_id: u64,
    pub available: bool,
    pub validated: bool,
    pub is_vpn: bool,
    pub metrics: Option<PhysicalRouteMetrics>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RouteEvaluation {
    pub route_id: u64,
    /// Lower is better. Derived from the existing score, including hard veto caps.
    pub cost: f64,
    pub quality_score: f64,
    pub confidence: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecisionReason {
    NoEligibleRoute,
    InitialSelection,
    CurrentRouteUnavailable,
    BetterRoute,
    KeepCurrent,
    HysteresisHold,
    CooldownHold,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteDecision {
    pub selected_route_id: Option<u64>,
    pub selected_cost: Option<f64>,
    pub switched: bool,
    pub reason: RouteDecisionReason,
    pub evaluations: Vec<RouteEvaluation>,
}

#[derive(Debug, Clone)]
pub struct ProbeFailureWindow {
    capacity: usize,
    outcomes: VecDeque<bool>,
}

impl ProbeFailureWindow {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            outcomes: VecDeque::with_capacity(capacity.max(1)),
        }
    }

    /// Record one probe result. true means a valid response was received.
    pub fn record(&mut self, received: bool) {
        if self.outcomes.len() == self.capacity {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(received);
    }

    pub fn samples(&self) -> usize {
        self.outcomes.len()
    }

    pub fn failure_pct(&self) -> Option<f64> {
        if self.outcomes.is_empty() {
            return None;
        }
        let lost = self.outcomes.iter().filter(|received| !**received).count();
        Some((lost as f64 / self.outcomes.len() as f64) * 100.0)
    }

    pub fn reset(&mut self) {
        self.outcomes.clear();
    }
}

pub fn evaluate_physical_route(
    candidate: &PhysicalRouteCandidate,
    profile: TrafficProfile,
    now_ms: i64,
    max_metric_age_ms: i64,
) -> Option<RouteEvaluation> {
    if !candidate.available || !candidate.validated || candidate.is_vpn {
        return None;
    }

    let metrics = candidate.metrics?;
    if metrics.sample_count == 0
        || metrics.srtt_ms <= 0.0
        || !metrics.srtt_ms.is_finite()
        || !metrics.jitter_ms.is_finite()
        || metrics.jitter_ms < 0.0
        || !metrics.probe_failure_pct.is_finite()
        || !(0.0..=100.0).contains(&metrics.probe_failure_pct)
        || metrics.packet_loss_pct.map_or(false, |v| !v.is_finite() || !(0.0..=100.0).contains(&v))
        || metrics.bufferbloat_ms.map_or(false, |v| !v.is_finite() || v < 0.0)
        || metrics.bandwidth_mbps.map_or(false, |v| !v.is_finite() || v < 0.0)
        || now_ms.saturating_sub(metrics.last_probe_ms) < 0
        || now_ms.saturating_sub(metrics.last_probe_ms) > max_metric_age_ms
    {
        return None;
    }

    // Use the established profile weights, normalized over measured metrics only.
    // TCP probe failures are a reliability signal, never relabeled as packet loss.
    let weights = profile.weights();
    let reliability = (metrics.probe_failure_pct / 10.0).clamp(0.0, 1.0);
    let mut weighted_cost = weights.w_rtt * (metrics.srtt_ms / 200.0).clamp(0.0, 1.0)
        + weights.w_jitter * (metrics.jitter_ms / 50.0).clamp(0.0, 1.0)
        + weights.w_loss * reliability;
    let mut active_weight = weights.w_rtt + weights.w_jitter + weights.w_loss;
    if let Some(packet_loss) = metrics.packet_loss_pct {
        weighted_cost += weights.w_loss * ((packet_loss / 10.0).clamp(0.0, 1.0) - reliability);
    }
    if let Some(bloat) = metrics.bufferbloat_ms {
        weighted_cost += weights.w_bloat * (bloat / 300.0).clamp(0.0, 1.0);
        active_weight += weights.w_bloat;
    }
    if let Some(bandwidth) = metrics.bandwidth_mbps {
        weighted_cost += weights.w_bw * (1.0 - bandwidth / weights.min_bw_mbps).clamp(0.0, 1.0);
        active_weight += weights.w_bw;
    }
    if active_weight <= 0.0 { return None; }
    let cost = (weighted_cost / active_weight).clamp(0.0, 1.0);
    let confidence = ((metrics.sample_count as f64 / 10.0).clamp(0.0, 1.0)
        * (0.65 + 0.35 * active_weight.clamp(0.0, 1.0))).clamp(0.0, 1.0);
    let mut quality_score = 100.0 * (1.0 - cost);
    if profile == TrafficProfile::Game {
        if metrics.packet_loss_pct.map_or(false, |v| v >= 5.0) { quality_score = quality_score.min(45.0); }
        if metrics.bufferbloat_ms.map_or(false, |v| v >= 50.0) { quality_score = quality_score.min(49.0); }
    }
    if profile == TrafficProfile::Streaming
        && metrics.packet_loss_pct.map_or(false, |v| v >= 5.0) {
        quality_score = quality_score.min(49.0);
    }
    Some(RouteEvaluation {
        route_id: candidate.route_id,
        cost: (1.0 - quality_score / 100.0).clamp(0.0, 1.0),
        quality_score,
        confidence,
    })
}

pub fn classify_route_health(
    candidate: &PhysicalRouteCandidate,
    now_ms: i64,
    max_metric_age_ms: i64,
) -> RouteHealth {
    if !candidate.available {
        return RouteHealth::Down;
    }
    if !candidate.validated || candidate.is_vpn {
        return RouteHealth::Unknown;
    }
    let metrics = match candidate.metrics {
        Some(value) => value,
        None => return RouteHealth::Unknown,
    };
    if metrics.sample_count == 0
        || now_ms.saturating_sub(metrics.last_probe_ms) < 0
        || now_ms.saturating_sub(metrics.last_probe_ms) > max_metric_age_ms
        || !metrics.srtt_ms.is_finite()
        || !metrics.probe_failure_pct.is_finite()
        || !metrics.jitter_ms.is_finite()
        || metrics.packet_loss_pct.map_or(false, |v| !v.is_finite())
        || metrics.bufferbloat_ms.map_or(false, |v| !v.is_finite())
    {
        return RouteHealth::Unknown;
    }
    // Initial operational thresholds, not universal network-quality standards.
    if metrics.probe_failure_pct >= 20.0
        || metrics.packet_loss_pct.map_or(false, |v| v >= 5.0)
        || metrics.bufferbloat_ms.map_or(false, |v| v >= 50.0)
        || metrics.jitter_ms >= 25.0
    {
        RouteHealth::Degraded
    } else {
        RouteHealth::Healthy
    }
}

#[derive(Debug, Clone, Copy)]
struct GraphEdge {
    from: u32,
    to: u32,
    cost: f64,
    route_id: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RouteGraph {
    edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RoutePath {
    pub nodes: Vec<u32>,
    pub route_id: Option<u64>,
    pub total_cost: f64,
}

impl RouteGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a directed edge. Negative or non-finite costs are rejected.
    pub fn add_edge(
        &mut self,
        from: u32,
        to: u32,
        cost: f64,
        route_id: Option<u64>,
    ) -> bool {
        if !cost.is_finite() || cost < 0.0 {
            return false;
        }
        self.edges.push(GraphEdge { from, to, cost, route_id });
        true
    }

    /// Dijkstra shortest path. Parallel edges are supported, which is useful
    /// when Wi-Fi and cellular are alternative first-hop routes.
    pub fn shortest_path(&self, start: u32, destination: u32) -> Option<RoutePath> {
        if start == destination {
            return Some(RoutePath {
                nodes: vec![start],
                route_id: None,
                total_cost: 0.0,
            });
        }

        let mut nodes = HashSet::new();
        nodes.insert(start);
        nodes.insert(destination);
        for edge in &self.edges {
            nodes.insert(edge.from);
            nodes.insert(edge.to);
        }

        let mut distances: HashMap<u32, f64> = HashMap::new();
        let mut previous: HashMap<u32, (u32, Option<u64>)> = HashMap::new();
        let mut visited = HashSet::new();
        distances.insert(start, 0.0);

        loop {
            let current = nodes
                .iter()
                .filter(|node| !visited.contains(*node))
                .filter_map(|node| distances.get(node).map(|distance| (*node, *distance)))
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|entry| entry.0)?;

            if current == destination {
                break;
            }
            visited.insert(current);
            let current_distance = *distances.get(&current)?;

            for edge in self.edges.iter().filter(|edge| edge.from == current) {
                if visited.contains(&edge.to) {
                    continue;
                }
                let next_distance = current_distance + edge.cost;
                let old_distance = distances.get(&edge.to).copied().unwrap_or(f64::INFINITY);
                if next_distance < old_distance {
                    distances.insert(edge.to, next_distance);
                    previous.insert(edge.to, (current, edge.route_id));
                }
            }
        }

        let total_cost = *distances.get(&destination)?;
        let mut path_nodes = vec![destination];
        let mut cursor = destination;
        let mut first_route_id = None;

        while cursor != start {
            let (parent, route_id) = *previous.get(&cursor)?;
            if parent == start {
                first_route_id = route_id;
            }
            path_nodes.push(parent);
            cursor = parent;
        }
        path_nodes.reverse();

        Some(RoutePath {
            nodes: path_nodes,
            route_id: first_route_id,
            total_cost,
        })
    }
}

pub struct PhysicalRouteSelector {
    current_route_id: Option<u64>,
    last_switch_ms: i64,
    cooldown_ms: i64,
    hysteresis_cost: f64,
}

impl Default for PhysicalRouteSelector {
    fn default() -> Self {
        Self::new(DEFAULT_ROUTE_HYSTERESIS_COST, DEFAULT_ROUTE_COOLDOWN_MS)
    }
}

impl PhysicalRouteSelector {
    pub fn new(hysteresis_cost: f64, cooldown_ms: i64) -> Self {
        Self {
            current_route_id: None,
            last_switch_ms: i64::MIN / 2,
            cooldown_ms: cooldown_ms.max(0),
            hysteresis_cost: if hysteresis_cost.is_finite() {
                hysteresis_cost.max(0.0)
            } else {
                DEFAULT_ROUTE_HYSTERESIS_COST
            },
        }
    }

    pub fn current_route_id(&self) -> Option<u64> {
        self.current_route_id
    }

    pub fn reset(&mut self) {
        self.current_route_id = None;
        self.last_switch_ms = i64::MIN / 2;
    }

    pub fn select(
        &mut self,
        candidates: &[PhysicalRouteCandidate],
        profile: TrafficProfile,
        now_ms: i64,
        max_metric_age_ms: i64,
    ) -> RouteDecision {
        let evaluations: Vec<RouteEvaluation> = candidates
            .iter()
            .filter_map(|candidate| {
                evaluate_physical_route(candidate, profile, now_ms, max_metric_age_ms)
            })
            .collect();

        let mut graph = RouteGraph::new();
        for evaluation in &evaluations {
            graph.add_edge(
                GRAPH_SOURCE,
                GRAPH_DESTINATION,
                evaluation.cost,
                Some(evaluation.route_id),
            );
        }
        let best_path = graph.shortest_path(GRAPH_SOURCE, GRAPH_DESTINATION);
        let best = best_path.and_then(|path| {
            let id = path.route_id?;
            evaluations.iter().find(|item| item.route_id == id).copied()
        });

        let Some(best) = best else {
            let had_route = self.current_route_id.is_some();
            self.current_route_id = None;
            return RouteDecision {
                selected_route_id: None,
                selected_cost: None,
                switched: had_route,
                reason: RouteDecisionReason::NoEligibleRoute,
                evaluations,
            };
        };

        let current = self.current_route_id.and_then(|id| {
            evaluations.iter().find(|item| item.route_id == id).copied()
        });

        let (selected, reason) = match (self.current_route_id, current) {
            (None, _) => (best, RouteDecisionReason::InitialSelection),
            (Some(_), None) => (best, RouteDecisionReason::CurrentRouteUnavailable),
            (Some(current_id), Some(current_eval)) if current_id == best.route_id => {
                (current_eval, RouteDecisionReason::KeepCurrent)
            }
            (Some(_), Some(current_eval)) => {
                let improvement = current_eval.cost - best.cost;
                if improvement < self.hysteresis_cost {
                    (current_eval, RouteDecisionReason::HysteresisHold)
                } else if now_ms.saturating_sub(self.last_switch_ms) < self.cooldown_ms {
                    (current_eval, RouteDecisionReason::CooldownHold)
                } else {
                    (best, RouteDecisionReason::BetterRoute)
                }
            }
        };

        let switched = self.current_route_id != Some(selected.route_id);
        if switched {
            self.current_route_id = Some(selected.route_id);
            self.last_switch_ms = now_ms;
        }

        RouteDecision {
            selected_route_id: Some(selected.route_id),
            selected_cost: Some(selected.cost),
            switched,
            reason,
            evaluations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        route_id: u64,
        rtt_ms: f64,
        jitter_ms: f64,
        loss_pct: f64,
        last_probe_ms: i64,
    ) -> PhysicalRouteCandidate {
        PhysicalRouteCandidate {
            route_id,
            available: true,
            validated: true,
            is_vpn: false,
            metrics: Some(PhysicalRouteMetrics {
                srtt_ms: rtt_ms,
                jitter_ms,
                probe_failure_pct: loss_pct,
                packet_loss_pct: Some(loss_pct),
                bufferbloat_ms: Some(0.0),
                bandwidth_mbps: Some(30.0),
                sample_count: 20,
                last_probe_ms,
            }),
        }
    }

    #[test]
    fn probe_failure_window_is_bounded_and_calculates_percentage() {
        let mut failures = ProbeFailureWindow::new(4);
        failures.record(true);
        failures.record(false);
        failures.record(true);
        failures.record(false);
        assert_eq!(failures.failure_pct(), Some(50.0));
        failures.record(true);
        assert_eq!(failures.samples(), 4);
        assert_eq!(failures.failure_pct(), Some(50.0));
        failures.reset();
        assert_eq!(failures.failure_pct(), None);
    }

    #[test]
    fn evaluator_rejects_unvalidated_vpn_unavailable_and_stale_routes() {
        let mut route = candidate(1, 25.0, 2.0, 0.0, 9_000);
        assert!(evaluate_physical_route(&route, TrafficProfile::Game, 10_000, 2_000).is_some());
        route.validated = false;
        assert!(evaluate_physical_route(&route, TrafficProfile::Game, 10_000, 2_000).is_none());
        route.validated = true;
        route.is_vpn = true;
        assert!(evaluate_physical_route(&route, TrafficProfile::Game, 10_000, 2_000).is_none());
        route.is_vpn = false;
        route.available = false;
        assert!(evaluate_physical_route(&route, TrafficProfile::Game, 10_000, 2_000).is_none());
        route.available = true;
        assert!(evaluate_physical_route(&route, TrafficProfile::Game, 12_001, 2_000).is_none());
    }

    #[test]
    fn dijkstra_selects_lowest_cost_parallel_physical_route() {
        let mut graph = RouteGraph::new();
        assert!(graph.add_edge(0, 1, 0.40, Some(10)));
        assert!(graph.add_edge(0, 1, 0.15, Some(20)));
        assert!(!graph.add_edge(0, 1, f64::NAN, Some(30)));
        assert!(!graph.add_edge(0, 1, -1.0, Some(40)));
        let path = graph.shortest_path(0, 1).unwrap();
        assert_eq!(path.route_id, Some(20));
        assert!((path.total_cost - 0.15).abs() < 1e-9);
    }

    #[test]
    fn dijkstra_finds_lowest_cost_multi_hop_path() {
        let mut graph = RouteGraph::new();
        graph.add_edge(0, 2, 0.10, Some(7));
        graph.add_edge(2, 3, 0.10, None);
        graph.add_edge(0, 4, 0.05, Some(8));
        graph.add_edge(4, 3, 0.40, None);
        let path = graph.shortest_path(0, 3).unwrap();
        assert_eq!(path.nodes, vec![0, 2, 3]);
        assert_eq!(path.route_id, Some(7));
        assert!((path.total_cost - 0.20).abs() < 1e-9);
    }

    #[test]
    fn selector_chooses_best_route_and_holds_during_small_fluctuation() {
        let mut selector = PhysicalRouteSelector::new(0.05, 5_000);
        let routes = [
            candidate(1, 40.0, 8.0, 0.8, 1_000),
            candidate(2, 25.0, 2.0, 0.1, 1_000),
        ];
        let first = selector.select(&routes, TrafficProfile::Game, 1_000, 10_000);
        assert_eq!(first.selected_route_id, Some(2));
        assert!(first.switched);
        assert_eq!(first.reason, RouteDecisionReason::InitialSelection);

        let slight_change = [
            candidate(1, 39.0, 8.0, 0.8, 2_000),
            candidate(2, 26.0, 2.0, 0.1, 2_000),
        ];
        let held = selector.select(&slight_change, TrafficProfile::Game, 2_000, 10_000);
        assert_eq!(held.selected_route_id, Some(2));
        assert!(!held.switched);
    }

    #[test]
    fn selector_fails_over_immediately_when_current_route_is_lost() {
        let mut selector = PhysicalRouteSelector::new(0.50, 60_000);
        let initial = [
            candidate(1, 20.0, 1.0, 0.0, 1_000),
            candidate(2, 35.0, 4.0, 0.2, 1_000),
        ];
        assert_eq!(
            selector.select(&initial, TrafficProfile::Game, 1_000, 10_000).selected_route_id,
            Some(1)
        );

        let backup_only = [candidate(2, 35.0, 4.0, 0.2, 1_500)];
        let failover = selector.select(&backup_only, TrafficProfile::Game, 1_500, 10_000);
        assert_eq!(failover.selected_route_id, Some(2));
        assert!(failover.switched);
        assert_eq!(failover.reason, RouteDecisionReason::CurrentRouteUnavailable);
    }

    #[test]
    fn selector_returns_no_route_when_all_measurements_are_stale() {
        let mut selector = PhysicalRouteSelector::default();
        let routes = [candidate(1, 20.0, 1.0, 0.0, 0)];
        let decision = selector.select(&routes, TrafficProfile::Game, 20_000, 1_000);
        assert_eq!(decision.selected_route_id, None);
        assert_eq!(decision.reason, RouteDecisionReason::NoEligibleRoute);
    }

    #[test]
    fn health_classifier_distinguishes_degraded_and_down() {
        let mut route = candidate(1, 25.0, 2.0, 0.0, 1_000);
        assert_eq!(classify_route_health(&route, 1_000, 10_000), RouteHealth::Healthy);
        route.metrics.as_mut().unwrap().packet_loss_pct = Some(6.0);
        assert_eq!(classify_route_health(&route, 1_000, 10_000), RouteHealth::Degraded);
        route.available = false;
        assert_eq!(classify_route_health(&route, 1_000, 10_000), RouteHealth::Down);
    }
}
