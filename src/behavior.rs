use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::ioc::{self, ExtractOptions, Ioc, IocKind, IocReport, IocSort, PatternList, defang};
use crate::output::{self, OutputFormat};

const MAX_BEHAVIOR_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BEHAVIOR_EVENTS: usize = 2_000;
const BEHAVIOR_REPORT_KIND: &str = "asphdex-behavior-report";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BehaviorInputDocument {
    kind: Option<String>,
    schema_version: u32,
    case_id: String,
    sample_sha256: String,
    source: String,
    events: Vec<BehaviorInputEvent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BehaviorInputEvent {
    kind: String,
    detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BehaviorTlsFingerprints {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ja3: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ja4: Vec<String>,
}

impl BehaviorTlsFingerprints {
    pub fn is_empty(&self) -> bool {
        self.ja3.is_empty() && self.ja4.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BehaviorIndicatorsReport {
    pub kind: &'static str,
    pub schema_version: u32,
    pub case_id: String,
    pub sample_sha256: String,
    pub source: String,
    pub event_count: usize,
    pub network_event_count: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub event_kind_counts: BTreeMap<String, usize>,
    pub observables: IocReport,
    #[serde(default, skip_serializing_if = "BehaviorTlsFingerprints::is_empty")]
    pub tls_fingerprints: BehaviorTlsFingerprints,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum BehaviorObservableKind {
    Domain,
    Ipv4,
    Ipv6,
    Url,
}

impl BehaviorObservableKind {
    fn matches_ioc(self, kind: IocKind) -> bool {
        matches!(
            (self, kind),
            (Self::Domain, IocKind::Domain)
                | (Self::Ipv4, IocKind::Ipv4)
                | (Self::Ipv6, IocKind::Ipv6)
                | (Self::Url, IocKind::Url)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum BehaviorEventKind {
    #[value(name = "dns-query")]
    DnsQuery,
    #[value(name = "network-connection")]
    NetworkConnection,
}

impl BehaviorEventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::DnsQuery => "dns-query",
            Self::NetworkConnection => "network-connection",
        }
    }
}

pub struct BehaviorExtractConfig<'a> {
    pub path: &'a Path,
    pub allowlist: &'a PatternList,
    pub denylist: &'a PatternList,
    pub sort: IocSort,
    pub max_locations: usize,
    pub max_matches: usize,
    pub defanged: bool,
    pub only: &'a [BehaviorObservableKind],
    pub event_kinds: &'a [BehaviorEventKind],
}

pub fn analyze_file(config: BehaviorExtractConfig<'_>) -> Result<BehaviorIndicatorsReport> {
    let raw = if config.path == Path::new("-") {
        crate::input::read_limited_stdin_text(MAX_BEHAVIOR_BYTES, "behavior report")?
    } else {
        crate::input::read_regular_text_file_limited(
            config.path,
            MAX_BEHAVIOR_BYTES,
            "behavior report",
        )?
    };
    analyze_str(&raw, config)
}

pub fn analyze_str(
    json_text: &str,
    config: BehaviorExtractConfig<'_>,
) -> Result<BehaviorIndicatorsReport> {
    let doc: BehaviorInputDocument =
        serde_json::from_str(json_text).context("invalid behavior report or capture JSON")?;

    ensure!(
        doc.schema_version == 1,
        "unsupported behavior schema version: {}",
        doc.schema_version
    );
    if let Some(kind) = &doc.kind {
        ensure!(
            kind == BEHAVIOR_REPORT_KIND,
            "unsupported behavior report kind '{kind}'"
        );
    }
    let sample_sha256 = doc.sample_sha256.trim().to_ascii_lowercase();
    ensure!(
        sample_sha256.len() == 64 && sample_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid sampleSha256 in behavior input"
    );
    ensure!(
        doc.events.len() <= MAX_BEHAVIOR_EVENTS,
        "behavior event count {} exceeds {MAX_BEHAVIOR_EVENTS} limit",
        doc.events.len()
    );

    let source_display = if config.path == Path::new("-") {
        "stdin".to_owned()
    } else {
        config.path.display().to_string()
    };
    let event_count = doc.events.len();
    let mut network_event_count = 0usize;
    let mut merged: BTreeMap<(IocKind, String), Ioc> = BTreeMap::new();
    let mut seen_event_locs: HashSet<(IocKind, String, usize)> = HashSet::new();
    let mut match_limit_reached = false;
    let include_ip = config.only.is_empty()
        || config.only.contains(&BehaviorObservableKind::Ipv4)
        || config.only.contains(&BehaviorObservableKind::Ipv6);
    let include_domain =
        config.only.is_empty() || config.only.contains(&BehaviorObservableKind::Domain);
    let include_url = config.only.is_empty() || config.only.contains(&BehaviorObservableKind::Url);
    let mut ja3_set = BTreeSet::new();
    let mut ja4_set = BTreeSet::new();
    let mut event_kind_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, event) in doc.events.iter().enumerate() {
        *event_kind_counts.entry(event.kind.clone()).or_insert(0) += 1;
        let is_network = matches!(event.kind.as_str(), "network-connection" | "dns-query");
        if !is_network {
            continue;
        }
        network_event_count += 1;
        if !config.event_kinds.is_empty()
            && !config
                .event_kinds
                .iter()
                .any(|allowed| allowed.as_str() == event.kind)
        {
            continue;
        }
        if config.only.is_empty() && event.kind == "network-connection" {
            collect_tls_fingerprints(&event.detail, &mut ja3_set, &mut ja4_set);
        }
        let one_based_pos = idx + 1;
        let opts = ExtractOptions {
            include_ip,
            include_domain,
            include_url,
            allowlist: config.allowlist.clone(),
            denylist: config.denylist.clone(),
            sort: IocSort::Kind,
            source: source_display.clone(),
            max_locations: config.max_locations,
            max_matches: config.max_matches,
            ..Default::default()
        };
        let sub = ioc::extract(&event.detail, opts);
        match_limit_reached |= sub.match_limit_reached;

        for mut ioc_item in sub.iocs {
            if !matches!(
                ioc_item.kind,
                IocKind::Domain | IocKind::Ipv4 | IocKind::Ipv6 | IocKind::Url
            ) {
                continue;
            }
            if !config.only.is_empty()
                && !config
                    .only
                    .iter()
                    .any(|allowed| allowed.matches_ioc(ioc_item.kind))
            {
                continue;
            }
            if config.defanged {
                ioc_item.value = defang(&ioc_item);
            }
            let first_col = ioc_item.first_column;
            for loc in &mut ioc_item.locations {
                loc.line = one_based_pos;
            }
            let key = (ioc_item.kind, ioc_item.value.clone());
            match merged.get_mut(&key) {
                Some(existing) => {
                    existing.occurrences += ioc_item.occurrences;
                    existing.last_line = Some(one_based_pos);
                    for loc in ioc_item.locations {
                        if seen_event_locs.insert((key.0, key.1.clone(), loc.line)) {
                            if existing.locations.len() < config.max_locations {
                                existing.locations.push(loc);
                            } else {
                                existing.locations_truncated = true;
                            }
                        }
                    }
                    if ioc_item.locations_truncated {
                        existing.locations_truncated = true;
                    }
                }
                None => {
                    ioc_item.first_line = Some(one_based_pos);
                    ioc_item.last_line = Some(one_based_pos);
                    ioc_item.first_column = first_col;
                    for loc in &ioc_item.locations {
                        seen_event_locs.insert((key.0, key.1.clone(), loc.line));
                    }
                    merged.insert(key, ioc_item);
                }
            }
        }
    }

    let mut iocs: Vec<Ioc> = merged.into_values().collect();
    match config.sort {
        IocSort::Kind => {}
        IocSort::Value => iocs.sort_by(|l, r| l.value.cmp(&r.value).then(l.kind.cmp(&r.kind))),
        IocSort::Count => iocs.sort_by(|l, r| {
            r.occurrences
                .cmp(&l.occurrences)
                .then(l.kind.cmp(&r.kind))
                .then(l.value.cmp(&r.value))
        }),
    }
    let total_occurrences = iocs.iter().map(|i| i.occurrences).sum();
    let total = iocs.len();

    Ok(BehaviorIndicatorsReport {
        kind: "banshee-behavior-indicators",
        schema_version: 1,
        case_id: doc.case_id,
        sample_sha256,
        source: doc.source,
        event_count,
        network_event_count,
        event_kind_counts,
        observables: IocReport {
            input_bytes: json_text.len(),
            source: source_display,
            positions_available: true,
            total,
            total_occurrences,
            match_limit_reached,
            iocs,
        },
        tls_fingerprints: BehaviorTlsFingerprints {
            ja3: ja3_set.into_iter().collect(),
            ja4: ja4_set.into_iter().collect(),
        },
    })
}

fn collect_tls_fingerprints(detail: &str, ja3: &mut BTreeSet<String>, ja4: &mut BTreeSet<String>) {
    for prefix in ["ja3_hash=", "ja3:"] {
        for candidate in scan_prefixed_tokens(detail, prefix) {
            if candidate.len() == 32 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                ja3.insert(candidate.to_ascii_lowercase());
            }
        }
    }
    for prefix in ["ja4_hash=", "ja4:"] {
        for candidate in scan_prefixed_tokens(detail, prefix) {
            if is_valid_ja4(candidate) {
                ja4.insert(candidate.to_ascii_lowercase());
            }
        }
    }
}

fn scan_prefixed_tokens<'a>(detail: &'a str, prefix: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = detail[offset..].find(prefix) {
        let start = offset + rel + prefix.len();
        let token = detail[start..]
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, ']' | ',' | ';' | ')'))
            .next()
            .unwrap_or("")
            .trim();
        if !token.is_empty() {
            out.push(token);
        }
        offset = start;
    }
    out
}

fn is_valid_ja4(candidate: &str) -> bool {
    let mut parts = candidate.split('_');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.len() == 10
        && b.len() == 12
        && c.len() == 12
        && a.starts_with(['t', 'q', 'd'])
        && a.bytes().all(|ch| ch.is_ascii_alphanumeric())
        && b.bytes().all(|ch| ch.is_ascii_hexdigit())
        && c.bytes().all(|ch| ch.is_ascii_hexdigit())
}

pub fn print_report(
    report: &BehaviorIndicatorsReport,
    format: OutputFormat,
    defanged: bool,
    summary: bool,
) -> Result<()> {
    match format {
        OutputFormat::Json => output::with_output(|out| {
            serde_json::to_writer_pretty(&mut *out, report)
                .context("failed to serialize behavior indicators report")?;
            writeln!(out)?;
            Ok(())
        }),
        OutputFormat::Text | OutputFormat::Jsonl | OutputFormat::Csv => {
            if matches!(format, OutputFormat::Text) && summary {
                output::with_output(|out| {
                    writeln!(
                        out,
                        "Behavior sample: {} | events={} network_events={} | iocs={}",
                        report.sample_sha256,
                        report.event_count,
                        report.network_event_count,
                        report.observables.total
                    )?;
                    Ok(())
                })?;
            }
            output::print_ioc_report(&report.observables, format, defanged, summary)
        }
    }
}

pub fn resolve_input_path<'a>(
    positional: Option<&'a Path>,
    file_flag: Option<&'a Path>,
) -> Result<&'a Path> {
    if let Some(p) = positional.or(file_flag) {
        return Ok(p);
    }
    bail!("a VespDex behavior report or capture JSON path is required");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_network_observables_with_one_based_event_positions_only() {
        let sha = "a".repeat(64);
        let doc = serde_json::json!({
            "kind": "asphdex-behavior-report",
            "schemaVersion": 1,
            "caseId": "ecosystem-001",
            "sampleSha256": sha,
            "source": "synthetic-ecosystem",
            "events": [
                { "timestamp": "2026-11-21T10:00:00Z", "kind": "file-write", "detail": "ignored.example.org" },
                { "timestamp": "2026-11-21T10:00:01Z", "kind": "dns-query", "detail": "example.org" },
                { "timestamp": "2026-11-21T10:00:02Z", "kind": "network-connection", "detail": "192.0.2.1" }
            ]
        })
        .to_string();

        let rep = analyze_str(
            &doc,
            BehaviorExtractConfig {
                path: Path::new("report.json"),
                allowlist: &PatternList::default(),
                denylist: &PatternList::default(),
                sort: IocSort::Kind,
                max_locations: 20,
                max_matches: 10_000,
                defanged: false,
                only: &[],
                event_kinds: &[],
            },
        )
        .expect("behavior extract");

        assert_eq!(rep.sample_sha256, sha);
        assert_eq!(rep.event_count, 3);
        assert_eq!(rep.network_event_count, 2);
        let pairs: Vec<(String, Option<usize>)> = rep
            .observables
            .iocs
            .iter()
            .map(|i| (i.value.clone(), i.first_line))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("example.org".to_string(), Some(2)),
                ("192.0.2.1".to_string(), Some(3)),
            ]
        );

        let filtered = analyze_str(
            &doc,
            BehaviorExtractConfig {
                path: Path::new("report.json"),
                allowlist: &PatternList::default(),
                denylist: &PatternList::default(),
                sort: IocSort::Kind,
                max_locations: 20,
                max_matches: 10_000,
                defanged: false,
                only: &[BehaviorObservableKind::Ipv4],
                event_kinds: &[BehaviorEventKind::NetworkConnection],
            },
        )
        .expect("filtered behavior extract");
        assert_eq!(filtered.observables.iocs.len(), 1);
        assert_eq!(filtered.observables.iocs[0].value, "192.0.2.1");
        assert_eq!(filtered.observables.iocs[0].first_line, Some(3));
    }

    #[test]
    fn extracts_ja3_and_ja4_fingerprints_without_breaking_observables() {
        let sha = "b".repeat(64);
        let doc = serde_json::json!({
            "schemaVersion": 1,
            "caseId": "tls-fp-case",
            "sampleSha256": sha,
            "source": "kinedex-dry-run",
            "events": [
                {
                    "timestamp": "2026-11-30T10:00:00Z",
                    "kind": "network-connection",
                    "detail": "tls-sni:c2.example.invalid [ver=0x0303 ja3_hash=0123456789ABCDEF0123456789abcdef ja4_hash=t13d1516h2_8daaf6152771_e5627efa2ab1]"
                }
            ]
        })
        .to_string();

        let rep = analyze_str(
            &doc,
            BehaviorExtractConfig {
                path: Path::new("capture.json"),
                allowlist: &PatternList::default(),
                denylist: &PatternList::default(),
                sort: IocSort::Kind,
                max_locations: 20,
                max_matches: 10_000,
                defanged: false,
                only: &[],
                event_kinds: &[],
            },
        )
        .expect("tls fingerprint extract");
        assert_eq!(
            rep.tls_fingerprints.ja3,
            vec!["0123456789abcdef0123456789abcdef"]
        );
        assert_eq!(
            rep.tls_fingerprints.ja4,
            vec!["t13d1516h2_8daaf6152771_e5627efa2ab1"]
        );
        assert_eq!(rep.event_kind_counts.get("network-connection"), Some(&1));
        assert!(
            rep.observables
                .iocs
                .iter()
                .any(|i| i.value == "c2.example.invalid")
        );
    }
}
