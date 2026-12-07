//! The service pages of a partition's user guide: the ESC User Guide, the AWS China
//! User Guide and the AWS GovCloud (US) User Guide share one layout.
//!
//! Each page's "How X differs" section lists feature differences, attached to findings
//! as notes and matched to resources by the rules in `data/rules.json`. Its "Region
//! availability" section lists the Regions that offer the service.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use super::http::Client;
use crate::error::{Result, ScanError};
use crate::services;

/// A partition's user guide.
#[derive(Debug)]
pub struct Guide {
    /// The partition the guide documents.
    pub partition: &'static str,
    pub base: &'static str,
    /// The table-of-contents node whose children are the service pages.
    pub services_node: &'static str,
    /// Far fewer service pages than this means the layout changed.
    pub min_pages: usize,
    /// Page name to endpoint prefixes and resource types, for pages whose name is not
    /// an endpoint prefix.
    pages_json: &'static str,
    /// The guide's name in report text, such as `ESC User Guide`.
    pub name: &'static str,
}

/// 98 service pages on 2026-10-29.
pub const ESC: Guide = Guide {
    partition: "aws-eusc",
    base: "https://docs.aws.eu/esc/latest/userguide/",
    services_node: "services.html",
    min_pages: 80,
    pages_json: include_str!("../../data/esc-guide-pages.json"),
    name: "ESC User Guide",
};

/// 129 service pages on 2026-11-27.
pub const CHINA: Guide = Guide {
    partition: "aws-cn",
    base: "https://docs.amazonaws.cn/en_us/aws/latest/userguide/",
    services_node: "services.html",
    min_pages: 100,
    pages_json: include_str!("../../data/cn-guide-pages.json"),
    name: "AWS China User Guide",
};

/// 170 service pages on 2026-11-27.
pub const GOVCLOUD: Guide = Guide {
    partition: "aws-us-gov",
    base: "https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/",
    services_node: "using-services.html",
    min_pages: 130,
    pages_json: include_str!("../../data/gov-guide-pages.json"),
    name: "AWS GovCloud (US) User Guide",
};

pub const GUIDES: [&Guide; 3] = [&ESC, &CHINA, &GOVCLOUD];

/// The name of the guide for a target Region, or "user guide" outside the partitions
/// with one.
pub fn name_for(region: &str) -> &'static str {
    crate::provider::partition::facts(region)
        .ok()
        .and_then(|f| for_partition(&f.target_partition))
        .map_or("user guide", |g| g.name)
}

/// The guide of a partition, if it has one.
pub fn for_partition(partition: &str) -> Option<&'static Guide> {
    GUIDES.into_iter().find(|g| g.partition == partition)
}

const PARALLEL: usize = 8;

/// What an input needs from a guide: the pages of its services and resource types, and
/// the pages its rules quote. `None` reads every page.
#[derive(Debug, Default)]
pub struct Want {
    /// SDK endpoint prefixes of the input's resources.
    pub prefixes: BTreeSet<String>,
    /// The input's resource types, as deployed and as written.
    pub types: BTreeSet<String>,
}

impl Want {
    fn wants(&self, guide: &Guide, slug: &str, m: &Mapping) -> bool {
        m.services.iter().any(|s| self.prefixes.contains(s))
            || m.types
                .iter()
                .any(|p| self.types.iter().any(|t| t.starts_with(p.as_str())))
            || crate::rules::all().iter().any(|r| {
                matches!(&r.source, crate::rules::Source::Guide { partition, page, .. }
                    if partition == guide.partition && page == slug)
                    && r.types.iter().any(|t| self.types.contains(t))
            })
    }
}

#[derive(Debug, Clone)]
pub struct Page {
    pub slug: String,
    pub title: String,
    pub url: String,
    /// Endpoint prefixes the page documents.
    pub services: Vec<String>,
    /// Resource-type prefixes the page documents beyond its services.
    pub type_prefixes: Vec<String>,
    /// The documented differences, one entry per list item.
    pub differences: Vec<String>,
    /// The whole differences section as plain text; a page without one is a layout check.
    pub text: String,
    /// The "Region availability" section as plain text; empty when the page has none.
    pub regions: String,
    /// The page has an "Export-controlled content" section (AWS GovCloud (US)): data of
    /// the service that can leave the partition's Regions in normal operation.
    pub export_controlled: bool,
}

#[derive(Debug, Clone)]
pub struct GuideData {
    pub guide: &'static Guide,
    pub toc_url: String,
    pub pages: Vec<Page>,
}

impl GuideData {
    /// Pages relevant to a resource of this service and type.
    pub fn pages_for<'a>(
        &'a self,
        service: Option<&'a str>,
        resource_type: &'a str,
    ) -> impl Iterator<Item = &'a Page> {
        self.pages.iter().filter(move |p| {
            service.is_some_and(|s| p.services.iter().any(|x| x == s))
                || p.type_prefixes
                    .iter()
                    .any(|t| resource_type.starts_with(t.as_str()))
        })
    }

    pub fn page(&self, slug: &str) -> Option<&Page> {
        self.pages.iter().find(|p| p.slug == slug)
    }

    /// Resource-type prefixes of pages mapped by type (DocumentDB, Neptune) whose pages
    /// list Region availability, none of them with `region`.
    pub fn absent_types_from(&self, region: &str) -> Vec<&str> {
        self.absent(region, |p| &p.type_prefixes)
    }

    /// Endpoint prefixes of services a page lists as available in `region`.
    pub fn present_in(&self, region: &str) -> BTreeSet<&str> {
        self.pages
            .iter()
            .filter(|p| p.regions.contains(region))
            .flat_map(|p| p.services.iter().map(String::as_str))
            .collect()
    }

    /// Endpoint prefixes of services whose pages list Region availability, none of
    /// them with `region`, named by its description (`China (Beijing)`).
    pub fn absent_from(&self, region: &str) -> Vec<&str> {
        self.absent(region, |p| &p.services)
    }

    /// The `keys` of pages that list Region availability, none of them with `region`.
    fn absent<'a>(&'a self, region: &str, keys: fn(&Page) -> &Vec<String>) -> Vec<&'a str> {
        let listed = || self.pages.iter().filter(|p| !p.regions.is_empty());
        let present: BTreeSet<&str> = listed()
            .filter(|p| p.regions.contains(region))
            .flat_map(|p| keys(p).iter().map(String::as_str))
            .collect();
        let mut absent: Vec<&str> = listed()
            .flat_map(|p| keys(p).iter().map(String::as_str))
            .filter(|k| !present.contains(k))
            .collect();
        absent.sort_unstable();
        absent.dedup();
        absent
    }
}

#[derive(Deserialize, Default, Clone)]
struct Mapping {
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    types: Vec<String>,
}

pub fn fetch(client: &Client, guide: &'static Guide, want: Option<&Want>) -> Result<GuideData> {
    let base = guide.base;
    let toc_url = format!("{base}toc-contents.json");
    let toc = service_pages(&client.get_text(&toc_url)?, guide)?;
    if toc.len() < guide.min_pages {
        return Err(ScanError::DataSource(format!(
            "{toc_url}: found {} service pages, expected at least {}; the guide layout may have changed",
            toc.len(),
            guide.min_pages
        )));
    }
    let table = table(guide);
    let toc: Vec<(String, String)> = match want {
        None => toc,
        Some(w) => toc
            .into_iter()
            .filter(|(slug, _)| w.wants(guide, slug, &mapping(&table, slug)))
            .collect(),
    };
    if toc.is_empty() {
        return Ok(GuideData {
            guide,
            toc_url,
            pages: Vec::new(),
        });
    }
    let chunk = toc.len().div_ceil(PARALLEL);
    let html: Vec<Result<String>> = std::thread::scope(|s| {
        let handles: Vec<_> = toc
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    part.iter()
                        .map(|(slug, _)| client.get_text(&format!("{base}{slug}.html")))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("fetch thread does not panic"))
            .collect()
    });
    let pages = toc
        .into_iter()
        .zip(html)
        .map(|((slug, title), h)| Ok((slug, title, h?)))
        .collect::<Result<Vec<_>>>()?;
    let data = from_pages(pages, guide);
    let without = data.pages.iter().filter(|p| p.text.is_empty()).count();
    // A few pages without a section say little, but none of several is a layout change;
    // the live guide test reads every page.
    if (data.pages.len() >= 10 && without * 5 > data.pages.len())
        || (data.pages.len() >= 3 && without == data.pages.len())
    {
        return Err(ScanError::DataSource(format!(
            "{base}: {without} of {} service pages have no differences section; the page layout may have changed",
            data.pages.len()
        )));
    }
    Ok(GuideData { toc_url, ..data })
}

/// More service pages than this in a table of contents is not a guide layout: the
/// largest real one has 170.
const MAX_TOC_PAGES: usize = 500;

/// A page name that is one plain path segment: it is appended to the guide's URL, and
/// `/`, `.` segments, `?`, `#`, `%` and `\` would lead the request elsewhere.
fn valid_slug(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `(slug, title)` of every page under the guide's Services node, each page once.
fn service_pages(toc_json: &str, guide: &Guide) -> Result<Vec<(String, String)>> {
    let bad = |w: &str| ScanError::DataSource(format!("{} table of contents: {w}", guide.name));
    let v: Value = serde_json::from_str(toc_json).map_err(|e| bad(&e.to_string()))?;
    let services = v["contents"]
        .as_array()
        .and_then(|c| c.iter().find(|n| n["href"] == guide.services_node))
        .and_then(|n| n["contents"].as_array())
        .ok_or_else(|| bad("no Services node"))?;
    if services.len() > MAX_TOC_PAGES {
        return Err(bad(&format!(
            "{} entries under the Services node, expected at most {MAX_TOC_PAGES}",
            services.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut pages = Vec::new();
    for n in services {
        let Some(slug) = n["href"].as_str().and_then(|h| h.strip_suffix(".html")) else {
            continue;
        };
        let Some(title) = n["title"].as_str() else {
            continue;
        };
        if !valid_slug(slug) {
            let shown: String = slug.chars().take(40).collect();
            return Err(bad(&format!("page name {shown:?} is not a plain name")));
        }
        if seen.insert(slug) {
            pages.push((slug.to_string(), title.to_string()));
        }
    }
    Ok(pages)
}

/// Builds the guide data from fetched pages. Minimum counts are checked by `fetch`.
fn from_pages(pages: Vec<(String, String, String)>, guide: &'static Guide) -> GuideData {
    let table = table(guide);
    let pages = pages
        .into_iter()
        .map(|(slug, title, html)| {
            let m = mapping(&table, &slug);
            let (text, differences) = differences(&html);
            Page {
                url: format!("{}{slug}.html", guide.base),
                slug,
                title,
                services: m.services,
                type_prefixes: m.types,
                differences,
                text,
                regions: section(&html, "Region availability"),
                export_controlled: !section(&html, "Export-controlled content").is_empty(),
            }
        })
        .collect();
    GuideData {
        guide,
        toc_url: String::new(),
        pages,
    }
}

/// A page's services: from the page table, else the endpoint prefix equal to its name.
/// The live guide test lists pages that have neither, for the page table.
fn mapping(table: &BTreeMap<String, Mapping>, slug: &str) -> Mapping {
    match table.get(slug) {
        Some(m) => m.clone(),
        None if services::index().by_endpoint_prefix(slug).is_some() => Mapping {
            services: vec![slug.to_string()],
            types: Vec::new(),
        },
        None => Mapping::default(),
    }
}

fn table(guide: &Guide) -> BTreeMap<String, Mapping> {
    #[derive(Deserialize)]
    struct Table {
        pages: BTreeMap<String, Mapping>,
    }
    serde_json::from_str::<Table>(guide.pages_json)
        .expect("bundled page table is valid")
        .pages
}

/// The HTML after the first `<h2>` whose heading, up to the next `</h2>`, contains
/// `heading`, up to the next `<h2>`. One forward pass: a run of `<h2` with no `</h2>`
/// between them shares one heading text, so only its first `<h2` is tested, and a page
/// of nothing but `<h2` cannot take quadratic time.
fn h2_body<'a>(html: &'a str, heading: &str) -> Option<&'a str> {
    let mut at = 0;
    while let Some(open) = html[at..].find("<h2") {
        let open = at + open;
        let close = open + html[open..].find("</h2>")?;
        if html[open..close].contains(heading) {
            let body = &html[close + 5..];
            return Some(&body[..body.find("<h2").unwrap_or(body.len())]);
        }
        at = close + 5;
    }
    None
}

/// The plain text of the `<h2>` section whose heading contains `heading`.
fn section(html: &str, heading: &str) -> String {
    let Some(body) = h2_body(html, heading) else {
        return String::new();
    };
    let mut text = String::new();
    for (i, chunk) in body.split('<').enumerate() {
        let raw = if i == 0 {
            chunk
        } else {
            chunk.split_once('>').map_or("", |(_, r)| r)
        };
        text.push(' ');
        text.push_str(&decode(raw));
    }
    squash(&text)
}

/// Pages neither in the page table nor named after a known endpoint prefix.
#[cfg(test)]
pub(crate) fn unmapped(g: &GuideData) -> Vec<&str> {
    let table = table(g.guide);
    g.pages
        .iter()
        .filter(|p| {
            !table.contains_key(&p.slug) && services::index().by_endpoint_prefix(&p.slug).is_none()
        })
        .map(|p| p.slug.as_str())
        .collect()
}

/// The "How X differs" section: its plain text and its items. Items are the top-level
/// list items, nested items folded into their parent, and an item under a sub-heading
/// carries it; then the paragraphs and table rows outside lists, which some pages use
/// to state differences.
fn differences(html: &str) -> (String, Vec<String>) {
    let Some(body) = h2_body(html, "differ") else {
        return (String::new(), Vec::new());
    };

    let (mut items, mut text, mut cur, mut heading) =
        (Vec::new(), String::new(), String::new(), String::new());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (mut depth, mut in_heading, mut first_nested) = (0usize, false, false);
    // Paragraphs and table rows outside lists.
    let (mut loose, mut block): (Vec<String>, Option<(String, String)>) = (Vec::new(), None);
    for (i, chunk) in body.split('<').enumerate() {
        let (tag, raw) = if i == 0 {
            ("", chunk)
        } else {
            chunk.split_once('>').unwrap_or((chunk, ""))
        };
        let closing = tag.starts_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        match (name, closing) {
            ("ul" | "ol", false) => {
                depth += 1;
                first_nested = depth > 1;
            }
            ("ul" | "ol", true) => depth = depth.saturating_sub(1),
            ("li", false) if depth == 1 => {
                cur = if heading.is_empty() {
                    String::new()
                } else {
                    format!("{heading}: ")
                };
            }
            ("li", false) if depth > 1 => {
                cur.truncate(cur.trim_end().len());
                let sep = if first_nested && !cur.ends_with(':') {
                    ": "
                } else if first_nested {
                    " "
                } else {
                    "; "
                };
                cur.push_str(sep);
                first_nested = false;
            }
            ("li", true) if depth == 1 => {
                let item = squash(&cur);
                if !item.is_empty() && !item.ends_with(':') {
                    seen.insert(item.clone());
                    items.push(item);
                }
                cur.clear();
            }
            ("h3" | "h4", false) => {
                in_heading = true;
                heading.clear();
            }
            ("h3" | "h4", true) => {
                in_heading = false;
                heading = squash(&heading);
            }
            ("p" | "tr", false) if depth == 0 && block.is_none() => {
                block = Some((name.to_string(), String::new()));
            }
            // A header row names the columns, not a difference.
            ("th", false) if block.as_ref().is_some_and(|(k, _)| k == "tr") => {
                block = Some(("header".into(), String::new()));
            }
            ("tr", true) if block.as_ref().is_some_and(|(k, _)| k == "header") => block = None,
            ("p" | "tr", true) if depth == 0 && block.as_ref().is_some_and(|(k, _)| k == name) => {
                if let Some(b) = block.take().map(|(_, b)| squash(&b))
                    && !b.is_empty()
                    && !b.ends_with(':')
                {
                    // Under a sub-heading, the item carries it, as list items do.
                    let item = if heading.is_empty() {
                        b
                    } else {
                        format!("{heading}: {b}")
                    };
                    if !seen.contains(&item) {
                        loose.push(item);
                    }
                }
            }
            _ => {}
        }
        let inline = matches!(name, "a" | "b" | "i" | "em" | "strong" | "code" | "span");
        let piece = decode(raw);
        let piece = if inline { piece } else { format!(" {piece}") };
        if in_heading {
            heading.push_str(&piece);
        } else if depth >= 1 {
            cur.push_str(&piece);
        } else if let Some((_, b)) = block.as_mut() {
            b.push_str(&piece);
        }
        text.push_str(&piece);
    }
    items.extend(loose);
    (squash(&text), items)
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn decode(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const TOC: &str = crate::test_inputs::GUIDE_TOC;

    fn page(slug: &str) -> (String, String, String) {
        let html = match slug {
            "lambda" => crate::test_inputs::GUIDE_LAMBDA,
            "rds" => crate::test_inputs::GUIDE_RDS,
            _ => crate::test_inputs::GUIDE_GENERIC,
        };
        (slug.into(), slug.into(), html.into())
    }

    pub fn fixture() -> GuideData {
        let pages = service_pages(TOC, &ESC)
            .unwrap()
            .into_iter()
            .map(|(s, _)| page(&s))
            .collect();
        from_pages(pages, &ESC)
    }

    #[test]
    fn reads_the_services_node() {
        let toc = service_pages(TOC, &ESC).unwrap();
        assert!(toc.iter().any(|(s, t)| s == "lambda" && t == "AWS Lambda"));
        assert!(!toc.iter().any(|(s, _)| s == "endpoints"));
    }

    #[test]
    fn maps_pages_to_services() {
        let g = fixture();
        let documents = |s: &str| g.pages.iter().any(|p| p.services.iter().any(|x| x == s));
        assert!(documents("lambda") && documents("cognito-idp") && documents("codepipeline"));
        assert!(!documents("cloudfront"));
        assert!(g.page("cdk").unwrap().services.is_empty());
        let unmapped = unmapped(&g);
        assert!(unmapped.is_empty(), "{unmapped:?}");
        let docdb: Vec<_> = g
            .pages_for(Some("rds"), "AWS::DocDB::DBCluster")
            .map(|p| p.slug.as_str())
            .collect();
        assert_eq!(docdb, ["documentdb", "rds"]);
    }

    #[test]
    fn extracts_items_with_nesting_and_headings() {
        let g = fixture();
        let l = g.page("lambda").unwrap();
        assert_eq!(l.differences[0], "Function URLs is not available.");
        assert_eq!(
            l.differences[1],
            "The following event sources are not available: Apache Kafka; Amazon MQ"
        );
        assert!(l.text.contains("Function URLs is not available"));
        assert!(!l.text.contains("Documentation"));
        let r = g.page("rds").unwrap();
        assert!(r.differences.contains(
            &"Features not available for Aurora PostgreSQL: Optimized Reads".to_string()
        ));
    }

    #[test]
    fn paragraphs_rows_and_region_availability() {
        let html = "<h2>Region availability</h2><p>Available in China (Beijing) Region</p>\
            <h2>How X differs</h2><p>The following differences apply:</p>\
            <ul><li><p>A is not available.</p></li></ul>\
            <p>B is not available.</p><table><tr><th>Feature</th><th>State</th></tr>\
            <tr><td><p>C</p></td><td>not supported</td></tr></table>\
            <h2>Documentation</h2>";
        let (_, d) = differences(html);
        assert_eq!(
            d,
            [
                "A is not available.",
                "B is not available.",
                "C not supported"
            ]
        );
        let (_, d) = differences(
            "<h2>How X differs</h2><h3>Workflows</h3><p>Triggers are not available.</p><h2>D</h2>",
        );
        assert_eq!(d, ["Workflows: Triggers are not available."]);
        assert_eq!(
            section(html, "Region availability"),
            "Available in China (Beijing) Region"
        );
        let mut g = fixture();
        g.pages[0].regions = section(html, "Region availability");
        g.pages[0].services = vec!["x".into()];
        assert_eq!(g.absent_from("China (Ningxia)"), ["x"]);
        assert!(g.absent_from("China (Beijing)").is_empty());
    }

    #[test]
    fn wants_the_pages_of_the_input() {
        let table = table(&ESC);
        let w = Want {
            prefixes: BTreeSet::from(["lambda".to_string()]),
            types: BTreeSet::from(["AWS::DocDB::DBCluster".to_string()]),
        };
        assert!(w.wants(&ESC, "lambda", &mapping(&table, "lambda")));
        assert!(w.wants(&ESC, "documentdb", &mapping(&table, "documentdb")));
        assert!(!w.wants(&ESC, "sagemaker-ai", &mapping(&table, "sagemaker-ai")));
        // A page a rule quotes for one of the input's types, whatever it maps to.
        let quoted = crate::rules::all()
            .iter()
            .find_map(|r| match &r.source {
                crate::rules::Source::Guide {
                    partition, page, ..
                } if partition == "aws-eusc" && !r.types.is_empty() => {
                    Some((page.clone(), r.types[0].clone()))
                }
                _ => None,
            })
            .unwrap();
        let by_rule = Want {
            types: BTreeSet::from([quoted.1]),
            ..Want::default()
        };
        assert!(by_rule.wants(&ESC, &quoted.0, &Mapping::default()));
    }

    #[test]
    fn every_partition_has_its_guide() {
        for g in GUIDES {
            assert!(g.base.starts_with("https://") && g.base.ends_with('/'));
            assert!(!table(g).is_empty() || g.partition != "aws-eusc");
        }
        assert_eq!(for_partition("aws-cn").map(|g| g.name), Some(CHINA.name));
        assert!(for_partition("aws").is_none());
    }

    /// The first version of `h2_body`, which rescans the page from every `<h2`.
    fn h2_body_rescanning<'a>(html: &'a str, heading: &str) -> Option<&'a str> {
        let start = html.match_indices("<h2").map(|(i, _)| i).find(|&i| {
            html[i..]
                .split_once("</h2>")
                .is_some_and(|(h, _)| h.contains(heading))
        })?;
        let body = &html[start..];
        let body = &body[body.find("</h2>").map_or(0, |i| i + 5)..];
        Some(&body[..body.find("<h2").unwrap_or(body.len())])
    }

    #[test]
    fn the_linear_section_search_selects_what_the_rescanning_one_did() {
        let parts = ["<h2", "</h2>", "<h2>", "differ", "x", "<p>", "</h2"];
        let mut seqs: Vec<Vec<usize>> = vec![vec![]];
        let mut checked = 0;
        for _ in 0..6 {
            seqs = seqs
                .iter()
                .flat_map(|s| {
                    (0..parts.len()).map(move |i| {
                        let mut t = s.clone();
                        t.push(i);
                        t
                    })
                })
                .collect();
            for s in &seqs {
                let html: String = s.iter().map(|&i| parts[i]).collect();
                for heading in ["differ", "x"] {
                    assert_eq!(
                        h2_body(&html, heading),
                        h2_body_rescanning(&html, heading),
                        "{html:?} {heading}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 200_000);
    }

    #[test]
    fn a_crafted_page_is_parsed_in_linear_time() {
        let start = std::time::Instant::now();
        // Each of these took minutes with the rescanning search or the rebuilt strings.
        let heads = format!("{}</h2>", "<h2".repeat(300_000));
        assert!(section(&heads, "Region availability").is_empty());
        let nested = format!("<h2>differ</h2><ul><li><ul>{}", "<li>x".repeat(100_000));
        let (_, items) = differences(&nested);
        assert_eq!(items.len(), 0);
        let loose: String = (0..100_000).map(|i| format!("<p>item {i}</p>")).collect();
        let (_, items) = differences(&format!("<h2>differ</h2>{loose}"));
        assert_eq!(items.len(), 100_000);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn page_names_are_plain_segments() {
        let toc = |href: &str| {
            format!(
                r#"{{"contents":[{{"href":"services.html","contents":[
                {{"href":"{href}","title":"T"}},{{"href":"lambda.html","title":"L"}}]}}]}}"#
            )
        };
        for ok in ["lambda", "sagemaker-ai", "cognito-idp", "a.b_c-1"] {
            assert!(
                service_pages(&toc(&format!("{ok}.html")), &ESC).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "../../../lambda/latest/dg/welcome",
            "a/b",
            "..",
            ".hidden",
            "a%2e%2e",
            "a?x=1",
            "a#b",
            "a\\\\b",
            "-x",
            "",
            "a\\u001b[2Jb",
        ] {
            let e = service_pages(&toc(&format!("{bad}.html")), &ESC).unwrap_err();
            assert_eq!(e.exit_code(), 3, "{bad}");
            assert!(!e.to_string().contains('\u{1b}'), "{bad}");
        }
    }

    #[test]
    fn a_table_of_contents_is_bounded_and_without_repeats() {
        let entry = |i: usize| format!(r#"{{"href":"p{i}.html","title":"T"}}"#);
        let toc = |entries: Vec<String>| {
            format!(
                r#"{{"contents":[{{"href":"services.html","contents":[{}]}}]}}"#,
                entries.join(",")
            )
        };
        let many = toc((0..MAX_TOC_PAGES + 1).map(entry).collect());
        assert!(service_pages(&many, &ESC).is_err());
        let limit = toc((0..MAX_TOC_PAGES).map(entry).collect());
        assert_eq!(service_pages(&limit, &ESC).unwrap().len(), MAX_TOC_PAGES);
        let twice = toc(vec![entry(1), entry(2), entry(1)]);
        let pages = service_pages(&twice, &ESC).unwrap();
        assert_eq!(pages.len(), 2);
    }

    #[test]
    fn a_page_without_section_has_no_text() {
        let (t, d) = differences("<h1>X</h1><p>no section</p>");
        assert!(t.is_empty() && d.is_empty());
    }
}
