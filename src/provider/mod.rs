//! Data sources.
//!
//! The public tier reads CloudFormation availability from the Builder Center
//! capabilities API, asks the AWS Knowledge MCP server for products and APIs (and for
//! CloudFormation when the API fails), and for ESC, AWS China and AWS GovCloud (US) targets reads the partition's user guide.
//! China, which neither covers, reads the Region's schema bundle and the AWS SDK
//! endpoint data. All are fetched on every run; Terraform input also fetches the
//! providers' type maps. Partition facts are bundled. Parsing is separated from
//! fetching so tests run offline against fixtures.

pub mod aws_call;
pub mod capabilities;
pub mod china;
pub mod guide;
pub mod http;
pub mod knowledge;
pub mod live;
pub mod partition;
pub mod schema;
pub mod snapshot;
pub mod terraform;

use crate::error::Result;
use crate::extractor::PartitionFacts;

/// Pages followed per list call. The longest real list, the Knowledge MCP dump of
/// CloudFormation types, takes about 23.
pub const MAX_PAGES: usize = 100;

/// The page tokens of one list call, so a server that never ends its list, or hands
/// back the token it was just given, cannot keep the scan running or growing.
pub struct Pages {
    seen: std::collections::BTreeSet<String>,
    limit: usize,
}

impl Default for Pages {
    fn default() -> Self {
        Self::new(MAX_PAGES)
    }
}

impl Pages {
    pub fn new(limit: usize) -> Self {
        Self {
            seen: Default::default(),
            limit,
        }
    }

    /// Records the token that follows a page: `true` if another page may be read, `false`
    /// if the token was seen before or the page limit is reached.
    pub fn follow(&mut self, token: &str) -> bool {
        self.seen.len() + 1 < self.limit && self.seen.insert(token.to_string())
    }
}

/// Everything the public tier knows after one fetch.
#[derive(Debug, Clone)]
pub struct PublicData {
    pub partition: PartitionFacts,
    pub knowledge: knowledge::Knowledge,
    /// Where services and APIs, CloudFormation types and config values, and products
    /// came from (none for China); `None` without availability data.
    pub urls: Option<(String, String, Option<String>)>,
    /// China: the Region's schema bundle as downloaded, for property checks.
    pub bundle: Option<(String, Vec<u8>)>,
    /// The user guide's service pages; `None` for a partition without one.
    pub guide: Option<guide::GuideData>,
    /// `None` unless the input is a Terraform plan.
    pub tf: Option<terraform::TfMaps>,
}

/// Fetches the availability data (without `needs`, none: the sources have no data for
/// the target) and, in the ESC partition, the guide, in parallel. Any failure other
/// than the capabilities API's is a data-source failure (exit 3).
pub fn fetch_public(
    client: &http::Client,
    target_region: &str,
    partition: PartitionFacts,
    tf: Option<terraform::TfMaps>,
    needs: Option<&knowledge::Needs>,
    want: Option<&guide::Want>,
) -> Result<PublicData> {
    let user_guide = guide::for_partition(&partition.target_partition);
    let china = partition.target_partition == china::PARTITION;
    let (fetched, guide) = std::thread::scope(|s| {
        let g = s.spawn(|| {
            user_guide
                .map(|g| guide::fetch(client, g, want))
                .transpose()
        });
        let k = needs
            .map(|n| -> Result<_> {
                if china {
                    let c = china::fetch(client, &partition, Some(n))?;
                    return Ok((
                        c.knowledge,
                        (china::ENDPOINTS_URL.to_string(), c.bundle_url.clone(), None),
                        c.bundle.map(|b| (c.bundle_url, b)),
                        c.offered,
                    ));
                }
                let Availability {
                    mut regions,
                    cfn_url,
                    products_url,
                } = availability(client, &[target_region], n)?;
                Ok((
                    regions.remove(0),
                    (
                        knowledge::URL.to_string(),
                        cfn_url.to_string(),
                        Some(products_url.to_string()),
                    ),
                    None,
                    std::collections::BTreeSet::new(),
                ))
            })
            .transpose();
        (k, g.join().expect("guide fetch does not panic"))
    });
    let (mut knowledge, urls, bundle, offered) = match fetched? {
        Some((k, urls, bundle, offered)) => (k, Some(urls), bundle, offered),
        None => (
            knowledge::Knowledge::default(),
            None,
            None,
            Default::default(),
        ),
    };
    let guide = guide?;
    if let (true, Some(g)) = (china, &guide)
        && let Some(name) = partition::region_name(&partition.target_region)
    {
        narrow_to_guide(&mut knowledge, g, &name, &offered);
    }
    Ok(PublicData {
        partition,
        knowledge,
        urls,
        bundle,
        guide,
        tf,
    })
}

/// AWS China publishes no availability data per Region but its user guide. Its schema
/// bundle registers types of services a Region does not offer: where the guide lists
/// the service in other Regions only and the AWS SDK endpoint data has no endpoint for
/// it in the Region (`offered`), its registered types are not available, decided by the
/// guide. Where the two disagree, the endpoint data stands. A service the endpoint data
/// does not list in any partition is available where the guide lists it in the Region.
pub fn narrow_to_guide(
    knowledge: &mut knowledge::Knowledge,
    g: &guide::GuideData,
    region_name: &str,
    offered: &std::collections::BTreeSet<String>,
) {
    let absent: Vec<&str> = g
        .absent_from(region_name)
        .into_iter()
        .filter(|p| !offered.contains(*p))
        .collect();
    // A service the endpoint data does not list in any partition is available where
    // the guide lists it in the Region.
    let present = g.present_in(region_name);
    let unlisted: Vec<String> = knowledge.unlisted.iter().cloned().collect();
    for id in unlisted {
        let listed_here = crate::services::index()
            .by_service_id(&id)
            .is_some_and(|s| present.contains(s.endpoint_prefix.as_str()));
        if listed_here {
            knowledge.services.insert(id.clone(), true);
            knowledge.by_guide.insert(id);
        }
    }
    // Pages mapped by resource type: the type's service must be missing from the
    // endpoint data as well. DocumentDB, Neptune and Aurora share the `rds` endpoint,
    // which both China Regions offer, so their pages never narrow a type on their own.
    let absent_types = g.absent_types_from(region_name);
    let mapper = crate::type_mapper::TypeMapper::new(None);
    for (t, registered) in knowledge.types.iter_mut() {
        let service = mapper.cfn_service(t);
        let by_service = service.as_deref().is_some_and(|p| absent.contains(&p));
        let by_type = absent_types.iter().any(|p| t.starts_with(p))
            && service.as_deref().is_none_or(|p| !offered.contains(p));
        if *registered && (by_service || by_type) {
            *registered = false;
            knowledge.by_guide.insert(t.clone());
        }
    }
}

/// Availability data for several Regions.
#[derive(Debug)]
pub struct Availability {
    /// In the order the Regions were asked for.
    pub regions: Vec<knowledge::Knowledge>,
    /// Where the CloudFormation types and config values came from.
    pub cfn_url: &'static str,
    /// Where the product states came from: the capabilities API with the Knowledge
    /// MCP server, or the Knowledge MCP server alone.
    pub products_url: &'static str,
}

/// CloudFormation types, config values and products from the capabilities API, one
/// download each for all `regions`; APIs, the not-expanding state and products only it
/// lists from the Knowledge MCP server; all in parallel. When the API fails, the
/// Knowledge MCP server answers alone.
pub fn availability(
    client: &http::Client,
    regions: &[&str],
    needs: &knowledge::Needs,
) -> Result<Availability> {
    use knowledge::Parts;
    let (cfn, products, rest) = std::thread::scope(|s| {
        let cfn = s.spawn(|| capabilities::fetch_cfn(client, regions));
        let products = s.spawn(|| capabilities::fetch_products(client, regions));
        let rest: Vec<_> = regions
            .iter()
            .map(|r| s.spawn(move || knowledge::fetch(client, r, needs, Parts::Lean)))
            .collect();
        let rest: Vec<_> = rest
            .into_iter()
            .map(|h| h.join().expect("Knowledge MCP fetch does not panic"))
            .collect();
        let join = "capabilities fetch does not panic";
        (cfn.join().expect(join), products.join().expect(join), rest)
    });
    let mut out = rest.into_iter().collect::<Result<Vec<_>>>()?;
    let products_url = match products {
        Ok(mut p) => {
            for (k, r) in out.iter_mut().zip(regions) {
                k.add_products_from(p.remove(*r).unwrap_or_default());
            }
            capabilities::URL
        }
        Err(e) => {
            crate::tui::note(&format!(
                "esc-preflight: {e}; reading products from the AWS Knowledge MCP server only"
            ));
            knowledge::URL
        }
    };
    match cfn {
        Ok(mut cfn) => {
            for (k, r) in out.iter_mut().zip(regions) {
                k.add_cfn(cfn.remove(*r).unwrap_or_default(), needs);
            }
            Ok(Availability {
                regions: out,
                cfn_url: capabilities::URL,
                products_url,
            })
        }
        Err(e) => {
            crate::tui::note(&format!(
                "esc-preflight: {e}; reading CloudFormation availability from the AWS Knowledge MCP server"
            ));
            for (k, r) in out.iter_mut().zip(regions) {
                let c = knowledge::fetch(client, r, needs, Parts::CfnOnly)?;
                k.types.extend(c.types);
                k.config = c.config;
                k.mark_unknown_types(needs);
            }
            Ok(Availability {
                regions: out,
                cfn_url: knowledge::URL,
                products_url,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_loop_or_a_runaway_list_stops() {
        let mut p = Pages::default();
        assert!(p.follow("a") && p.follow("b"));
        assert!(!p.follow("a"), "a repeated token ends the list");
        let mut p = Pages::default();
        let followed = (0..MAX_PAGES * 2)
            .take_while(|i| p.follow(&i.to_string()))
            .count();
        assert_eq!(
            followed,
            MAX_PAGES - 1,
            "the last page read has no successor"
        );
    }

    #[test]
    fn the_china_guide_narrows_availability() {
        let mut g = guide::tests::fixture();
        for (slug, svc, regions) in [
            ("lambda", "workspaces", "China (Ningxia)"),
            ("rds", "budgets", "China (Ningxia)"),
            ("cdk", "s3", "China (Beijing) China (Ningxia)"),
        ] {
            let p = g.pages.iter_mut().find(|p| p.slug == slug).unwrap();
            p.services = vec![svc.into()];
            p.regions = regions.into();
        }
        let mut k = knowledge::Knowledge::default();
        for t in [
            "AWS::WorkSpaces::Workspace",
            "AWS::S3::Bucket",
            "AWS::Budgets::Budget",
        ] {
            k.types.insert(t.into(), true);
        }
        // The endpoint data lists budgets (partition-wide) and s3, not workspaces.
        let offered = std::collections::BTreeSet::from(["budgets".to_string(), "s3".to_string()]);
        narrow_to_guide(&mut k, &g, "China (Beijing)", &offered);
        assert!(!k.types["AWS::WorkSpaces::Workspace"]);
        assert!(k.by_guide.contains("AWS::WorkSpaces::Workspace"));
        assert!(k.types["AWS::S3::Bucket"], "on the guide in both Regions");
        assert!(k.types["AWS::Budgets::Budget"], "the endpoint data stands");
        assert_eq!(k.by_guide.len(), 1);
        // A page mapped by type narrows only where the endpoint data lacks the service.
        let p = g.pages.iter_mut().find(|p| p.slug == "rds").unwrap();
        p.services.clear();
        p.type_prefixes = vec!["AWS::Budgets::".into()];
        let mut k3 = knowledge::Knowledge::default();
        k3.types.insert("AWS::Budgets::Budget".into(), true);
        narrow_to_guide(&mut k3, &g, "China (Beijing)", &offered);
        assert!(
            k3.types["AWS::Budgets::Budget"],
            "budgets is in the endpoint data"
        );
        narrow_to_guide(
            &mut k3,
            &g,
            "China (Beijing)",
            &std::collections::BTreeSet::new(),
        );
        assert!(!k3.types["AWS::Budgets::Budget"]);
        // A service the endpoint data does not list is available where the guide says so.
        k.unlisted.insert("WorkSpaces".into());
        k.services.insert("WorkSpaces".into(), false);
        narrow_to_guide(&mut k, &g, "China (Ningxia)", &offered);
        assert_eq!(k.services.get("WorkSpaces"), Some(&true));
        k.services.insert("WorkSpaces".into(), false);
        narrow_to_guide(&mut k, &g, "China (Beijing)", &offered);
        assert_eq!(k.services.get("WorkSpaces"), Some(&false));
    }

    /// Hits the real public sources. Run with `cargo test -- --ignored`.
    #[test]
    #[ignore = "network"]
    fn live_public_fetch() {
        let client = http::Client::new(std::time::Duration::from_secs(60)).unwrap();
        let tf = terraform::fetch(&client).unwrap();
        assert_eq!(
            tf.aws_service_id("aws_lb"),
            Some("Elastic Load Balancing v2")
        );
        let needs = knowledge::Needs {
            types: ["AWS::Lambda::Function".to_string()].into(),
            ..knowledge::Needs::default()
        };
        let d = fetch_public(
            &client,
            "eusc-de-east-1",
            partition::facts("eusc-de-east-1").unwrap(),
            Some(tf),
            Some(&needs),
            None,
        )
        .unwrap();
        assert_eq!(d.knowledge.types.get("AWS::Lambda::Function"), Some(&true));
        let g = d.guide.as_ref().unwrap();
        let unmapped = guide::unmapped(g);
        assert!(unmapped.is_empty(), "{unmapped:?}");
    }
}
