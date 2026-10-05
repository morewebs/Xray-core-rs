//! Native app/geodata configuration and reload lifecycle.
mod cron;

use super::{GeoDataRegistry, GeoDataStore};
use crate::{config::GeodataConfig, proto::xray::app::geodata};
use anyhow::{Context, Result, ensure};
pub use cron::Schedule;
use std::{future::Future, io::Write, path::PathBuf, pin::Pin, sync::Arc};
use tokio_util::sync::CancellationToken;

pub type FetchFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
/// Routed HTTP/TLS belongs to the runtime dispatcher, not to the asset store.
pub trait AssetFetcher: Send + Sync {
    fn fetch<'a>(&'a self, outbound: &'a str, url: &'a str) -> FetchFuture<'a>;
}

/// JSON Build validates assets even when no cron is configured. Direct wire
/// constructors bypass that builder; an empty wire cron is a complete no-op.
pub fn build_config(config: &GeodataConfig) -> Result<geodata::Config> {
    if let Some(wire) = &config.wire_config {
        return Ok(wire.clone());
    }
    if let Some(cron) = &config.cron {
        Schedule::parse(cron).context("invalid geodata cron")?;
    }
    let store = GeoDataStore::from_env()?;
    let mut assets = Vec::with_capacity(config.assets.len());
    for asset in &config.assets {
        validate_https(&asset.url)?;
        store
            .resolve_asset(&asset.file)
            .with_context(|| format!("invalid geodata asset file {:?}", asset.file))?;
        assets.push(geodata::Asset {
            url: asset.url.clone(),
            file: asset.file.clone(),
        });
    }
    Ok(geodata::Config {
        cron: config.cron.clone().unwrap_or_default(),
        outbound: config.outbound.clone(),
        assets,
    })
}

fn validate_https(input: &str) -> Result<()> {
    // Go ParseRequestURI rejects leading whitespace and all raw controls,
    // unlike the WHATWG parser which trims or removes them. Path spaces
    // remain valid source input and the original URL is retained on wire.
    ensure!(
        !input.bytes().any(|byte| byte < 0x20 || byte == 0x7f),
        "invalid geodata asset url: control character"
    );
    let (scheme, rest) = input
        .split_once("://")
        .context("invalid geodata asset url: scheme must be https")?;
    ensure!(
        scheme.eq_ignore_ascii_case("https"),
        "invalid geodata asset url: scheme must be https"
    );
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    ensure!(
        !authority.is_empty() && !authority.contains(['\\', ' ', '#']),
        "invalid geodata asset url: invalid host"
    );
    let before_query = input.split('?').next().unwrap_or(input).as_bytes();
    let mut cursor = 0;
    while cursor < before_query.len() {
        if before_query[cursor] == b'%' {
            ensure!(
                before_query
                    .get(cursor + 1)
                    .is_some_and(u8::is_ascii_hexdigit)
                    && before_query
                        .get(cursor + 2)
                        .is_some_and(u8::is_ascii_hexdigit),
                "invalid geodata asset url: invalid escape"
            );
            cursor += 2;
        }
        cursor += 1;
    }
    let url = reqwest::Url::parse(input).context("invalid geodata asset url")?;
    ensure!(
        url.scheme() == "https" && url.host_str().is_some(),
        "invalid geodata asset url: scheme must be https"
    );
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ReloadPlan {
    pub schedule: Schedule,
    pub outbound: String,
    pub assets: Vec<geodata::Asset>,
}

pub fn compile(config: &GeodataConfig) -> Result<Option<ReloadPlan>> {
    let wire = build_config(config)?;
    if wire.cron.is_empty() {
        return Ok(None);
    }
    let schedule = Schedule::parse(&wire.cron).context("invalid geodata cron")?;
    ensure!(
        wire.assets.is_empty(),
        "geodata HTTPS asset downloads require the source Chrome TLS handshake, which is not integrated"
    );
    Ok(Some(ReloadPlan {
        schedule,
        outbound: wire.outbound,
        assets: wire.assets,
    }))
}

impl ReloadPlan {
    /// Run serially; missed ticks are skipped, and shutdown waits for a reload.
    pub async fn run(
        self,
        registry: Arc<GeoDataRegistry>,
        fetcher: Option<Arc<dyn AssetFetcher>>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut next = self.schedule.next_after(chrono::Utc::now());
        loop {
            let now = chrono::Utc::now();
            let Some(due) = next else {
                cancel.cancelled().await;
                return Ok(());
            };
            let wait = (due - now).to_std().unwrap_or_default();
            tokio::select! { _=cancel.cancelled()=>return Ok(()), _=tokio::time::sleep(wait)=>{} }
            let result = self.execute(registry.clone(), fetcher.as_deref()).await;
            if let Err(error) = result {
                tracing::warn!(%error,"scheduled geodata reload failed");
            }
            next = self.schedule.after_tick(due, chrono::Utc::now());
        }
    }

    pub async fn execute(
        &self,
        registry: Arc<GeoDataRegistry>,
        fetcher: Option<&dyn AssetFetcher>,
    ) -> Result<()> {
        let store = GeoDataStore::from_env()?;
        self.execute_with_store(registry, fetcher, &store).await
    }

    async fn execute_with_store(
        &self,
        registry: Arc<GeoDataRegistry>,
        fetcher: Option<&dyn AssetFetcher>,
        store: &GeoDataStore,
    ) -> Result<()> {
        let mut staged = Vec::with_capacity(self.assets.len());
        if !self.assets.is_empty() {
            let fetcher =
                fetcher.context("geodata asset downloads require a routed HTTPS connector")?;
            for asset in &self.assets {
                let target = store.resolve_asset(&asset.file)?;
                let bytes = fetcher.fetch(&self.outbound, &asset.url).await?;
                ensure!(!bytes.is_empty(), "empty geodata response body");
                staged.push(Stage::new(target, &bytes)?);
            }
        }
        tokio::task::spawn_blocking(move || {
            let mut transaction = Transaction::swap(&staged)?;
            if let Err(error) = registry.reload() {
                return match transaction.rollback() {
                    Ok(()) => Err(error),
                    Err(rollback) => {
                        Err(error.context(format!("geodata rollback failed: {rollback:#}")))
                    }
                };
            }
            transaction.commit()
        })
        .await
        .context("geodata reload worker failed")?
    }
}

struct Stage {
    target: PathBuf,
    temp: PathBuf,
}
impl Stage {
    fn new(target: PathBuf, bytes: &[u8]) -> Result<Self> {
        let temp = sibling(&target, "tmp")?;
        let stage = Self { target, temp };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage.temp)?;
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        drop(file);
        Ok(stage)
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temp);
    }
}
fn sibling(target: &std::path::Path, suffix: &str) -> Result<PathBuf> {
    let directory = target.parent().context("asset target has no directory")?;
    std::fs::create_dir_all(directory)?;
    let name = target
        .file_name()
        .context("asset target has no filename")?
        .to_string_lossy();
    Ok(directory.join(format!(".{name}.{}.{}", uuid::Uuid::new_v4(), suffix)))
}
struct Swap {
    target: PathBuf,
    backup: PathBuf,
    original: bool,
}
struct Transaction {
    swaps: Vec<Swap>,
    finished: bool,
}
impl Transaction {
    fn swap(staged: &[Stage]) -> Result<Self> {
        let mut transaction = Self {
            swaps: Vec::new(),
            finished: false,
        };
        for stage in staged {
            let backup = sibling(&stage.target, "bak")?;
            let original = match std::fs::rename(&stage.target, &backup) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            };
            transaction.swaps.push(Swap {
                target: stage.target.clone(),
                backup,
                original,
            });
            std::fs::rename(&stage.temp, &stage.target)?;
        }
        Ok(transaction)
    }
    fn rollback(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        for swap in self.swaps.iter().rev() {
            if let Err(error) = std::fs::remove_file(&swap.target)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(error.to_string());
            }
            if swap.original
                && let Err(error) = std::fs::rename(&swap.backup, &swap.target)
            {
                errors.push(error.to_string());
            }
        }
        self.finished = true;
        ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }
    fn commit(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        for swap in &self.swaps {
            if let Err(error) = std::fs::remove_file(&swap.backup)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(error.to_string());
            }
        }
        self.finished = true;
        ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }
}
impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        config::{protobuf, protobuf_encode},
        proto::xray::common::serial::TypedMessage,
    };
    use prost::Message;
    struct FakeFetcher(std::collections::BTreeMap<String, Vec<u8>>);
    impl AssetFetcher for FakeFetcher {
        fn fetch<'a>(&'a self, outbound: &'a str, url: &'a str) -> FetchFuture<'a> {
            Box::pin(async move {
                ensure!(
                    outbound == "fixture-outbound",
                    "fetch must retain selected outbound"
                );
                self.0
                    .get(url)
                    .cloned()
                    .context("simulated later download failure")
            })
        }
    }
    fn site(value: &str) -> Vec<u8> {
        crate::proto::xray::common::geodata::GeoSiteList {
            entry: vec![crate::geodata::GeoSite {
                code: "FIXTURE".into(),
                domain: vec![crate::geodata::Domain {
                    r#type: crate::geodata::domain::Type::Full as i32,
                    value: value.into(),
                    ..Default::default()
                }],
            }],
        }
        .encode_to_vec()
    }
    fn directory() -> PathBuf {
        let path = std::env::temp_dir().join(format!("xray-geodata-txn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        path
    }
    #[test]
    fn request_uri_control_escape_and_path_spaces_follow_go_builder() {
        for bad in [
            " https://asset.test/f",
            "https://asset.test/f\n",
            "https://asset.test/f%zz",
            "https:\\asset.test\\f",
            "https://asset.test#fragment",
        ] {
            assert!(validate_https(bad).is_err(), "{bad:?}");
        }
        for good in [
            "HTTPS://asset.test/f",
            "https://asset.test/f ",
            "https://asset.test/#fragment",
            "https://asset.test/?q=%zz",
        ] {
            assert!(validate_https(good).is_ok(), "{good:?}");
        }
    }
    #[tokio::test]
    async fn staged_download_failure_and_reload_failure_retain_every_original() {
        let directory = directory();
        let original = site("old.test");
        for name in ["a.dat", "b.dat"] {
            std::fs::write(directory.join(name), &original).unwrap();
        }
        let store = GeoDataStore::new(directory.clone());
        let registry = Arc::new(GeoDataRegistry::new(GeoDataStore::new(directory.clone())));
        let rules = registry
            .parse_domain_rules(
                &["ext:a.dat:FIXTURE".into(), "ext:b.dat:FIXTURE".into()],
                crate::geodata::domain::Type::Substr,
            )
            .unwrap();
        let matcher = registry.build_domain_matcher(&rules).unwrap();
        let plan = ReloadPlan {
            schedule: Schedule::parse("@every 10s").unwrap(),
            outbound: "fixture-outbound".into(),
            assets: vec![
                geodata::Asset {
                    url: "https://fixture.test/a".into(),
                    file: "a.dat".into(),
                },
                geodata::Asset {
                    url: "https://fixture.test/b".into(),
                    file: "b.dat".into(),
                },
            ],
        };
        let late_failure = FakeFetcher(std::collections::BTreeMap::from([(
            "https://fixture.test/a".into(),
            site("new.test"),
        )]));
        assert!(
            plan.execute_with_store(registry.clone(), Some(&late_failure), &store)
                .await
                .is_err()
        );
        let corrupt = FakeFetcher(std::collections::BTreeMap::from([
            ("https://fixture.test/a".into(), site("new.test")),
            ("https://fixture.test/b".into(), vec![0xff]),
        ]));
        assert!(
            plan.execute_with_store(registry.clone(), Some(&corrupt), &store)
                .await
                .is_err()
        );
        for name in ["a.dat", "b.dat"] {
            assert_eq!(std::fs::read(directory.join(name)).unwrap(), original);
        }
        assert_eq!(registry.generation(), 0);
        assert!(matcher.match_any("old.test"));
        assert!(!matcher.match_any("new.test"));
        assert_eq!(
            std::fs::read_dir(&directory).unwrap().count(),
            2,
            "stages/backups must be cleaned"
        );
        let success = FakeFetcher(std::collections::BTreeMap::from([
            ("https://fixture.test/a".into(), site("new.test")),
            ("https://fixture.test/b".into(), site("new.test")),
        ]));
        plan.execute_with_store(registry.clone(), Some(&success), &store)
            .await
            .unwrap();
        assert_eq!(registry.generation(), 1);
        assert!(!matcher.match_any("old.test"));
        assert!(matcher.match_any("new.test"));
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        for name in ["a.dat", "b.dat"] {
            std::fs::remove_file(directory.join(name)).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn failure_mid_swap_rolls_back_preceding_and_current_assets() {
        let directory = directory();
        let first = directory.join("a.dat");
        let second = directory.join("b.dat");
        std::fs::write(&first, b"first original").unwrap();
        std::fs::write(&second, b"second original").unwrap();
        let stages = vec![
            Stage::new(first.clone(), b"first replacement").unwrap(),
            Stage::new(second.clone(), b"second replacement").unwrap(),
        ];
        std::fs::remove_file(&stages[1].temp).unwrap();
        assert!(Transaction::swap(&stages).is_err());
        assert_eq!(std::fs::read(&first).unwrap(), b"first original");
        assert_eq!(std::fs::read(&second).unwrap(), b"second original");
        drop(stages);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        std::fs::remove_file(first).unwrap();
        std::fs::remove_file(second).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn json_asset_builder_validation_and_wire_no_cron_constructor_are_distinct() {
        for value in [
            serde_json::json!({"cron":""}),
            serde_json::json!({"assets":[{"url":"http://asset.test/file","file":"missing.dat"}]}),
            serde_json::json!({"assets":[{"url":"https://asset.test/file","file":"missing-geodata-test-file.dat"}]}),
        ] {
            let config: GeodataConfig = serde_json::from_value(value).unwrap();
            assert!(build_config(&config).is_err());
        }
        let config = Config::from_json(r#"{"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        let mut wire = protobuf_encode::to_core_config(&config).unwrap();
        let app = geodata::Config {
            outbound: "unused-missing-outbound".into(),
            assets: vec![geodata::Asset {
                url: "invalid wire URL".into(),
                file: "../not-a-builder-input".into(),
            }],
            ..Default::default()
        };
        wire.app.push(TypedMessage::pack(&app));
        let decoded = protobuf::from_bytes(&wire.encode_to_vec()).unwrap();
        decoded.validate().unwrap();
        let encoded = protobuf_encode::to_core_config(&decoded).unwrap();
        let encoded: geodata::Config = encoded
            .app
            .iter()
            .find(|item| item.r#type == "xray.app.geodata.Config")
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(encoded, app);
    }
}
