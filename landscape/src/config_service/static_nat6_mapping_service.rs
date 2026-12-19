use std::{
    collections::{HashMap, HashSet},
    net::Ipv6Addr,
    sync::Arc,
    time::Duration,
};

use landscape_common::LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::config_service::static_nat::config6::{
    RuntimeStaticNatMappingV6Config, StaticNatMappingV6Config, StaticNatV6PortConfig,
    StaticNatV6Target,
};
use landscape_common::config_service::static_nat::error::StaticNatError;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::service::controller::ConfigStoreController;
use landscape_common::utils::time::get_f64_timestamp;
use landscape_common::wan_service::nat::dataplane::NatDataplane;
use landscape_core::lan_device::LanDeviceDirectory;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::static_nat_mapping_v6::repository::StaticNatMappingV6Repository;
use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type DeviceIpv6Cache = HashMap<Uuid, HashSet<Ipv6Addr>>;

#[derive(Clone)]
pub struct StaticNat6MappingService {
    store: StaticNatMappingV6Repository,
    wan_iid: Arc<u64>,
    directory: Arc<LanDeviceDirectory>,
    dataplane: Arc<dyn NatDataplane>,
    last_runtime_configs: Arc<std::sync::Mutex<Option<Vec<RuntimeStaticNatMappingV6Config>>>>,
    refresh_notify: Arc<Notify>,
    cancel: CancellationToken,
}

impl StaticNat6MappingService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        directory: Arc<LanDeviceDirectory>,
        wan_iid: Arc<u64>,
        dataplane: Arc<dyn NatDataplane>,
    ) -> Self {
        let service = Self {
            store: store_provider.static_nat_mapping_v6_store(),
            wan_iid,
            directory,
            dataplane,
            last_runtime_configs: Arc::new(std::sync::Mutex::new(None)),
            refresh_notify: Arc::new(Notify::new()),
            cancel: CancellationToken::new(),
        };

        let is_empty = service.store.list().await.is_ok_and(|l| l.is_empty());
        if is_empty {
            service.init_default_rules().await;
        }

        let directory_watch = service.directory.subscribe_watch();
        service.refresh_once().await;
        service.spawn_refresh_worker(directory_watch);

        service
    }

    fn spawn_refresh_worker(&self, mut directory_watch: watch::Receiver<()>) {
        let this = self.clone();
        spawn_task(task_label::task::NAT_STATIC_V6_OBSERVER, async move {
            let cancel = this.cancel.clone();
            if cancel.is_cancelled() {
                return;
            }

            let mut ticker = interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            let mut directory_alive = true;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    changed = directory_watch.changed(), if directory_alive => {
                        if changed.is_err() {
                            directory_alive = false;
                            continue;
                        }
                    }
                    _ = this.refresh_notify.notified() => {}
                    _ = ticker.tick() => {}
                }

                this.refresh_once().await;
            }

            tracing::info!("static NAT v6 refresh worker stopped");
        });
    }

    async fn init_default_rules(&self) {
        if let Err(error) = self.store.upsert_many(default_static_mapping_v6_rules()).await {
            tracing::error!("failed to seed default static NAT v6 rules: {error:?}");
        }
    }

    // --- V6 CRUD ---

    pub async fn validate_runtime_target(
        &self,
        config: &StaticNatMappingV6Config,
    ) -> Result<(), StaticNatError> {
        self.store.validate_runtime_target_v6(config).await
    }

    // --- Runtime ---

    pub fn request_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    async fn refresh_once(&self) {
        let device_ipv6_cache: DeviceIpv6Cache = self
            .directory
            .snapshot()
            .ipv6_sets_by_device_id()
            .into_iter()
            .map(|(id, set)| {
                (id, set.into_iter().filter(is_usable_dynamic_ipv6).collect::<HashSet<_>>())
            })
            .filter(|(_, set)| !set.is_empty())
            .collect();
        let configs =
            match self.store.list_runtime_configs_v6(*self.wan_iid, &device_ipv6_cache).await {
                Ok(configs) => configs,
                Err(error) => {
                    tracing::error!("failed to load static NAT v6 runtime configs: {error:?}");
                    return;
                }
            };

        sync_runtime_configs_if_changed(&self.last_runtime_configs, &*self.dataplane, configs);
    }
}

fn canonicalize_runtime_configs_v6(
    mut configs: Vec<RuntimeStaticNatMappingV6Config>,
) -> Vec<RuntimeStaticNatMappingV6Config> {
    for config in &mut configs {
        config.l4_protocols.sort_unstable();
        config.l4_protocols.dedup();
        if let StaticNatV6PortConfig::Ports { ports } = &mut config.port_config {
            ports.sort_unstable();
            ports.dedup();
        }
    }
    fn port_key(cfg: &StaticNatV6PortConfig) -> (u8, &[u16]) {
        match cfg {
            StaticNatV6PortConfig::All => (0u8, &[]),
            StaticNatV6PortConfig::Ports { ports } => (1u8, ports.as_slice()),
        }
    }
    configs.sort_by(|a, b| {
        a.lan_ipv6
            .cmp(&b.lan_ipv6)
            .then_with(|| a.l4_protocols.cmp(&b.l4_protocols))
            .then_with(|| port_key(&a.port_config).cmp(&port_key(&b.port_config)))
    });
    configs.dedup();
    configs
}

fn sync_runtime_configs_if_changed(
    last_runtime_configs: &std::sync::Mutex<Option<Vec<RuntimeStaticNatMappingV6Config>>>,
    dataplane: &dyn NatDataplane,
    configs: Vec<RuntimeStaticNatMappingV6Config>,
) -> bool {
    let canonical = canonicalize_runtime_configs_v6(configs);
    let changed = {
        let mut last = last_runtime_configs.lock().unwrap_or_else(|e| e.into_inner());
        if last.as_ref() == Some(&canonical) {
            false
        } else {
            *last = Some(canonical.clone());
            true
        }
    };
    if changed {
        dataplane.sync_static_nat6(&canonical);
    }
    changed
}

#[async_trait::async_trait]
impl ConfigStoreController for StaticNat6MappingService {
    type Id = Uuid;
    type Config = StaticNatMappingV6Config;
    type Store = StaticNatMappingV6Repository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.request_refresh();
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.request_refresh();
    }
}

fn is_usable_dynamic_ipv6(ip: &Ipv6Addr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_unicast_link_local())
}

fn default_static_mapping_v6_rules() -> Vec<StaticNatMappingV6Config> {
    vec![StaticNatMappingV6Config {
        name: None,
        wan_link_id: None,
        wan_iface_name: None,
        lan_target: Some(StaticNatV6Target::Local),
        l4_protocols: vec![17],
        id: Uuid::new_v4(),
        enable: true,
        remark: "Default DHCPv6 Client Port".to_string(),
        update_at: get_f64_timestamp(),
        port_config: StaticNatV6PortConfig::Ports {
            ports: vec![LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT],
        },
    }]
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use landscape_common::config_service::static_nat::config4::RuntimeStaticNatMappingV4Config;

    use super::*;

    struct CountingNatDataplane {
        v6_sync_calls: AtomicUsize,
    }

    impl CountingNatDataplane {
        fn new() -> Self {
            Self { v6_sync_calls: AtomicUsize::new(0) }
        }

        fn v6_sync_calls(&self) -> usize {
            self.v6_sync_calls.load(Ordering::SeqCst)
        }
    }

    impl NatDataplane for CountingNatDataplane {
        fn sync_static_nat4(&self, _configs: &[RuntimeStaticNatMappingV4Config]) {}

        fn sync_static_nat6(&self, _configs: &[RuntimeStaticNatMappingV6Config]) {
            self.v6_sync_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn default_dhcpv6_rule_targets_local_wan_iid() {
        let rules = default_static_mapping_v6_rules();
        assert_eq!(rules.len(), 1);
        assert!(matches!(rules[0].lan_target, Some(StaticNatV6Target::Local)));
    }

    #[test]
    fn static_nat6_dedup_cache_skips_redundant_syncs_and_syncs_on_real_change() {
        let cache = std::sync::Mutex::new(None);
        let dp = CountingNatDataplane::new();

        let cfg_a = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![546, 51820] },
            lan_ipv6: "fd00:1234:5678:abc5::100".parse().unwrap(),
            l4_protocols: vec![17, 6],
        };
        let cfg_b = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::All,
            lan_ipv6: "::cafe".parse().unwrap(),
            l4_protocols: vec![17],
        };

        // Initial sync commits baseline once.
        assert!(sync_runtime_configs_if_changed(&cache, &dp, vec![cfg_a.clone(), cfg_b.clone()]));
        assert_eq!(dp.v6_sync_calls(), 1);

        // Repeating identical configs (even reordered or with reordered ports/protos)
        // must trigger 0 additional dataplane syncs / 0 WAN_CACHE invalidations.
        let cfg_a_reordered = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![51820, 546, 546] },
            lan_ipv6: "fd00:1234:5678:abc5::100".parse().unwrap(),
            l4_protocols: vec![6, 17, 6],
        };
        assert!(!sync_runtime_configs_if_changed(
            &cache,
            &dp,
            vec![cfg_b.clone(), cfg_a_reordered]
        ));
        assert_eq!(dp.v6_sync_calls(), 1);

        // Actual config mutation triggers exactly 1 new sync.
        let cfg_c = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![443] },
            lan_ipv6: "fd00:1234:5678:abc5::200".parse().unwrap(),
            l4_protocols: vec![6],
        };
        assert!(sync_runtime_configs_if_changed(&cache, &dp, vec![cfg_a, cfg_b, cfg_c]));
        assert_eq!(dp.v6_sync_calls(), 2);
    }
}
