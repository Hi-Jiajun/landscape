use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::sync::Mutex;

use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType, libbpf_sys};
use zerocopy::IntoBytes;

use crate::maps::LandscapeMapPath;
use crate::maps::route::types::{
    Route4CacheKey, Route4CacheValue, Route4ConnKey, Route6CacheKey, Route6CacheValue,
    Route6ConnKey, RouteConnValue,
};

/// WAN verdict cache lives at outer slot 0, LAN at slot 1
/// (`rt4/6_cache_map` is an ARRAY_OF_MAPS indexed by cache type).
pub(crate) const WAN_CACHE: u32 = 0;
pub(crate) const LAN_CACHE: u32 = 1;
/// Outer slots of `rt4/6_conn_map` (`ARRAY_OF_MAPS`, 3 entries):
/// - `CONN_PIN_CACHE (0)`: FiveTuple connection-pinning LRU (preserved across WAN weight/failback changes)
/// - `L4_VERDICT_CACHE (1)`: DstIp 5-tuple verdict LRU for flows with L4 port rules (flushed with `LAN_CACHE`)
/// - `WAN_PIN_CACHE (2)`: 5-tuple static-NAT WAN return-path pin LRU (flushed with `WAN_CACHE`)
pub(crate) const CONN_PIN_CACHE: u32 = 0;
pub(crate) const L4_VERDICT_CACHE: u32 = 1;
pub(crate) const WAN_PIN_CACHE: u32 = 2;

const DNS_MATCH_MAX_ENTRIES: u32 = 65536;

/// Serializes concurrent outer-map inner slot replacements so simultaneous
/// HTTP cache resets, WAN failover events, and static NAT updates cannot
/// interleave v4/v6 swaps or allocate duplicate temporary LRU maps at once.
static ROUTE_CACHE_RECREATE_LOCK: Mutex<()> = Mutex::new(());

fn lock_route_cache_recreate() -> std::sync::MutexGuard<'static, ()> {
    ROUTE_CACHE_RECREATE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn create_inner_map_generic_with_outer<T, K, V>(
    outer_map: &T,
    name: String,
    cache_type: u32,
) where
    T: MapCore,
{
    #[allow(clippy::needless_update)]
    let opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        ..Default::default()
    };

    let key_size = size_of::<K>() as u32;
    let value_size = size_of::<V>() as u32;

    let map = match MapHandle::create(
        MapType::LruHash,
        Some(name.clone()),
        key_size,
        value_size,
        DNS_MATCH_MAX_ENTRIES,
        &opts,
    ) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("create inner LRU map {name} failed, skip cache refresh: {e:?}");
            return;
        }
    };

    let map_fd = map.as_fd().as_raw_fd();

    let key_value = cache_type.as_bytes();
    let value_value = map_fd.as_bytes();

    if let Err(e) = outer_map.update(key_value, value_value, MapFlags::ANY) {
        let last_os_error = std::io::Error::last_os_error();
        tracing::error!("Update outer map failed. Last OS error: {:?}", last_os_error);
        tracing::error!("Libbpf error: {e:?}");
    }
}

/// Create one verdict-cache inner map and insert it into the pinned outer
/// `rt4/6_cache_map` at `path`.
pub(crate) fn create_inner_map_generic<P, K, V>(path: P, name: String, cache_type: u32)
where
    P: AsRef<Path>,
{
    tracing::debug!("rt_cache_map at: {:?}, for: {}", path.as_ref().display(), name);

    let outer_map = match libbpf_rs::MapHandle::from_pinned_path(&path) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!(
                "open pinned outer cache map {} failed, skip cache refresh: {e:?}",
                path.as_ref().display()
            );
            return;
        }
    };
    create_inner_map_generic_with_outer::<_, K, V>(&outer_map, name, cache_type);
}

fn recreate_route_lan_cache_inner_map_impl<T, U>(rt4_cache_map: &T, rt6_cache_map: &U)
where
    T: MapCore,
    U: MapCore,
{
    create_inner_map_generic_with_outer::<_, Route4CacheKey, Route4CacheValue>(
        rt4_cache_map,
        "rt4_cache_lan".into(),
        LAN_CACHE,
    );
    create_inner_map_generic_with_outer::<_, Route6CacheKey, Route6CacheValue>(
        rt6_cache_map,
        "rt6_cache_lan".into(),
        LAN_CACHE,
    );
}

pub(crate) fn recreate_route_lan_cache_inner_map_with_outer_maps<T, U>(
    rt4_cache_map: &T,
    rt6_cache_map: &U,
) where
    T: MapCore,
    U: MapCore,
{
    let _guard = lock_route_cache_recreate();
    recreate_route_lan_cache_inner_map_impl(rt4_cache_map, rt6_cache_map);
}

fn recreate_route_wan_cache_inner_map_impl<T, U>(rt4_cache_map: &T, rt6_cache_map: &U)
where
    T: MapCore,
    U: MapCore,
{
    create_inner_map_generic_with_outer::<_, Route4CacheKey, Route4CacheValue>(
        rt4_cache_map,
        "rt4_cache_wan".into(),
        WAN_CACHE,
    );
    create_inner_map_generic_with_outer::<_, Route6CacheKey, Route6CacheValue>(
        rt6_cache_map,
        "rt6_cache_wan".into(),
        WAN_CACHE,
    );
}

#[cfg_attr(not(all(test, feature = "test-support")), allow(dead_code))]
pub(crate) fn recreate_route_wan_cache_inner_map_with_outer_maps<T, U>(
    rt4_cache_map: &T,
    rt6_cache_map: &U,
) where
    T: MapCore,
    U: MapCore,
{
    let _guard = lock_route_cache_recreate();
    recreate_route_wan_cache_inner_map_impl(rt4_cache_map, rt6_cache_map);
}

/// Recreate the WAN return-path cache inner maps for both IPv4 and IPv6:
/// both the 2-tuple fallback (`rt4/6_cache_map[WAN_CACHE]`, slot 0) and the
/// 5-tuple static-NAT return pin (`rt4/6_conn_map[WAN_PIN_CACHE]`, slot 2).
///
/// Called on static NAT updates, WAN route removal/failover, WAN link unhealthy
/// transitions, and explicit manual cache resets. The outer `ARRAY_OF_MAPS`
/// atomically swaps each inner map fd under kernel RCU and drops the userspace
/// `MapHandle` fd immediately after `update()`, preventing fd leaks.
pub fn recreate_route_wan_cache_inner_map(paths: &LandscapeMapPath) {
    let _guard = lock_route_cache_recreate();
    create_inner_map_generic::<_, Route4CacheKey, Route4CacheValue>(
        &paths.rt4_cache_map,
        "rt4_cache_wan".into(),
        WAN_CACHE,
    );
    create_inner_map_generic::<_, Route6CacheKey, Route6CacheValue>(
        &paths.rt6_cache_map,
        "rt6_cache_wan".into(),
        WAN_CACHE,
    );
    create_inner_map_generic::<_, Route4ConnKey, RouteConnValue>(
        &paths.rt4_conn_map,
        "rt4_wan_pin".into(),
        WAN_PIN_CACHE,
    );
    create_inner_map_generic::<_, Route6ConnKey, RouteConnValue>(
        &paths.rt6_conn_map,
        "rt6_wan_pin".into(),
        WAN_PIN_CACHE,
    );
}

fn recreate_route_l4_verdict_inner_map_unlocked(paths: &LandscapeMapPath) {
    create_inner_map_generic::<_, Route4ConnKey, RouteConnValue>(
        &paths.rt4_conn_map,
        "rt4_l4_verdict".into(),
        L4_VERDICT_CACHE,
    );
    create_inner_map_generic::<_, Route6ConnKey, RouteConnValue>(
        &paths.rt6_conn_map,
        "rt6_l4_verdict".into(),
        L4_VERDICT_CACHE,
    );
}

/// Recreate the 2-tuple LAN verdict cache and the L4-port-isolated DstIp 5-tuple
/// verdict cache (`L4_VERDICT_CACHE`, slot 1), while preserving `CONN_PIN_CACHE`
/// (slot 0) so in-flight `FiveTuple` connections remain pinned across WAN weight
/// or failback changes.
pub fn recreate_route_lan_cache_inner_map(paths: &LandscapeMapPath) {
    let _guard = lock_route_cache_recreate();
    let rt4_cache_map = match libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_cache_map) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("open pinned rt4_cache_map failed, skip lan cache refresh: {e:?}");
            return;
        }
    };
    let rt6_cache_map = match libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_cache_map) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("open pinned rt6_cache_map failed, skip lan cache refresh: {e:?}");
            return;
        }
    };

    recreate_route_lan_cache_inner_map_impl(&rt4_cache_map, &rt6_cache_map);
    recreate_route_l4_verdict_inner_map_unlocked(paths);
}

/// Recreate the `L4_VERDICT_CACHE` (slot 1) inner maps for `skip_2tuple_cache`
/// `DstIp` flows without touching `CONN_PIN_CACHE` (slot 0).
pub fn recreate_route_l4_verdict_inner_map(paths: &LandscapeMapPath) {
    let _guard = lock_route_cache_recreate();
    recreate_route_l4_verdict_inner_map_unlocked(paths);
}

/// Recreate both 5-tuple inner maps (`CONN_PIN_CACHE` slot 0 and
/// `L4_VERDICT_CACHE` slot 1).
///
/// Called ONLY when flow/IP/DNS/port policy rules change (or on explicit
/// manual cache reset), NEVER on WAN target/weight changes or failbacks so
/// in-flight `FiveTuple` connections remain pinned to their healthy WAN.
pub fn recreate_route_conn_inner_map(paths: &LandscapeMapPath) {
    let _guard = lock_route_cache_recreate();
    create_inner_map_generic::<_, Route4ConnKey, RouteConnValue>(
        &paths.rt4_conn_map,
        "rt4_conn_lru".into(),
        CONN_PIN_CACHE,
    );
    create_inner_map_generic::<_, Route6ConnKey, RouteConnValue>(
        &paths.rt6_conn_map,
        "rt6_conn_lru".into(),
        CONN_PIN_CACHE,
    );
    recreate_route_l4_verdict_inner_map_unlocked(paths);
}

/// Recreate every route verdict/connection cache inner map under a single lock
/// pass (avoiding duplicate `L4_VERDICT_CACHE` allocations when resetting all
/// caches via `/routing/reset_cache`).
pub fn recreate_route_all_caches(paths: &LandscapeMapPath) {
    let _guard = lock_route_cache_recreate();

    if let Ok(rt4_cache_map) = libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_cache_map) {
        create_inner_map_generic_with_outer::<_, Route4CacheKey, Route4CacheValue>(
            &rt4_cache_map,
            "rt4_cache_lan".into(),
            LAN_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route4CacheKey, Route4CacheValue>(
            &rt4_cache_map,
            "rt4_cache_wan".into(),
            WAN_CACHE,
        );
    } else {
        tracing::error!("open pinned rt4_cache_map failed, skip v4 cache reset");
    }

    if let Ok(rt6_cache_map) = libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_cache_map) {
        create_inner_map_generic_with_outer::<_, Route6CacheKey, Route6CacheValue>(
            &rt6_cache_map,
            "rt6_cache_lan".into(),
            LAN_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route6CacheKey, Route6CacheValue>(
            &rt6_cache_map,
            "rt6_cache_wan".into(),
            WAN_CACHE,
        );
    } else {
        tracing::error!("open pinned rt6_cache_map failed, skip v6 cache reset");
    }

    if let Ok(rt4_conn_map) = libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_conn_map) {
        create_inner_map_generic_with_outer::<_, Route4ConnKey, RouteConnValue>(
            &rt4_conn_map,
            "rt4_conn_lru".into(),
            CONN_PIN_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route4ConnKey, RouteConnValue>(
            &rt4_conn_map,
            "rt4_l4_verdict".into(),
            L4_VERDICT_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route4ConnKey, RouteConnValue>(
            &rt4_conn_map,
            "rt4_wan_pin".into(),
            WAN_PIN_CACHE,
        );
    } else {
        tracing::error!("open pinned rt4_conn_map failed, skip v4 conn cache reset");
    }

    if let Ok(rt6_conn_map) = libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_conn_map) {
        create_inner_map_generic_with_outer::<_, Route6ConnKey, RouteConnValue>(
            &rt6_conn_map,
            "rt6_conn_lru".into(),
            CONN_PIN_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route6ConnKey, RouteConnValue>(
            &rt6_conn_map,
            "rt6_l4_verdict".into(),
            L4_VERDICT_CACHE,
        );
        create_inner_map_generic_with_outer::<_, Route6ConnKey, RouteConnValue>(
            &rt6_conn_map,
            "rt6_wan_pin".into(),
            WAN_PIN_CACHE,
        );
    } else {
        tracing::error!("open pinned rt6_conn_map failed, skip v6 conn cache reset");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recreate_route_wan_cache_handles_missing_pins_concurrently_without_deadlock() {
        let missing = LandscapeMapPath::from_root(Path::new("/nonexistent/landscape-bpf-pin-test"));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let paths = missing.clone();
                s.spawn(move || {
                    recreate_route_wan_cache_inner_map(&paths);
                    recreate_route_lan_cache_inner_map(&paths);
                    recreate_route_conn_inner_map(&paths);
                });
            }
        });
    }
}
