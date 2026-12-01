use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use maxminddb::{geoip2, Reader};

#[derive(Clone, Default, Debug)]
pub struct GeoInfo {
    pub country: String,
    pub cc: String,
    pub city: String,
    pub org: String,
    pub lat: f64,
    pub lon: f64,
}

struct GeoDb {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    dir: PathBuf,
    cache: HashMap<String, GeoInfo>,
}

static DB: OnceLock<Mutex<GeoDb>> = OnceLock::new();

fn db() -> &'static Mutex<GeoDb> {
    DB.get_or_init(|| {
        Mutex::new(GeoDb {
            city: None,
            asn: None,
            dir: PathBuf::new(),
            cache: HashMap::new(),
        })
    })
}

pub fn city_path(dir: &Path) -> PathBuf {
    dir.join("dbip-city-lite.mmdb")
}

pub fn asn_path(dir: &Path) -> PathBuf {
    dir.join("dbip-asn-lite.mmdb")
}

/// Загружает офлайн-базы из каталога. true — городская база пригодна.
pub fn init(dir: &Path) -> bool {
    let mut g = db().lock().unwrap();
    if g.city.is_some() && g.dir == dir {
        return true;
    }
    g.dir = dir.to_path_buf();
    let cp = city_path(dir);
    g.city = if cp.exists() {
        Reader::open_readfile(&cp).ok()
    } else {
        None
    };
    let ap = asn_path(dir);
    g.asn = if ap.exists() {
        Reader::open_readfile(&ap).ok()
    } else {
        None
    };
    g.cache.clear();
    g.city.is_some()
}

pub fn is_ready() -> bool {
    let g = db().lock().unwrap();
    g.city.is_some()
}

pub fn lookup(ip: &str) -> GeoInfo {
    let addr: IpAddr = match ip.parse() {
        Ok(a) => a,
        Err(_) => return GeoInfo::default(),
    };
    let mut g = match db().lock() {
        Ok(g) => g,
        Err(_) => return GeoInfo::default(),
    };
    if let Some(hit) = g.cache.get(ip) {
        return hit.clone();
    }

    let mut info = GeoInfo::default();
    if let Some(reader) = &g.city {
        if let Ok(result) = reader.lookup(addr) {
            if let Ok(Some(city)) = result.decode::<geoip2::City>() {
                if let Some(code) = city.country.iso_code {
                    info.cc = code.to_string();
                }
                if let Some(n) = city.country.names.english {
                    info.country = n.to_string();
                }
                if let Some(n) = city.city.names.english {
                    info.city = n.to_string();
                }
                if let Some(lat) = city.location.latitude {
                    info.lat = lat;
                }
                if let Some(lon) = city.location.longitude {
                    info.lon = lon;
                }
            }
        }
    }
    if let Some(reader) = &g.asn {
        if let Ok(result) = reader.lookup(addr) {
            if let Ok(Some(asn)) = result.decode::<geoip2::Asn>() {
                if let Some(org) = asn.autonomous_system_organization {
                    info.org = org.to_string();
                }
            }
        }
    }
    if info.city.is_empty() {
        info.city = info.country.clone();
    }
    g.cache.insert(ip.to_string(), info.clone());
    info
}
