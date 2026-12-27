use super::*;

const TEST_MEM_PREFIX: &str = "https://mem.deadbolt.test/";

#[derive(Clone)]
pub(super) struct TestStoreEntry {
    pub(super) store: FaultyObjStore,
    pub(super) delay: Duration,
}

static MEM_STORES: OnceLock<Mutex<BTreeMap<String, TestStoreEntry>>> = OnceLock::new();

fn mem_registry() -> &'static Mutex<BTreeMap<String, TestStoreEntry>> {
    MEM_STORES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn register_mem_store(name: &str, store: MemObjStore) -> String {
    register_faulty_store(name, FaultyObjStore::wrap(store))
}

pub fn register_faulty_store(name: &str, store: FaultyObjStore) -> String {
    register_slow_store(name, store, Duration::ZERO)
}

pub fn register_slow_store(name: &str, store: FaultyObjStore, delay: Duration) -> String {
    let url = format!("{TEST_MEM_PREFIX}{}/", name.trim_matches('/'));
    mem_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(url.clone(), TestStoreEntry { store, delay });
    url
}

pub(super) fn lookup(url: &str) -> Option<TestStoreEntry> {
    if !url.starts_with(TEST_MEM_PREFIX) {
        return None;
    }
    let normalized = if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    };
    mem_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&normalized)
        .cloned()
}
