//! What the app does outside its own window when it saves: the base exe store and the save itself.
//! Tests put something else in its place.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use velorepack_core::Error;
use velorepack_core::base::{BaseExe, BaseStore, app_folder};
use velorepack_core::catalog::Catalog;
use velorepack_core::config::CollectorConfig;
use velorepack_core::save::{IfExists, SaveRequest, Saved, estimate, save};
use velorepack_core::settings::Settings;
use velorepack_core::upgrade::Note;

use crate::legal::LegalText;

/// Work for a background thread. It may block.
pub type Job<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>;

/// Gets the bytes received so far and the total, if known.
pub type OnProgress = Box<dyn Fn(u64, Option<u64>) + Send + Sync>;

/// Everything a save needs, detached from the window. No `Debug`: it holds passwords.
pub struct Order {
    pub config: CollectorConfig,
    pub settings: Settings,
    pub notes: Vec<Note>,
    pub acknowledged: BTreeSet<String>,
    pub source: PathBuf,
    pub dest: PathBuf,
    pub if_exists: IfExists,
}

impl Order {
    pub fn request(&self) -> SaveRequest<'_> {
        SaveRequest {
            config: &self.config,
            settings: &self.settings,
            notes: &self.notes,
            acknowledged: &self.acknowledged,
            source: &self.source,
            dest: &self.dest,
            if_exists: self.if_exists,
        }
    }
}

pub trait Backend: Send + Sync {
    /// Whether the base exe is there. An error says what is wrong with the one that is.
    fn ready(&self) -> Job<bool>;
    /// The names of the official files that are still missing.
    fn import(&self, file: PathBuf) -> Job<Vec<&'static str>>;
    fn download(&self, progress: OnProgress, cancel: Arc<AtomicBool>) -> Job<()>;
    /// The bytes that the settings need and those available.
    fn estimate(&self, config: CollectorConfig, settings: Settings) -> Job<(usize, usize)>;
    fn save(&self, order: Order) -> Job<Saved>;
    /// Writes the text to a file that other programs can open.
    fn legal_file(&self, text: LegalText) -> Job<PathBuf>;
}

/// The official exe in its store on this computer.
pub struct Official {
    /// `None` if the system doesn't say where to keep app data.
    store: Option<Arc<BaseStore>>,
    /// The same for every copy of the pinned exe, so the exe is read for it only once.
    capacity: Arc<OnceLock<usize>>,
}

impl Official {
    pub fn new(store: Option<BaseStore>) -> Self {
        Self {
            store: store.map(Arc::new),
            capacity: Arc::default(),
        }
    }

    fn with_store<T: 'static>(
        &self,
        run: impl FnOnce(&BaseStore) -> Result<T, Error> + Send + 'static,
    ) -> Job<T> {
        let store = self.store.clone();
        Box::pin(async move { run(store.as_deref().ok_or(Error::NoAppData)?) })
    }
}

fn stored(store: &BaseStore) -> Result<BaseExe, Error> {
    store.ready()?.ok_or(Error::BaseMissing)
}

impl Backend for Official {
    fn ready(&self) -> Job<bool> {
        self.with_store(|store| Ok(store.ready()?.is_some()))
    }

    fn import(&self, file: PathBuf) -> Job<Vec<&'static str>> {
        self.with_store(move |store| {
            if store.import(&file)?.is_some() {
                return Ok(Vec::new());
            }
            Ok(store
                .missing()
                .iter()
                .map(|pin| pin.download_name())
                .collect())
        })
    }

    fn download(&self, progress: OnProgress, cancel: Arc<AtomicBool>) -> Job<()> {
        self.with_store(move |store| store.download(&progress, &cancel).map(drop))
    }

    fn estimate(&self, config: CollectorConfig, settings: Settings) -> Job<(usize, usize)> {
        let known = self.capacity.clone();
        self.with_store(move |store| {
            let base = match known.get() {
                Some(_) => Vec::new(),
                None => stored(store)?.bytes()?,
            };
            let (used, capacity) = estimate(&base, &config, &settings, Catalog::builtin());
            Ok((used, *known.get_or_init(|| capacity)))
        })
    }

    fn save(&self, order: Order) -> Job<Saved> {
        self.with_store(move |store| {
            let base = stored(store)?;
            save(&base.bytes()?, &base, Catalog::builtin(), order.request())
        })
    }

    fn legal_file(&self, text: LegalText) -> Job<PathBuf> {
        Box::pin(async move { Ok(text.write_to(&app_folder()?.join("licences"))?) })
    }
}
