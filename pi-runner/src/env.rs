//! Persistent file-backed `wasefire_store::Storage` and `opensk::env::Env` for Raspberry Pi 5.

use crate::control::{AuthenticatorSnapshot, ControlState, PresenceOwner, UpDecision, UpMode};
use crate::hid::SharedHid;
use crate::vendor;
use opensk::api::clock::Clock;
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::crypto::software_crypto::SoftwareCrypto;
use opensk::api::customization::{Customization, CustomizationImpl, DEFAULT_CUSTOMIZATION};
use opensk::api::key_store;
use opensk::api::persist::{keys, AttestationId, Persist, PersistIter};
use opensk::api::rng::Rng;
use opensk::api::user_presence::{UserPresence, UserPresenceError, UserPresenceWaitResult};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::Channel;
use opensk::env::Env;
use rand::rngs::OsRng;
use rand_core::{CryptoRng, Error as RandError, RngCore};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasefire_store::{BufferOptions, BufferStorage, Storage, StorageIndex, Store, StoreUpdate};

/// Matches `src/env.rs` (`OPENSK_FIRMWARE_VERSION`).
pub const OPENSK_FIRMWARE_VERSION: u64 = 260;

const PAGE_SIZE: usize = 0x1000;
const NUM_PAGES: usize = 64; // 256 KiB persistent flash image (plenty for PQ certs + 150 RKs)
const STORE_BYTES: usize = PAGE_SIZE * NUM_PAGES;

pub struct SystemRng;

impl RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 {
        OsRng.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        OsRng.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        OsRng.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        OsRng.try_fill_bytes(dest)
    }
}

impl CryptoRng for SystemRng {}
impl Rng for SystemRng {}

#[derive(Clone, Debug)]
pub struct MonotonicTimer {
    deadline: Option<Instant>,
}

impl Default for MonotonicTimer {
    /// Per `opensk::api::clock::Clock`, a default Timer must return `true` for `is_elapsed`.
    fn default() -> Self {
        Self { deadline: None }
    }
}

#[derive(Clone, Debug)]
pub struct MonotonicClock {
    boot: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl Clock for MonotonicClock {
    type Timer = MonotonicTimer;

    fn make_timer(&mut self, milliseconds: usize) -> Self::Timer {
        MonotonicTimer {
            deadline: Some(Instant::now() + Duration::from_millis(milliseconds as u64)),
        }
    }

    fn is_elapsed(&mut self, timer: &Self::Timer) -> bool {
        match timer.deadline {
            None => true,
            Some(d) => Instant::now() >= d,
        }
    }

    fn timestamp_us(&mut self) -> usize {
        self.boot.elapsed().as_micros() as usize
    }
}

pub struct DebugWrite {
    enabled: bool,
    control: Arc<ControlState>,
    buf: String,
}

impl core::fmt::Write for DebugWrite {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.enabled {
            self.buf.push_str(s);
        }
        Ok(())
    }
}

impl Drop for DebugWrite {
    fn drop(&mut self) {
        if self.enabled && !self.buf.is_empty() {
            let trimmed = self.buf.trim_end();
            if !trimmed.is_empty() {
                for line in trimmed.lines() {
                    self.control.push_log(format!("[opensk] {line}"));
                }
            }
        }
    }
}

/// Minimum settle delay after `CTAPHID_KEEPALIVE(UPNEEDED)` when auto-approving over USB HID,
/// preventing back-to-back `KEEPALIVE` + `CBOR` writes from racing Chrome/VirtualHere HID readers.
const MIN_HID_AUTO_UP_DELAY_MS: u64 = 50;

pub struct PiUserPresence {
    control: Arc<ControlState>,
    hid: SharedHid,
    up_started: Option<Instant>,
    pub(crate) owner: PresenceOwner,
}

impl PiUserPresence {
    pub fn new(control: Arc<ControlState>, hid: SharedHid) -> Self {
        Self {
            control,
            hid,
            up_started: None,
            owner: PresenceOwner::Hid,
        }
    }
}

impl UserPresence for PiUserPresence {
    fn check_init(&mut self) {
        self.up_started = Some(Instant::now());
        self.control.begin_up_wait(self.owner);
    }

    fn wait_with_timeout(
        &mut self,
        packet: &mut [u8; 64],
        timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        // Return control to OpenSK early enough to send UP_NEEDED with
        // headroom for Linux scheduling, USB polling and the next phase.
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(50) as u64);

        if self.control.up_mode() == UpMode::Auto {
            let check_decision = || match self.control.take_up_decision(self.owner) {
                Some(UpDecision::Approve) => {
                    self.control.record_event("UP approved");
                    Some(Ok((Ok(()), RecvStatus::Timeout)))
                }
                Some(UpDecision::Decline) => {
                    self.control.record_event("UP declined");
                    Some(Ok((Err(UserPresenceError::Declined), RecvStatus::Timeout)))
                }
                Some(UpDecision::Cancel) => {
                    self.control.record_event("UP cancelled");
                    Some(Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout)))
                }
                None => None,
            };
            if let Some(res) = check_decision() {
                return res;
            }
            let configured_ms = self.control.auto_delay_ms.load(Ordering::Relaxed);
            let effective_ms = if self.hid.is_connected() {
                configured_ms.max(MIN_HID_AUTO_UP_DELAY_MS)
            } else {
                configured_ms
            };
            let auto_delay = Duration::from_millis(effective_ms);
            let started = *self.up_started.get_or_insert_with(Instant::now);
            let target = started + auto_delay;
            if Instant::now() < target {
                let wait_until = target.min(deadline);
                while Instant::now() < wait_until {
                    if let Some(res) = check_decision() {
                        return res;
                    }
                    let rem_ms = wait_until
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(25) as usize;
                    if self.hid.is_connected() {
                        if let Ok(RecvStatus::Received(ep)) = self.hid.recv(packet, rem_ms.max(1)) {
                            return Ok((Err(UserPresenceError::Timeout), RecvStatus::Received(ep)));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(rem_ms.max(1) as u64));
                    }
                }
            }
            if let Some(res) = check_decision() {
                return res;
            }
            if Instant::now() < target {
                return Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout));
            }
            self.control.record_event("UP auto-approved");
            return Ok((Ok(()), RecvStatus::Timeout));
        }

        // Interactive mode: poll both HID (for CTAPHID_CANCEL when connected) and ControlState (Web UI + GPIO).
        loop {
            match self.control.take_up_decision(self.owner) {
                Some(UpDecision::Approve) => {
                    self.control.record_event("UP approved");
                    return Ok((Ok(()), RecvStatus::Timeout));
                }
                Some(UpDecision::Decline) => {
                    self.control.record_event("UP declined");
                    return Ok((Err(UserPresenceError::Declined), RecvStatus::Timeout));
                }
                Some(UpDecision::Cancel) => {
                    self.control.record_event("UP cancelled");
                    return Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout));
                }
                None => {}
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout));
            }

            let slice_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(25) as usize;
            if self.hid.is_connected() {
                match self.hid.recv(packet, slice_ms.max(1)) {
                    Ok(RecvStatus::Received(ep)) => {
                        return Ok((Err(UserPresenceError::Timeout), RecvStatus::Received(ep)));
                    }
                    Ok(RecvStatus::Timeout) => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(slice_ms.max(1) as u64));
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(slice_ms.max(1) as u64));
            }
        }
    }

    fn check_complete(&mut self) {
        self.up_started = None;
        self.control.end_up_wait(self.owner);
    }
}

pub struct PiEnv {
    rng: SystemRng,
    user_presence: PiUserPresence,
    store: Store<BufferStorage>,
    store_path: Option<PathBuf>,
    customization: CustomizationImpl,
    clock: MonotonicClock,
    hid: SharedHid,
    control: Arc<ControlState>,
    soft_reset: bool,
}

impl PiEnv {
    pub fn new(
        store_path: Option<PathBuf>,
        hid: SharedHid,
        control: Arc<ControlState>,
    ) -> std::io::Result<Self> {
        let storage = load_buffer_storage(store_path.as_deref())?;
        let store = Store::new(storage).map_err(|(err, _)| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("wasefire-store init failed: {err:?}"),
            )
        })?;

        let customization = DEFAULT_CUSTOMIZATION; // max_msg_size = 16,384 B (matches MDS3 statement & fits ML-DSA-87 + CTAP2_ERR_REQUEST_TOO_LARGE tests)

        let env = Self {
            rng: SystemRng,
            user_presence: PiUserPresence::new(control.clone(), hid.clone()),
            store,
            store_path,
            customization,
            clock: MonotonicClock::default(),
            hid,
            control,
            soft_reset: false,
        };
        env.flush_store()?;
        Ok(env)
    }

    /// OpenSK may perform several inserts and deletes per logical update. Only
    /// the completed image is made visible, and only after a successful rename.
    pub(crate) fn edit_image<T>(
        &mut self,
        edit: impl FnOnce(&mut StagedStore) -> CtapResult<T>,
    ) -> CtapResult<T> {
        let mut staged = StagedStore(self.store.clone());
        let value = edit(&mut staged)?;
        self.flush_image(&staged.0)
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        self.store = staged.0;
        Ok(value)
    }

    pub fn install_packed(
        &mut self,
        material: &crate::attestation::GeneratedPackedAttestation,
    ) -> CtapResult<()> {
        self.edit_image(|image| {
            crate::attestation::apply_packed_attestation_to_persist(image, material)
                .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
            crate::attestation::write_profile(image, material.config)
        })
    }

    fn decode_alg_list(&self, key: usize) -> CtapResult<Vec<i64>> {
        match self.store.find(key)? {
            Some(bytes) => Ok(bytes
                .chunks_exact(8)
                .map(|chunk| i64::from_le_bytes(chunk.try_into().unwrap()))
                .collect()),
            None => Ok(Vec::new()),
        }
    }

    /// Reads the currently persisted `(disabled_cred_algs, disabled_ps_algs)` directly from `store.bin`.
    pub fn read_persisted_algorithms(&self) -> (Vec<i64>, Vec<i64>) {
        let cred = self
            .decode_alg_list(keys::DISABLED_CREDENTIAL_ALGORITHMS)
            .unwrap_or_default();
        let ps = self
            .decode_alg_list(keys::DISABLED_PREVIEW_SIGN_ALGORITHMS)
            .unwrap_or_default();
        (cred, ps)
    }

    /// Stage both lists in one transaction. None preserves a key, Some(&[]) removes it.
    /// The live store remains untouched until the complete image has been installed.
    pub fn update_algorithms(
        &mut self,
        credential: Option<&[i64]>,
        preview_sign: Option<&[i64]>,
    ) -> CtapResult<()> {
        let mut updates = Vec::with_capacity(2);
        for (key, list) in [
            (keys::DISABLED_CREDENTIAL_ALGORITHMS, credential),
            (keys::DISABLED_PREVIEW_SIGN_ALGORITHMS, preview_sign),
        ] {
            let Some(algs) = list else { continue };
            updates.push(if algs.is_empty() {
                StoreUpdate::Remove { key }
            } else {
                let value: Vec<u8> = algs.iter().flat_map(|alg| alg.to_le_bytes()).collect();
                StoreUpdate::Insert { key, value }
            });
        }
        if updates.is_empty() {
            return Ok(());
        }
        let mut candidate = self.store.clone();
        candidate.transaction(&updates)?;
        self.flush_image(&candidate)
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        self.store = candidate;
        Ok(())
    }

    fn flush_store(&self) -> std::io::Result<()> {
        self.flush_image(&self.store)
    }

    fn flush_image(&self, image: &Store<BufferStorage>) -> std::io::Result<()> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
        let tmp_path = path.with_extension("bin.tmp");
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            }
            let storage = image.storage();
            let total_pages = storage.num_pages();
            for page in 0..total_pages {
                let slice = storage
                    .read_slice(StorageIndex { page, byte: 0 }, PAGE_SIZE)
                    .map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::Other,
                            format!("storage read_slice page {page} failed: {e:?}"),
                        )
                    })?;
                file.write_all(&slice)?;
            }
            file.sync_all()?;
        }
        // The temporary file already has mode 0600. Rename is the commit point.
        // A later error cannot be treated as a rollback of the installed image.
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if let Err(err) = fs::File::open(parent).and_then(|dir| dir.sync_all()) {
                self.control.push_log(format!(
                    "[store] Image installed but directory sync failed: {err}"
                ));
            }
        }
        Ok(())
    }

    pub fn snapshot(&self) -> AuthenticatorSnapshot {
        let aaguid = match self.find(keys::AAGUID) {
            Ok(Some(b)) if b.len() == 16 => format_uuid(&b),
            _ => "00000000-0000-0000-0000-000000000000".to_string(),
        };
        let resident_keys = self
            .iter_credentials()
            .map(|it| it.filter_map(Result::ok).count())
            .unwrap_or(0);
        let max_resident_keys = self.customization.max_supported_resident_keys();
        let pin_set = self.pin_hash().ok().flatten().is_some();
        let pin_fails = self.pin_fails().unwrap_or(0);
        let max_pin_retries = self.customization.max_pin_retries();
        let pin_retries_remaining = max_pin_retries.saturating_sub(pin_fails);
        let min_pin_length = self
            .min_pin_length()
            .ok()
            .flatten()
            .unwrap_or_else(|| self.customization.default_min_pin_length());
        let batch_cert_bytes = self
            .get_attestation(AttestationId::Batch)
            .ok()
            .flatten()
            .map(|a| a.certificate.len())
            .unwrap_or(0);
        let enterprise_cert_bytes = self
            .get_attestation(AttestationId::Enterprise)
            .ok()
            .flatten()
            .map(|a| a.certificate.len())
            .unwrap_or(0);
        let enterprise_enabled = self.enterprise_attestation().unwrap_or(false);
        let signature_counter = self.global_signature_counter().unwrap_or(1);

        AuthenticatorSnapshot {
            aaguid,
            firmware_version: OPENSK_FIRMWARE_VERSION,
            resident_keys,
            max_resident_keys,
            pin_set,
            pin_retries_remaining,
            max_pin_retries,
            min_pin_length,
            batch_cert_bytes,
            enterprise_cert_bytes,
            enterprise_enabled,
            signature_counter,
        }
    }

    #[allow(dead_code)]
    pub fn set_boots_after_soft_reset(&mut self, value: bool) {
        self.soft_reset = value;
    }
}

fn format_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn buffer_options() -> BufferOptions {
    BufferOptions {
        word_size: 4,
        page_size: PAGE_SIZE,
        max_word_writes: 2,
        max_page_erases: 10_000,
        strict_mode: false,
    }
}

fn load_buffer_storage(path: Option<&Path>) -> std::io::Result<BufferStorage> {
    let bytes = match path.map(fs::read).transpose() {
        Ok(Some(data)) => {
            if !(16 * PAGE_SIZE..=STORE_BYTES).contains(&data.len()) || data.len() % PAGE_SIZE != 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "invalid flash image length {} (original preserved)",
                        data.len()
                    ),
                ));
            }
            data.into_boxed_slice()
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => vec![0xff; STORE_BYTES].into_boxed_slice(),
    };
    Ok(BufferStorage::new(bytes, buffer_options()))
}

pub(crate) struct StagedStore(Store<BufferStorage>);

impl Persist for StagedStore {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.0.find(key)?)
    }
    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        Ok(self.0.insert(key, value)?)
    }
    fn remove(&mut self, key: usize) -> CtapResult<()> {
        Ok(self.0.remove(key)?)
    }
    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.0.iter()?.map(|handle| Ok(handle?.get_key()))))
    }
}

impl Persist for PiEnv {
    fn reset(&mut self) -> CtapResult<()> {
        self.edit_image(|image| {
            image.reset()?;
            if image.iter_credentials()?.next().is_some() || image.pin_hash()?.is_some() {
                return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
            }
            Ok(())
        })
    }

    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.store.find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        self.edit_image(|image| image.insert(key, value))
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        self.edit_image(|image| image.remove(key))
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.store.iter()?.map(|handle| match handle {
            Ok(handle) => Ok(handle.get_key()),
            Err(error) => Err(error.into()),
        })))
    }

    fn disabled_credential_algorithms(&self) -> CtapResult<Vec<i64>> {
        self.decode_alg_list(keys::DISABLED_CREDENTIAL_ALGORITHMS)
    }

    fn set_disabled_credential_algorithms(&mut self, algs: &[i64]) -> CtapResult<()> {
        self.update_algorithms(Some(algs), None)
    }

    fn disabled_preview_sign_algorithms(&self) -> CtapResult<Vec<i64>> {
        self.decode_alg_list(keys::DISABLED_PREVIEW_SIGN_ALGORITHMS)
    }

    fn set_disabled_preview_sign_algorithms(&mut self, algs: &[i64]) -> CtapResult<()> {
        self.update_algorithms(None, Some(algs))
    }
}

impl HidConnection for PiEnv {
    fn send(&mut self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        self.hid.send(buf, endpoint)
    }

    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        self.hid.recv(buf, timeout_ms)
    }
}

impl key_store::Helper for PiEnv {}

impl Env for PiEnv {
    type Rng = SystemRng;
    type UserPresence = PiUserPresence;
    type Persist = Self;
    type KeyStore = Self;
    type Write = DebugWrite;
    type Customization = CustomizationImpl;
    type HidConnection = Self;
    type Clock = MonotonicClock;
    type Crypto = SoftwareCrypto;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    fn persist(&mut self) -> &mut Self::Persist {
        self
    }

    fn key_store(&mut self) -> &mut Self::KeyStore {
        self
    }

    fn clock(&mut self) -> &mut Self::Clock {
        &mut self.clock
    }

    fn write(&mut self) -> Self::Write {
        DebugWrite {
            enabled: self.control.debug_enabled.load(Ordering::Relaxed),
            control: self.control.clone(),
            buf: String::new(),
        }
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn hid_connection(&mut self) -> &mut Self::HidConnection {
        self
    }

    fn boots_after_soft_reset(&self) -> bool {
        self.soft_reset
    }

    fn firmware_version(&self) -> Option<u64> {
        Some(OPENSK_FIRMWARE_VERSION)
    }

    fn process_vendor_command(&mut self, bytes: &[u8], channel: Channel) -> Option<Vec<u8>> {
        vendor::process_vendor_command(self, bytes, channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_auto_up_approves_across_multiple_keepalive_slices() {
        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            220,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut up = PiUserPresence::new(control, hid);

        up.check_init();
        let mut pkt = [0u8; 64];
        let mut approved = false;
        let mut slices = 0;
        for _ in 0..8 {
            slices += 1;
            let (status, _) = up.wait_with_timeout(&mut pkt, 100).unwrap();
            if status.is_ok() {
                approved = true;
                break;
            }
        }
        up.check_complete();

        assert!(approved, "Auto-UP with 220ms delay must approve across shortened keepalive slices");
        assert!((2..=6).contains(&slices), "expected 2-6 slices, got {slices}");
    }

    #[cfg(unix)]
    #[test]
    fn test_persistent_store_and_scp_keys_preserve_0600_and_0700_dir() {
        use crate::scp::certs::ScpKeySeeds;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("fidont_perm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");
        let scp_path = dir.join("scp_keys.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());

        // Create and reopen store — permissions must remain 0600 and dir 0700.
        let _env1 = PiEnv::new(Some(store_path.clone()), hid.clone(), control.clone()).unwrap();
        drop(_env1);
        let _env2 = PiEnv::new(Some(store_path.clone()), hid, control).unwrap();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let store_mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state directory must be 0700");
        assert_eq!(store_mode, 0o600, "store.bin must remain 0600 after reopen");

        // Create and reload SCP keys — permissions must remain 0600.
        let _seeds1 = ScpKeySeeds::load_or_create(Some(&scp_path)).unwrap();
        let _seeds2 = ScpKeySeeds::load_or_create(Some(&scp_path)).unwrap();
        let scp_mode = fs::metadata(&scp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(scp_mode, 0o600, "scp_keys.bin must be 0600");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_requested_packed_attestation_does_not_alter_applied_metadata_before_commit() {
        use crate::attestation::{BatchKeyAlg, CertSigAlg, PackedAttestationConfig};

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let initial = PackedAttestationConfig {
            batch_key: BatchKeyAlg::P521,
            cert_sig: CertSigAlg::Rsa4096,
        };
        let requested = PackedAttestationConfig {
            batch_key: BatchKeyAlg::MlDsa87,
            cert_sig: CertSigAlg::P256,
        };
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        control.publish_authenticator(&mut ctap, Some(initial));
        let before_meta = control.mds3_metadata_json().unwrap();
        control.request_packed_attestation(requested);

        // Before provisioning succeeds, applied config and metadata must stay on `initial`.
        assert_eq!(control.packed_attestation(), initial);
        assert_eq!(control.pending_packed_attestation(), Some(requested));
        assert_eq!(control.mds3_metadata_json().unwrap(), before_meta);

        // After provisioning succeeds, promoting applied config updates metadata.
        control.publish_authenticator(&mut ctap, Some(requested));
        control.clear_pending_packed_attestation(requested);
        assert_eq!(control.packed_attestation(), requested);
        assert_eq!(control.pending_packed_attestation(), None);
        let after = control.mds3_metadata_json().unwrap();
        assert!(before_meta.contains(initial.cert_sig.label()));
        assert!(after.contains(requested.cert_sig.label()));
        assert!(after.contains(requested.batch_key.label()));
    }

    #[test]
    fn test_committed_snapshot_isolates_pending_algorithm_changes_until_commit() {
        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let before_algs_json = control.algorithms_json();

        // Request disabling ES256 (-7) without committing yet.
        control.set_algorithm_enabled("credential", -7, false).unwrap();
        assert!(control.has_pending_algorithms());
        assert_eq!(control.disabled_cred_algs(), Vec::<i64>::new());
        assert_eq!(control.algorithms_json(), before_algs_json);

        // Commit the pending algorithm change atomically with snapshot + GetInfo.
        let (_, cred, ps) = control.take_algorithms((vec![], vec![])).unwrap();
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let mut ctap = opensk::Ctap::new(PiEnv::new(None, hid, control.clone()).unwrap());
        ctap.env()
            .update_algorithms(Some(&cred), Some(&ps))
            .unwrap();
        control.publish_authenticator(&mut ctap, None);

        assert!(!control.has_pending_algorithms());
        assert_eq!(control.disabled_cred_algs(), vec![-7]);
        assert_ne!(control.algorithms_json(), before_algs_json);
    }

    #[test]
    fn test_failed_store_write_rolls_back_in_memory_store_and_get_info() {
        let dir = std::env::temp_dir().join(format!("fidont_tx_rollback_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store_path = dir.join("store.bin");

        let control = Arc::new(ControlState::new(
            UpMode::Auto,
            50,
            false,
            PathBuf::from("/bin/false"),
        ));
        let hid = SharedHid::new(crate::hid::MemoryHidTransport::default());
        let env = PiEnv::new(Some(store_path.clone()), hid, control).unwrap();
        let mut ctap = opensk::Ctap::new(env);

        // Confirm ES256 (-7) is initially advertised in GetInfo
        let initial_algs: Vec<i64> = ctap
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(initial_algs.contains(&-7));

        // Place a directory at store.bin.tmp so flush_store() fails with EISDIR
        let tmp_blocker = store_path.with_extension("bin.tmp");
        fs::create_dir_all(&tmp_blocker).unwrap();
        let write_res = ctap
            .env()
            .persist()
            .set_disabled_credential_algorithms(&[-7]);
        let _ = fs::remove_dir_all(&tmp_blocker);

        assert!(write_res.is_err(), "write to read-only dir must fail");
        assert!(
            ctap.env().persist().disabled_credential_algorithms().unwrap().is_empty(),
            "in-memory store must roll back on failed flush"
        );
        let after_algs: Vec<i64> = ctap
            .get_info()
            .unwrap()
            .algorithms
            .unwrap()
            .iter()
            .map(|p| p.alg as i64)
            .collect();
        assert!(
            after_algs.contains(&-7),
            "failed algorithm write must not affect live GetInfo"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupted_scp_key_file_returns_error_without_overwriting() {
        use crate::scp::certs::ScpKeySeeds;

        let dir = std::env::temp_dir().join(format!("fidont_corrupt_scp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let scp_path = dir.join("scp_keys.bin");
        let corrupt = b"corrupted-key-data";
        fs::write(&scp_path, corrupt).unwrap();

        let res = ScpKeySeeds::load_or_create(Some(&scp_path));
        assert!(res.is_err(), "corrupted SCP key file must return Err");
        assert_eq!(
            fs::read(&scp_path).unwrap(),
            corrupt,
            "corrupted SCP key file must not be silently overwritten"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
