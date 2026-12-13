// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Key-exchange groups the linked OpenSSL's providers carry and rustls does not.
//!
//! The experimental KEMs `pqc.experimental_groups` names, which the OpenSSL
//! listener offers over TCP, are offered over QUIC (and every rustls listener)
//! as well, so a client meets the same groups on both transports. They were
//! TCP's alone: a scan read four groups accepted over TCP and refused over
//! QUIC v1 and v2. Under `pqc.offer_every_group` every group the providers
//! carry is offered on both, the key-agreement ones rustls does not implement
//! (X448, P-521, the brainpool TLS 1.3 curves, curveSM2) included, but RFC
//! 7919's finite-field groups (`pqc_tls::plan_every_group` leaves them out;
//! their key agreement here is kept and tested).
//!
//! A group's TLS code point, algorithm and kind are read from the provider
//! that implements it (its TLS-GROUP capability), so they are the ones the
//! OpenSSL listener negotiates under the same name, and key generation,
//! encapsulation, decapsulation and derivation are the provider's, through
//! EVP_PKEY: one implementation on both transports.
#![allow(unsafe_code)] // OpenSSL's provider and EVP_PKEY entry points

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::ptr;
use std::sync::{LazyLock, Mutex};

use openssl_sys::{EVP_PKEY, EVP_PKEY_CTX, OSSL_LIB_CTX, OSSL_PARAM, OSSL_PROVIDER};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn OSSL_PROVIDER_do_all(
        ctx: *mut OSSL_LIB_CTX,
        cb: unsafe extern "C" fn(*mut OSSL_PROVIDER, *mut c_void) -> c_int,
        cbdata: *mut c_void,
    ) -> c_int;
    fn OSSL_PROVIDER_get_capabilities(
        prov: *const OSSL_PROVIDER,
        capability: *const c_char,
        cb: unsafe extern "C" fn(*const OSSL_PARAM, *mut c_void) -> c_int,
        arg: *mut c_void,
    ) -> c_int;
    fn OSSL_PARAM_get_uint(p: *const OSSL_PARAM, val: *mut c_uint) -> c_int;
    fn OSSL_PARAM_get_int(p: *const OSSL_PARAM, val: *mut c_int) -> c_int;
    fn OSSL_PROVIDER_get0_name(prov: *const OSSL_PROVIDER) -> *const c_char;
    fn EVP_PKEY_CTX_set_group_name(ctx: *mut EVP_PKEY_CTX, name: *const c_char) -> c_int;
    fn EVP_PKEY_set1_encoded_public_key(pkey: *mut EVP_PKEY, publ: *const u8, len: usize) -> c_int;
    fn EVP_PKEY_CTX_set_dh_pad(ctx: *mut EVP_PKEY_CTX, pad: c_int) -> c_int;
    fn EVP_PKEY_paramgen_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_paramgen(ctx: *mut EVP_PKEY_CTX, ppkey: *mut *mut EVP_PKEY) -> c_int;
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut OSSL_LIB_CTX,
        pkey: *mut EVP_PKEY,
        propquery: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
}

/// A TLS group a provider carries, as its TLS-GROUP capability states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderGroup {
    /// The name `SSL_CTX_set1_groups_list` takes
    pub name: String,
    /// The IANA code point
    pub id: u16,
    /// The algorithm behind it, by its OpenSSL name ("EC", "X448", "DH",
    /// "ML-KEM-768", "frodo1344shake")
    pub algorithm: String,
    /// The group within the algorithm, by the name key generation takes
    /// ("brainpoolP256r1", "ffdhe2048"); the group's own name where the
    /// provider gives none
    pub internal: String,
    /// A key-encapsulation group (a ciphertext answers the key share)
    pub kem: bool,
    /// The security the provider states for it, in bits
    pub security_bits: u32,
    /// Usable in TLS 1.3: the provider's TLS version range includes it (a
    /// group the provider disables for TLS states -1, as oqs-provider 0.12
    /// does for BIKE-L1)
    pub tls13: bool,
    /// The provider's name ("default", "oqsprovider")
    pub provider: String,
}

/// TLS 1.3's version number, as the TLS-GROUP capability states versions
const TLS1_3_VERSION: c_int = 0x0304;

/// Every TLS group the providers this process has loaded carry: the
/// providers' own statement, read once (each provider is loaded from the
/// configuration when OpenSSL initialises).
pub fn provider_groups() -> &'static [ProviderGroup] {
    static GROUPS: LazyLock<Vec<ProviderGroup>> = LazyLock::new(|| {
        openssl::init();
        let mut walk = Walk::default();
        // SAFETY: the callbacks receive `walk` back as their argument and
        // nothing else holds it during the call.
        unsafe {
            OSSL_PROVIDER_do_all(
                ptr::null_mut(),
                each_provider,
                (&raw mut walk).cast::<c_void>(),
            );
        }
        drop(openssl::error::ErrorStack::get());
        walk.groups
    });
    &GROUPS
}

/// What the provider walk collects, and whose groups it is reading
#[derive(Default)]
struct Walk {
    groups: Vec<ProviderGroup>,
    provider: String,
}

unsafe extern "C" fn each_provider(provider: *mut OSSL_PROVIDER, data: *mut c_void) -> c_int {
    // SAFETY: `data` is the `Walk` `provider_groups` passed, borrowed by no
    // one else for the duration of the walk; `provider` is live for the
    // call, and its name for as long as the provider is loaded.
    unsafe {
        let walk = &mut *data.cast::<Walk>();
        let name = OSSL_PROVIDER_get0_name(provider);
        walk.provider = if name.is_null() {
            String::new()
        } else {
            CStr::from_ptr(name).to_string_lossy().into_owned()
        };
        OSSL_PROVIDER_get_capabilities(provider, c"TLS-GROUP".as_ptr(), each_group, data);
    }
    1
}

unsafe extern "C" fn each_group(params: *const OSSL_PARAM, data: *mut c_void) -> c_int {
    // SAFETY: `data` is the `Walk` `provider_groups` passed, borrowed by no
    // one else for the duration of the walk.
    let walk = unsafe { &mut *data.cast::<Walk>() };
    let text = |key: &CStr| -> Option<String> {
        // SAFETY: `params` is the provider's array, live for the callback.
        unsafe {
            let p = openssl_sys::OSSL_PARAM_locate_const(params, key.as_ptr());
            let mut value: *const c_char = ptr::null();
            (!p.is_null()
                && openssl_sys::OSSL_PARAM_get_utf8_string_ptr(p, &raw mut value) == 1
                && !value.is_null())
            .then(|| CStr::from_ptr(value).to_string_lossy().into_owned())
        }
    };
    let number = |key: &CStr| -> Option<u32> {
        // SAFETY: as for `text`.
        unsafe {
            let p = openssl_sys::OSSL_PARAM_locate_const(params, key.as_ptr());
            let mut value: c_uint = 0;
            (!p.is_null() && OSSL_PARAM_get_uint(p, &raw mut value) == 1).then_some(value)
        }
    };
    let signed = |key: &CStr| -> Option<c_int> {
        // SAFETY: as for `text`.
        unsafe {
            let p = openssl_sys::OSSL_PARAM_locate_const(params, key.as_ptr());
            let mut value: c_int = 0;
            (!p.is_null() && OSSL_PARAM_get_int(p, &raw mut value) == 1).then_some(value)
        }
    };
    if let (Some(name), Some(id), Some(algorithm)) = (
        text(c"tls-group-name"),
        number(c"tls-group-id").and_then(|id| u16::try_from(id).ok()),
        text(c"tls-group-alg"),
    ) {
        let kem = number(c"tls-group-is-kem") == Some(1);
        // A missing bound is no bound; a negative one disables the group for TLS
        let (min, max) = (
            signed(c"tls-min-tls").unwrap_or(0),
            signed(c"tls-max-tls").unwrap_or(0),
        );
        let tls13 = (0..=TLS1_3_VERSION).contains(&min) && (max == 0 || max >= TLS1_3_VERSION);
        if !walk.groups.iter().any(|g| g.name == name) {
            walk.groups.push(ProviderGroup {
                internal: text(c"tls-group-name-internal").unwrap_or_else(|| name.clone()),
                name,
                id,
                algorithm,
                kem,
                security_bits: number(c"tls-group-sec-bits").unwrap_or(0),
                tls13,
                provider: walk.provider.clone(),
            });
        }
    }
    1
}

/// The groups for `names` (`crate::pqc_tls::offered_experimental_groups`,
/// or every group `crate::pqc_tls::every_group_tuples` plans), in the order
/// given.
///
/// Each is a group a loaded provider carries and rustls does not implement:
/// a key-encapsulation group, or a key-agreement one. A name no provider
/// carries is left out, as the OpenSSL listener leaves it out of its offer.
pub fn groups<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<&'static dyn SupportedKxGroup> {
    names.into_iter().filter_map(group).collect()
}

/// Whether rustls's own provider implements the group with this code point.
///
/// aws-lc-rs: X25519, P-256, P-384 and the ML-KEM groups. Such a group is
/// offered as rustls's and never from here.
pub fn rustls_implements(id: u16) -> bool {
    rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .any(|g| u16::from(g.name()) == id)
}

/// The group named `name`, made once per process: rustls holds groups for
/// good, and a reload asks again.
pub fn group(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    static MADE: LazyLock<Mutex<HashMap<String, &'static dyn SupportedKxGroup>>> =
        LazyLock::new(Mutex::default);
    let mut made = MADE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(group) = made.get(name) {
        return Some(*group);
    }
    let found = provider_groups()
        .iter()
        .find(|g| g.tls13 && g.name.eq_ignore_ascii_case(name))?;
    // A group rustls implements itself is its own
    if rustls_implements(found.id) {
        return None;
    }
    let named = NamedGroup::from(found.id);
    let algorithm = CString::new(found.algorithm.as_str()).ok()?;
    let internal = CString::new(found.internal.as_str()).ok()?;
    let group: &'static dyn SupportedKxGroup = if found.kem {
        Box::leak(Box::new(ProviderKem {
            group: named,
            algorithm,
            internal,
        }))
    } else {
        Box::leak(Box::new(ProviderKa {
            group: named,
            algorithm,
            internal,
            finite_field: found.algorithm == "DH",
        }))
    };
    made.insert(name.to_string(), group);
    Some(group)
}

/// The provider's name for `group`, where rustls knows it only as `Unknown(id)`.
///
/// One of the providers' key-encapsulation groups, or a key-agreement one
/// rustls has no name for (brainpoolP256r1tls13).
pub fn kem_name(group: NamedGroup) -> Option<&'static str> {
    match group {
        NamedGroup::Unknown(id) => provider_groups()
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.name.as_str()),
        _ => None,
    }
}

/// Whether `name` is one of the providers' key-encapsulation groups, as
/// OpenSSL names the group a handshake negotiated.
pub fn is_kem_named(name: &str) -> bool {
    provider_groups()
        .iter()
        .any(|g| g.kem && g.name.eq_ignore_ascii_case(name))
}

/// Whether `group` is one of these groups.
pub fn is_provider_group(group: NamedGroup) -> bool {
    matches!(group, NamedGroup::Unknown(id) if provider_groups().iter().any(|g| g.kem && g.id == id))
}

/// A provider's key-encapsulation group.
///
/// Keys are made and read as OpenSSL's own TLS 1.3 makes and reads them
/// (`ssl_generate_pkey_group`, `ssl_generate_param_group` with
/// `EVP_PKEY_set1_encoded_public_key`): the key share is the key's
/// encoded public key, which for a provider's hybrid (p384_frodo976shake,
/// X25519MLKEM512) is the TLS encoding, not the provider's own
/// serialisation of the key, so a rustls listener and an OpenSSL peer agree.
#[derive(Debug)]
struct ProviderKem {
    group: NamedGroup,
    algorithm: CString,
    /// The group key generation is asked for
    internal: CString,
}

impl SupportedKxGroup for ProviderKem {
    /// A client's side: a key pair, its encoded public key the key share.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let key = Pkey::generate_in(&self.algorithm, &self.internal)?;
        let public = key.encoded_public()?;
        Ok(Box::new(ActiveProviderKem {
            key,
            public,
            group: self.group,
        }))
    }

    /// A server's side: the client's key share encapsulated to, the
    /// ciphertext answering it.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let key = Pkey::from_encoded(&self.algorithm, &self.internal, client_share)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let (ciphertext, secret) = key
            .encapsulate()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(CompletedKeyExchange {
            group: self.group,
            pub_key: ciphertext,
            secret: shared_secret(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        self.group
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A provider's key-agreement group: elliptic-curve or finite-field
/// Diffie-Hellman, each side a key pair in the group and the secret derived
/// from the other's public key, as OpenSSL's own TLS 1.3 does it
/// (`ssl_generate_pkey_group`, `ssl_derive`).
#[derive(Debug)]
struct ProviderKa {
    group: NamedGroup,
    /// The key type ("EC", "X448", "DH", "curveSM2")
    algorithm: CString,
    /// The group key generation is asked for ("brainpoolP256r1", "ffdhe2048")
    internal: CString,
    /// RFC 7919 finite-field: the secret is left-padded to the prime's length
    /// (RFC 8446 section 7.4.1)
    finite_field: bool,
}

impl SupportedKxGroup for ProviderKa {
    /// Either side: a key pair in the group, its encoded public key the key
    /// share (an uncompressed point; the public value padded to the prime).
    /// rustls's server side completes it with the client's share.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let key = Pkey::generate_in(&self.algorithm, &self.internal)?;
        let public = key.encoded_public()?;
        Ok(Box::new(ActiveProviderKa {
            key,
            public,
            group: self.group,
            finite_field: self.finite_field,
        }))
    }

    fn name(&self) -> NamedGroup {
        self.group
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// One side's key pair, waiting for the other's share.
struct ActiveProviderKa {
    key: Pkey,
    public: Vec<u8>,
    group: NamedGroup,
    finite_field: bool,
}

impl ActiveKeyExchange for ActiveProviderKa {
    fn complete(self: Box<Self>, peer_share: &[u8]) -> Result<SharedSecret, Error> {
        // A finite-field share is the public value padded to the prime's
        // length (RFC 8446 section 4.2.8.1), as this side's own is: a shorter
        // one can still pass the range check, so the length is checked first
        if self.finite_field && peer_share.len() != self.public.len() {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let peer = self
            .key
            .peer(peer_share)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let secret = self
            .key
            .derive(&peer, self.finite_field)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(shared_secret(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// A KEM shared secret as rustls holds one. The bytes move into it without a
/// copy, and rustls erases them when the secret is dropped; until then they
/// are held in `Zeroizing`, so a secret is erased on every path, a failed
/// handshake's included.
fn shared_secret(mut secret: Zeroizing<Vec<u8>>) -> SharedSecret {
    SharedSecret::from(std::mem::take(&mut *secret))
}

/// A client's key pair, waiting for the server's ciphertext.
struct ActiveProviderKem {
    key: Pkey,
    public: Vec<u8>,
    group: NamedGroup,
}

impl ActiveKeyExchange for ActiveProviderKem {
    fn complete(self: Box<Self>, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        let secret = self
            .key
            .decapsulate(ciphertext)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(shared_secret(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// An OpenSSL failure, its error queue cleared.
fn failed(what: &str) -> Error {
    drop(openssl::error::ErrorStack::get());
    Error::General(format!("provider KEM: {what} failed"))
}

/// An `EVP_PKEY`, freed on drop.
struct Pkey(*mut EVP_PKEY);

// SAFETY: an EVP_PKEY is used here by one thread at a time (a key exchange
// is completed once), and OpenSSL's key objects may be moved between threads.
unsafe impl Send for Pkey {}
// SAFETY: shared references only read the key (its public half).
unsafe impl Sync for Pkey {}

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: owned, freed once.
        unsafe { openssl_sys::EVP_PKEY_free(self.0) };
    }
}

/// An `EVP_PKEY_CTX`, freed on drop.
struct Ctx(*mut EVP_PKEY_CTX);

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: owned, freed once.
        unsafe { openssl_sys::EVP_PKEY_CTX_free(self.0) };
    }
}

impl Ctx {
    fn by_name(algorithm: &CStr) -> Result<Self, Error> {
        // SAFETY: default library context and properties; `algorithm` outlives the call.
        let ctx = unsafe {
            openssl_sys::EVP_PKEY_CTX_new_from_name(
                ptr::null_mut(),
                algorithm.as_ptr(),
                ptr::null(),
            )
        };
        if ctx.is_null() {
            return Err(failed("fetching the algorithm"));
        }
        Ok(Self(ctx))
    }

    fn for_key(key: &Pkey) -> Result<Self, Error> {
        // SAFETY: `key` is live; the context takes its own reference.
        let ctx = unsafe { EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), key.0, ptr::null()) };
        if ctx.is_null() {
            return Err(failed("a context for the key"));
        }
        Ok(Self(ctx))
    }
}

impl Pkey {
    /// A key pair of `algorithm` in its group `group` (OpenSSL sets the group
    /// on every key type; one with a single group, X448, takes its own name)
    fn generate_in(algorithm: &CStr, group: &CStr) -> Result<Self, Error> {
        let ctx = Ctx::by_name(algorithm)?;
        let mut key: *mut EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx` is live and `group` outlives the call; `key`
        // receives a new key or stays null.
        let ok = unsafe {
            openssl_sys::EVP_PKEY_keygen_init(ctx.0) == 1
                && EVP_PKEY_CTX_set_group_name(ctx.0, group.as_ptr()) == 1
                && openssl_sys::EVP_PKEY_generate(ctx.0, &raw mut key) == 1
        };
        if !ok || key.is_null() {
            return Err(failed("key generation in the group"));
        }
        Ok(Self(key))
    }

    /// The peer's public key `share`, in this key's group: a key holding this
    /// one's parameters and the share as its public half.
    fn peer(&self, share: &[u8]) -> Result<Self, Error> {
        // SAFETY: a new, empty key, owned by the `Pkey` at once so it is
        // freed on every path.
        let peer = Self(unsafe { openssl_sys::EVP_PKEY_new() });
        if peer.0.is_null() {
            return Err(failed("a key for the peer's share"));
        }
        // SAFETY: both keys are live; `share` is read for the call only.
        let ok = unsafe {
            openssl_sys::EVP_PKEY_copy_parameters(peer.0, self.0) == 1
                && EVP_PKEY_set1_encoded_public_key(peer.0, share.as_ptr(), share.len()) == 1
        };
        if !ok {
            return Err(failed("reading the peer's share"));
        }
        Ok(peer)
    }

    /// The secret this private key and `peer`'s public one agree on; for a
    /// finite-field group left-padded to the prime's length
    fn derive(&self, peer: &Self, finite_field: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        let ctx = Ctx::for_key(self)?;
        let mut len = 0usize;
        // SAFETY: `ctx` and `peer` are live; a null buffer asks for the length.
        let sized = unsafe {
            openssl_sys::EVP_PKEY_derive_init(ctx.0) == 1
                && (!finite_field || EVP_PKEY_CTX_set_dh_pad(ctx.0, 1) == 1)
                && openssl_sys::EVP_PKEY_derive_set_peer(ctx.0, peer.0) == 1
                && openssl_sys::EVP_PKEY_derive(ctx.0, ptr::null_mut(), &raw mut len) == 1
        };
        if !sized || len == 0 {
            return Err(failed("sizing the derivation"));
        }
        let mut secret = Zeroizing::new(vec![0u8; len]);
        // SAFETY: `secret` holds the length OpenSSL gave.
        let ok =
            unsafe { openssl_sys::EVP_PKEY_derive(ctx.0, secret.as_mut_ptr(), &raw mut len) == 1 };
        if !ok {
            return Err(failed("derivation"));
        }
        secret.truncate(len);
        Ok(secret)
    }

    /// The public key as TLS carries it: the encoded point, or for
    /// finite-field Diffie-Hellman the public value padded to the prime
    fn encoded_public(&self) -> Result<Vec<u8>, Error> {
        self.octet_param(c"encoded-pub-key")
    }

    /// A public key of `algorithm` in its group `group`, read from its TLS
    /// encoding `share`: a parameter key for the group, its encoded public
    /// key set to the share, as OpenSSL's server reads a client's key share
    fn from_encoded(algorithm: &CStr, group: &CStr, share: &[u8]) -> Result<Self, Error> {
        let ctx = Ctx::by_name(algorithm)?;
        let mut key: *mut EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx` is live and `group` outlives the call; `key`
        // receives a new key or stays null.
        let made = unsafe {
            EVP_PKEY_paramgen_init(ctx.0) == 1
                && EVP_PKEY_CTX_set_group_name(ctx.0, group.as_ptr()) == 1
                && EVP_PKEY_paramgen(ctx.0, &raw mut key) == 1
        };
        if !made || key.is_null() {
            return Err(failed("parameters for the group"));
        }
        let key = Self(key);
        // SAFETY: `key` is live; `share` is read for the call only.
        let ok =
            unsafe { EVP_PKEY_set1_encoded_public_key(key.0, share.as_ptr(), share.len()) == 1 };
        if !ok {
            return Err(failed("reading the key share"));
        }
        Ok(key)
    }

    /// An octet-string parameter of the key, `name` ("pub", "encoded-pub-key")
    fn octet_param(&self, name: &CStr) -> Result<Vec<u8>, Error> {
        let mut len = 0usize;
        // SAFETY: a null buffer asks for the length; `name` outlives the call.
        let sized = unsafe {
            openssl_sys::EVP_PKEY_get_octet_string_param(
                self.0,
                name.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut len,
            )
        };
        if sized != 1 || len == 0 {
            return Err(failed("sizing the public key"));
        }
        let mut out = vec![0u8; len];
        // SAFETY: `out` holds `len` bytes.
        let ok = unsafe {
            openssl_sys::EVP_PKEY_get_octet_string_param(
                self.0,
                name.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                &raw mut len,
            )
        };
        if ok != 1 {
            return Err(failed("reading the public key"));
        }
        out.truncate(len);
        Ok(out)
    }

    /// A ciphertext to this public key, and the secret it carries.
    fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let ctx = Ctx::for_key(self)?;
        let (mut ct_len, mut ss_len) = (0usize, 0usize);
        // SAFETY: `ctx` is live; null buffers ask for the lengths.
        let sized = unsafe {
            openssl_sys::EVP_PKEY_encapsulate_init(ctx.0, ptr::null()) == 1
                && openssl_sys::EVP_PKEY_encapsulate(
                    ctx.0,
                    ptr::null_mut(),
                    &raw mut ct_len,
                    ptr::null_mut(),
                    &raw mut ss_len,
                ) == 1
        };
        if !sized {
            return Err(failed("sizing the encapsulation"));
        }
        let (mut ct, mut ss) = (vec![0u8; ct_len], Zeroizing::new(vec![0u8; ss_len]));
        // SAFETY: the buffers hold the lengths OpenSSL gave.
        let ok = unsafe {
            openssl_sys::EVP_PKEY_encapsulate(
                ctx.0,
                ct.as_mut_ptr(),
                &raw mut ct_len,
                ss.as_mut_ptr(),
                &raw mut ss_len,
            ) == 1
        };
        if !ok {
            return Err(failed("encapsulation"));
        }
        ct.truncate(ct_len);
        ss.truncate(ss_len);
        Ok((ct, ss))
    }

    /// The secret `ciphertext` carries to this private key.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let ctx = Ctx::for_key(self)?;
        let mut ss_len = 0usize;
        // SAFETY: `ctx` is live; a null buffer asks for the length.
        let sized = unsafe {
            openssl_sys::EVP_PKEY_decapsulate_init(ctx.0, ptr::null()) == 1
                && openssl_sys::EVP_PKEY_decapsulate(
                    ctx.0,
                    ptr::null_mut(),
                    &raw mut ss_len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                ) == 1
        };
        if !sized {
            return Err(failed("sizing the decapsulation"));
        }
        let mut ss = Zeroizing::new(vec![0u8; ss_len]);
        // SAFETY: `ss` holds the length OpenSSL gave; `ciphertext` is live.
        let ok = unsafe {
            openssl_sys::EVP_PKEY_decapsulate(
                ctx.0,
                ss.as_mut_ptr(),
                &raw mut ss_len,
                ciphertext.as_ptr(),
                ciphertext.len(),
            ) == 1
        };
        if !ok {
            return Err(failed("decapsulation"));
        }
        ss.truncate(ss_len);
        Ok(ss)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ML-KEM-768 by the default provider stands in where no experimental
    /// provider is loaded: the same EVP_PKEY path, a KEM every OpenSSL 3.5+
    /// carries.
    fn some_kem() -> CString {
        provider_groups()
            .iter()
            .find(|g| g.kem && NamedGroup::from(g.id) == NamedGroup::Unknown(g.id))
            .map_or_else(
                || CString::new("ML-KEM-768").unwrap(),
                |g| CString::new(g.algorithm.as_str()).unwrap(),
            )
    }

    /// A client's key pair and a server's encapsulation agree on the secret.
    #[test]
    fn both_sides_of_a_provider_kem_agree() {
        let alg = some_kem();
        let kem = ProviderKem {
            group: NamedGroup::Unknown(0xfe00),
            internal: alg.clone(),
            algorithm: alg,
        };
        let client = kem.start().expect("a key pair");
        let server = kem
            .start_and_complete(client.pub_key())
            .expect("an encapsulation");
        let ciphertext = server.pub_key.clone();
        let client_secret = client.complete(&ciphertext).expect("a decapsulation");
        assert_eq!(
            client_secret.secret_bytes(),
            server.secret.secret_bytes(),
            "the two sides' secrets"
        );
        assert_ne!(ciphertext.len(), 0);
    }

    /// A key share that is not a public key is the peer's fault.
    #[test]
    fn a_malformed_key_share_is_refused() {
        let kem = ProviderKem {
            group: NamedGroup::Unknown(0xfe00),
            internal: some_kem(),
            algorithm: some_kem(),
        };
        assert!(matches!(
            kem.start_and_complete(&[7u8; 9]),
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
    }

    /// The provider statement names each group once, with its code point;
    /// the default provider's groups are among them.
    #[test]
    fn the_providers_state_their_groups() {
        let groups = provider_groups();
        assert!(groups.iter().any(|g| g.name.eq_ignore_ascii_case("x25519")));
        let mut names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), groups.len());
        // rustls implements X25519MLKEM768 itself: never offered from here
        assert!(group("X25519MLKEM768").is_none());
        assert!(group("x25519").is_none());
    }

    /// Every provider key-encapsulation group rustls does not implement, the
    /// providers' hybrids among them: the client's encoded key share
    /// encapsulates to, and both sides hold one secret
    #[test]
    fn both_sides_of_every_provider_kem_agree() {
        let mut seen = std::collections::HashSet::new();
        for g in provider_groups()
            .iter()
            .filter(|g| g.tls13 && g.kem && !rustls_implements(g.id) && seen.insert(g.id))
        {
            let kx = group(&g.name).unwrap_or_else(|| panic!("{} is offered", g.name));
            let client = kx.start().unwrap_or_else(|e| panic!("{}: {e}", g.name));
            let server = kx
                .start_and_complete(client.pub_key())
                .unwrap_or_else(|e| panic!("{}: {e}", g.name));
            let secret = client.complete(&server.pub_key).expect("a decapsulation");
            assert_eq!(
                secret.secret_bytes(),
                server.secret.secret_bytes(),
                "{}",
                g.name
            );
        }
    }

    /// The key-agreement groups the providers carry and rustls does not:
    /// every TLS 1.3 one but X25519, P-256 and P-384
    fn key_agreement_groups() -> Vec<&'static ProviderGroup> {
        let mut seen = std::collections::HashSet::new();
        provider_groups()
            .iter()
            .filter(|g| g.tls13 && !g.kem && !rustls_implements(g.id) && seen.insert(g.id))
            .collect()
    }

    /// Both sides of each provider key-agreement group derive one secret,
    /// and a finite-field one is padded to its prime (RFC 8446 section 7.4.1)
    #[test]
    fn both_sides_of_every_provider_key_agreement_agree() {
        let groups = key_agreement_groups();
        assert!(
            groups.iter().any(|g| g.name.eq_ignore_ascii_case("x448")),
            "the default provider's X448 is among them: {groups:?}"
        );
        for g in groups {
            let kx = group(&g.name).unwrap_or_else(|| panic!("{} is offered", g.name));
            assert_eq!(u16::from(kx.name()), g.id);
            let client = kx.start().unwrap_or_else(|e| panic!("{}: {e}", g.name));
            let server = kx
                .start_and_complete(client.pub_key())
                .unwrap_or_else(|e| panic!("{}: {e}", g.name));
            let client_secret = client
                .complete(&server.pub_key)
                .expect("the client's derivation");
            assert_eq!(
                client_secret.secret_bytes(),
                server.secret.secret_bytes(),
                "{}",
                g.name
            );
            if g.algorithm == "DH" {
                // ffdhe<bits>: shares and secret the prime's length
                let bits: usize = g.name.trim_start_matches("ffdhe").parse().unwrap();
                assert_eq!(server.pub_key.len(), bits / 8, "{}", g.name);
                assert_eq!(client_secret.secret_bytes().len(), bits / 8, "{}", g.name);
            }
        }
    }

    /// A key share that is no point of the group is the peer's fault
    #[test]
    fn a_malformed_key_agreement_share_is_refused() {
        for g in key_agreement_groups() {
            let kx = group(&g.name).expect("offered");
            let refused = kx.start_and_complete(&[7u8; 9]);
            assert!(
                matches!(
                    refused,
                    Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
                ),
                "{}",
                g.name
            );
        }
    }
}
