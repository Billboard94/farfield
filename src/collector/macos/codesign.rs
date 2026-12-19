//! Code identity via Security.framework (§6.3).
//!
//! The *static* signature of the file on disk gives the identity (signing
//! identifier, Team ID, platform flag, cdhash). The kernel's view of the
//! *running* code (`csops`) gives validity and the running cdhash, so a
//! binary replaced on disk while it runs is detected (D2).

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation::url::CFURL;
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;
use core_foundation_sys::url::CFURLRef;

use crate::model::CodeIdentity;

type SecStaticCodeRef = *const c_void;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
/// Validate the code directory and its special slots (Info.plist among
/// them) but not every sealed resource file: fast, and enough to bind the
/// Info.plist to the signature.
const K_SEC_CS_DO_NOT_VALIDATE_RESOURCES: u32 = 1 << 2;
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecStaticCodeCreateWithPath(path: CFURLRef, flags: u32, code: *mut SecStaticCodeRef) -> i32;
    fn SecCodeCopySigningInformation(code: SecStaticCodeRef, flags: u32, information: *mut CFDictionaryRef) -> i32;
    fn SecStaticCodeCheckValidity(code: SecStaticCodeRef, flags: u32, requirement: *const c_void) -> i32;
    static kSecCodeInfoPList: CFStringRef;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
    static kSecCodeInfoPlatformIdentifier: CFStringRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: *const c_void);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticIdentity {
    pub identity: CodeIdentity,
    /// Team ID for signed code; cdhash otherwise (rule D4's fingerprint).
    pub fingerprint: Option<String>,
    /// cdhash of the file on disk, to compare with the running code.
    pub cdhash: Option<String>,
}

/// Reads the static signature of a file or bundle.
pub fn static_identity(path: &Path) -> StaticIdentity {
    let unknown = StaticIdentity { identity: CodeIdentity::Unknown, fingerprint: None, cdhash: None };
    let Some(url) = CFURL::from_path(path, path.is_dir()) else { return unknown };
    let mut code: SecStaticCodeRef = std::ptr::null();
    // SAFETY: valid CFURL; on success we own `code` and release it below.
    let st = unsafe { SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) };
    if st != 0 || code.is_null() {
        return unknown;
    }
    let mut info: CFDictionaryRef = std::ptr::null();
    // SAFETY: `code` is valid; `info` is returned +1 and wrapped under the create rule.
    let st = unsafe { SecCodeCopySigningInformation(code, K_SEC_CS_SIGNING_INFORMATION, &mut info) };
    // SAFETY: we own `code`.
    unsafe { CFRelease(code) };
    if st != 0 || info.is_null() {
        // errSecCSUnsigned and friends.
        return StaticIdentity { identity: CodeIdentity::Unsigned, fingerprint: None, cdhash: None };
    }
    // SAFETY: +1 reference from a Copy function.
    let dict: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(info) };
    // SAFETY: framework constants, valid for the process lifetime.
    let key = |k: CFStringRef| unsafe { CFString::wrap_under_get_rule(k) };
    let get = |k: CFStringRef| dict.find(key(k)).map(|v| v.clone());

    let ident = get(unsafe { kSecCodeInfoIdentifier }).and_then(|v| v.downcast::<CFString>()).map(|s| s.to_string());
    let team = get(unsafe { kSecCodeInfoTeamIdentifier }).and_then(|v| v.downcast::<CFString>()).map(|s| s.to_string());
    let flags = get(unsafe { kSecCodeInfoFlags }).and_then(|v| v.downcast::<CFNumber>()).and_then(|n| n.to_i64()).unwrap_or(0) as u32;
    let platform = get(unsafe { kSecCodeInfoPlatformIdentifier }).and_then(|v| v.downcast::<CFNumber>()).and_then(|n| n.to_i64()).unwrap_or(0) != 0;
    let cdhash =
        get(unsafe { kSecCodeInfoUnique }).and_then(|v| v.downcast::<CFData>()).map(|d| d.bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());

    let Some(ident) = ident else {
        return StaticIdentity { identity: CodeIdentity::Unsigned, fingerprint: None, cdhash };
    };
    if flags & K_SEC_CODE_SIGNATURE_ADHOC != 0 && !platform {
        return StaticIdentity { identity: CodeIdentity::AdHoc { ident: Some(ident) }, fingerprint: cdhash.clone(), cdhash };
    }
    let fingerprint = if platform { Some("apple".to_string()) } else { team.clone().or_else(|| cdhash.clone()) };
    StaticIdentity { identity: CodeIdentity::Signed { team, ident, platform }, fingerprint, cdhash }
}

/// A bundle's identity as its own signature states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSigner {
    /// `CFBundleIdentifier` from the Info.plist bound to the signature.
    pub id: String,
    pub name: Option<String>,
    pub team: Option<String>,
    pub platform: bool,
}

impl BundleSigner {
    /// The bundle was signed by whoever signed the running code, so its id
    /// may name that code (§5.1). An id copied into someone else's bundle,
    /// or an Info.plist edited after signing, never qualifies.
    pub fn vouches_for(&self, running: &CodeIdentity) -> bool {
        match running {
            CodeIdentity::Signed { platform: true, .. } => self.platform,
            CodeIdentity::Signed { team: Some(t), platform: false, .. } => !self.platform && self.team.as_deref() == Some(t.as_str()),
            _ => false,
        }
    }
}

/// Validates a bundle's signature and reads the identity it binds. `None`
/// for unsigned, ad-hoc or tampered bundles.
pub fn bundle_signer(bundle: &Path) -> Option<BundleSigner> {
    let (s, adhoc) = validated_bundle(bundle)?;
    (!adhoc || s.platform).then_some(s)
}

/// The identity a bundle's valid signature binds, and whether that
/// signature is ad hoc.
fn validated_bundle(bundle: &Path) -> Option<(BundleSigner, bool)> {
    let url = CFURL::from_path(bundle, true)?;
    let mut code: SecStaticCodeRef = std::ptr::null();
    // SAFETY: valid CFURL; on success we own `code` and release it below.
    if unsafe { SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) } != 0 || code.is_null() {
        return None;
    }
    // SAFETY: `code` is valid; a null requirement checks the signature only.
    let valid = unsafe { SecStaticCodeCheckValidity(code, K_SEC_CS_DO_NOT_VALIDATE_RESOURCES, std::ptr::null()) } == 0;
    let mut info: CFDictionaryRef = std::ptr::null();
    // SAFETY: as above; `info` is returned +1.
    let st = if valid { unsafe { SecCodeCopySigningInformation(code, K_SEC_CS_SIGNING_INFORMATION, &mut info) } } else { -1 };
    // SAFETY: we own `code`.
    unsafe { CFRelease(code) };
    if st != 0 || info.is_null() {
        return None;
    }
    // SAFETY: +1 reference from a Copy function.
    let dict: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(info) };
    // SAFETY: framework constants, valid for the process lifetime.
    let key = |k: CFStringRef| unsafe { CFString::wrap_under_get_rule(k) };
    let get = |k: CFStringRef| dict.find(key(k)).map(|v| v.clone());
    let flags = get(unsafe { kSecCodeInfoFlags }).and_then(|v| v.downcast::<CFNumber>()).and_then(|n| n.to_i64()).unwrap_or(0) as u32;
    let platform = get(unsafe { kSecCodeInfoPlatformIdentifier }).and_then(|v| v.downcast::<CFNumber>()).and_then(|n| n.to_i64()).unwrap_or(0) != 0;
    let adhoc = flags & K_SEC_CODE_SIGNATURE_ADHOC != 0;
    let team = get(unsafe { kSecCodeInfoTeamIdentifier }).and_then(|v| v.downcast::<CFString>()).map(|s| s.to_string());
    let plist = get(unsafe { kSecCodeInfoPList }).and_then(|v| v.downcast::<CFDictionary>())?;
    // SAFETY: CFDictionary from the signing information holds CF objects.
    let plist: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_get_rule(plist.as_concrete_TypeRef()) };
    let s = |k: &str| {
        plist
            .find(CFString::new(k))
            .and_then(|v| v.downcast::<CFString>())
            .map(|s| crate::format::clean_name(&s.to_string()))
            .filter(|s| !s.is_empty() && s.len() <= 256)
    };
    Some((BundleSigner { id: s("CFBundleIdentifier")?, name: s("CFBundleDisplayName").or_else(|| s("CFBundleName")), team, platform }, adhoc))
}

/// Static identities cached by (path, mtime).
#[derive(Default)]
pub struct IdentityCache {
    map: HashMap<PathBuf, (Option<SystemTime>, StaticIdentity)>,
}

impl IdentityCache {
    pub fn get(&mut self, path: &Path) -> StaticIdentity {
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if let Some((mt, id)) = self.map.get(path) {
            if *mt == mtime {
                return id.clone();
            }
        }
        let id = static_identity(path);
        // Bound the cache: deleted executables would otherwise leave permanent
        // misses that grow it forever (L-C9).
        if self.map.len() > 4096 {
            self.map.clear();
        }
        self.map.insert(path.to_path_buf(), (mtime, id.clone()));
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_ids_come_from_the_signature() {
        let mail = bundle_signer(Path::new("/System/Applications/Mail.app")).expect("Mail is signed");
        assert_eq!(mail.id, "com.apple.mail");
        assert!(mail.platform);
        let running = CodeIdentity::Signed { team: None, ident: "com.apple.mail".into(), platform: true };
        assert!(mail.vouches_for(&running));
        let other_team = CodeIdentity::Signed { team: Some("EQHXZ8M8AV".into()), ident: "x".into(), platform: false };
        assert!(!mail.vouches_for(&other_team), "a third party can't claim an Apple bundle's id");
        assert!(!mail.vouches_for(&CodeIdentity::AdHoc { ident: None }));
    }

    /// An Info.plist edited after signing no longer validates, so its id is
    /// never used. (Ad hoc here, since tests can't sign with a team.)
    #[test]
    fn edited_info_plist_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Probe.app");
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::copy("/usr/bin/true", app.join("Contents/MacOS/probe")).unwrap();
        let plist = app.join("Contents/Info.plist");
        let mut d = plist::Dictionary::new();
        d.insert("CFBundleIdentifier".into(), "com.example.probe".into());
        d.insert("CFBundleExecutable".into(), "probe".into());
        d.insert("CFBundlePackageType".into(), "APPL".into());
        plist::Value::Dictionary(d.clone()).to_file_xml(&plist).unwrap();
        let ok = std::process::Command::new("/usr/bin/codesign").args(["--force", "--sign", "-"]).arg(&app).output().unwrap();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));

        let (signed, adhoc) = validated_bundle(&app).expect("freshly signed bundle validates");
        assert_eq!(signed.id, "com.example.probe");
        assert!(adhoc);
        assert_eq!(bundle_signer(&app), None, "ad hoc signatures never vouch for an id");

        d.insert("CFBundleIdentifier".into(), "com.spotify.client".into());
        plist::Value::Dictionary(d).to_file_xml(&plist).unwrap();
        assert_eq!(validated_bundle(&app), None);
    }

    #[test]
    fn apple_platform_binary() {
        let id = static_identity(Path::new("/usr/bin/curl"));
        match id.identity {
            CodeIdentity::Signed { platform, ref ident, .. } => {
                assert!(platform, "{id:?}");
                assert!(ident.contains("curl"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(id.fingerprint.as_deref(), Some("apple"));
    }

    #[test]
    fn unsigned_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("script");
        std::fs::write(&p, "#!/bin/sh\necho hi\n").unwrap();
        assert_eq!(static_identity(&p).identity, CodeIdentity::Unsigned);
        assert_eq!(static_identity(&d.path().join("missing")).identity, CodeIdentity::Unknown);
    }
}
