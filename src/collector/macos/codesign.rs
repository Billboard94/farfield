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
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecStaticCodeCreateWithPath(path: CFURLRef, flags: u32, code: *mut SecStaticCodeRef) -> i32;
    fn SecCodeCopySigningInformation(code: SecStaticCodeRef, flags: u32, information: *mut CFDictionaryRef) -> i32;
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
        self.map.insert(path.to_path_buf(), (mtime, id.clone()));
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
