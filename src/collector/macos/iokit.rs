//! GPU and Neural Engine clients from the IORegistry (§9.2), readable without
//! privileges.
//!
//! GPU: each `IOAccelerator` has one user-client child per process that
//! opened the GPU. `IOUserClientCreator` names the process (`pid N, name`)
//! and `AppUsage` carries `accumulatedGPUTime` in nanoseconds.
//!
//! Neural Engine: clients of `H11ANEIn` show who has the ANE open. There is
//! no public per-process ANE counter, so this is presence only.

use std::collections::HashMap;
use std::ffi::{c_char, CStr};

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{CFAllocatorRef, CFTypeRef};
use core_foundation_sys::dictionary::CFMutableDictionaryRef;
use core_foundation_sys::string::CFStringRef;

use crate::model::Pid;

type IoObject = u32;
type KernReturn = i32;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    fn IOServiceGetMatchingServices(main_port: u32, matching: CFMutableDictionaryRef, existing: *mut IoObject) -> KernReturn;
    fn IOIteratorNext(iterator: IoObject) -> IoObject;
    fn IOObjectRelease(object: IoObject) -> KernReturn;
    fn IORegistryEntryGetChildIterator(entry: IoObject, plane: *const c_char, iterator: *mut IoObject) -> KernReturn;
    fn IORegistryEntryCreateCFProperty(entry: IoObject, key: CFStringRef, allocator: CFAllocatorRef, options: u32) -> CFTypeRef;
    fn IOObjectGetClass(object: IoObject, class_name: *mut c_char) -> KernReturn;
}

/// Owns an io_object_t and releases it on drop.
struct Obj(IoObject);

impl Drop for Obj {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: we own this reference.
            unsafe { IOObjectRelease(self.0) };
        }
    }
}

struct Iter(Obj);

impl Iterator for Iter {
    type Item = Obj;
    fn next(&mut self) -> Option<Obj> {
        // SAFETY: valid iterator; the returned object is +1 and owned by Obj.
        let o = unsafe { IOIteratorNext((self.0).0) };
        (o != 0).then_some(Obj(o))
    }
}

fn matching(class: &CStr) -> Option<Iter> {
    let mut it: IoObject = 0;
    // SAFETY: IOServiceMatching returns a +1 dictionary that
    // IOServiceGetMatchingServices consumes.
    let kr = unsafe {
        let dict = IOServiceMatching(class.as_ptr());
        if dict.is_null() {
            return None;
        }
        IOServiceGetMatchingServices(0, dict, &mut it)
    };
    (kr == 0 && it != 0).then(|| Iter(Obj(it)))
}

fn children(o: &Obj) -> Option<Iter> {
    let mut it: IoObject = 0;
    // SAFETY: valid entry; returns a +1 iterator.
    let kr = unsafe { IORegistryEntryGetChildIterator(o.0, c"IOService".as_ptr(), &mut it) };
    (kr == 0 && it != 0).then(|| Iter(Obj(it)))
}

fn class_name(o: &Obj) -> String {
    let mut buf = [0 as c_char; 128];
    // SAFETY: io_name_t is 128 bytes.
    if unsafe { IOObjectGetClass(o.0, buf.as_mut_ptr()) } != 0 {
        return String::new();
    }
    // SAFETY: NUL-terminated by IOKit within 128 bytes.
    unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
}

fn property(o: &Obj, key: &str) -> Option<CFType> {
    let k = CFString::new(key);
    // SAFETY: returns a +1 CF object or NULL.
    let v = unsafe { IORegistryEntryCreateCFProperty(o.0, k.as_concrete_TypeRef(), std::ptr::null(), 0) };
    // SAFETY: owned under the create rule.
    (!v.is_null()).then(|| unsafe { CFType::wrap_under_create_rule(v) })
}

/// Parses `pid 408, runningboardd`.
pub fn parse_creator(s: &str) -> Option<Pid> {
    s.strip_prefix("pid ")?.split(',').next()?.trim().parse().ok()
}

fn creator(o: &Obj) -> Option<Pid> {
    let v = property(o, "IOUserClientCreator")?.downcast::<CFString>()?;
    parse_creator(&v.to_string())
}

#[derive(Debug, Default, Clone)]
pub struct AccelClients {
    /// pid → cumulative GPU nanoseconds over all of its GPU clients.
    pub gpu: HashMap<Pid, u64>,
    pub ane: std::collections::HashSet<Pid>,
}

pub fn accel_clients() -> AccelClients {
    let mut out = AccelClients::default();
    if let Some(accels) = matching(c"IOAccelerator") {
        for accel in accels {
            let Some(kids) = children(&accel) else { continue };
            for c in kids {
                let Some(pid) = creator(&c) else { continue };
                let ns = property(&c, "AppUsage").and_then(|v| v.downcast::<CFArray>()).map(|arr| gpu_ns(&arr)).unwrap_or(0);
                *out.gpu.entry(pid).or_default() += ns;
            }
        }
    }
    if let Some(anes) = matching(c"H11ANEIn") {
        for ane in anes {
            let Some(kids) = children(&ane) else { continue };
            for c in kids {
                if class_name(&c).contains("ClientHints") {
                    continue;
                }
                if let Some(pid) = creator(&c) {
                    out.ane.insert(pid);
                }
            }
        }
    }
    out
}

fn gpu_ns(arr: &CFArray) -> u64 {
    let key = CFString::from_static_string("accumulatedGPUTime");
    arr.iter()
        .filter_map(|item| {
            // SAFETY: the array holds CF objects; we take a +0 reference.
            let item = unsafe { CFType::wrap_under_get_rule(*item) };
            item.downcast::<CFDictionary>()
        })
        .filter_map(|d| {
            // SAFETY: CFDictionary of CF objects; we only read one value.
            let d: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_get_rule(d.as_concrete_TypeRef()) };
            d.find(&key).and_then(|v| v.downcast::<CFNumber>()).and_then(|n| n.to_i64())
        })
        .map(|v| v.max(0) as u64)
        .fold(0u64, u64::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creator_parsing() {
        assert_eq!(parse_creator("pid 408, runningboardd"), Some(408));
        assert_eq!(parse_creator("pid 12"), Some(12));
        assert_eq!(parse_creator("garbage"), None);
    }

    #[test]
    fn reads_registry() {
        // A headless CI machine may have no GPU clients; this only checks
        // that the walk completes without crashing.
        let _ = accel_clients();
    }
}
