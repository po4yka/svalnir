//! The native readers of a bundle on macOS: the information property list
//! through Core Foundation, and the code signature through the Security
//! framework. Each call reads; none writes or starts a process.

use std::path::Path;

use objc2_core_foundation::{
    CFArray, CFData, CFDate, CFDictionary, CFPropertyList, CFPropertyListFormat, CFRetained,
    CFString, CFType, CFURL,
};

use super::bundle::{InfoValues, SignatureReading};

/// The keys that the inventory reads from `Info.plist`.
const IDENTIFIER_KEY: &str = "CFBundleIdentifier";
const NAME_KEY: &str = "CFBundleName";
const VERSION_KEY: &str = "CFBundleShortVersionString";
/// The entitlement that lists the application groups.
const GROUPS_ENTITLEMENT: &str = "com.apple.security.application-groups";

pub(crate) enum PlistValue {
    Text(String),
    Date(f64),
    Other,
}

/// Parses the bytes of a property list in the XML or the binary form and
/// gives the value of each key of `keys`, in the same sequence. `None` when
/// the bytes are not a property list whose root is a dictionary.
pub(crate) fn dictionary_values(bytes: &[u8], keys: &[&str]) -> Option<Vec<Option<PlistValue>>> {
    let data: CFRetained<CFData> = CFData::from_bytes(bytes);
    let mut format: CFPropertyListFormat = CFPropertyListFormat(0);
    // SAFETY: the data lives for the call. A null allocator is the default
    // allocator. A null error pointer is the documented request for no
    // error object. The format pointer is a live, writable value.
    let list: Option<CFRetained<CFPropertyList>> = unsafe {
        objc2_core_foundation::CFPropertyListCreateWithData(
            None,
            Some(&data),
            0, // kCFPropertyListImmutable
            &raw mut format,
            std::ptr::null_mut(),
        )
    };
    let list: CFRetained<CFType> = list?;
    let dictionary: &CFDictionary = list.downcast_ref::<CFDictionary>()?;
    // SAFETY: the values are read through `downcast_ref`, so a key or a
    // value of another type is not used as a string or a date.
    let dictionary: &CFDictionary<CFString, CFType> = unsafe { dictionary.cast_unchecked() };
    Some(
        keys.iter()
            .map(|key| {
                let key: CFRetained<CFString> = CFString::from_str(key);
                let value: CFRetained<CFType> = dictionary.get(&key)?;
                Some(if let Some(text) = value.downcast_ref::<CFString>() {
                    PlistValue::Text(text.to_string())
                } else if let Some(date) = value.downcast_ref::<CFDate>() {
                    PlistValue::Date(date.absolute_time())
                } else {
                    PlistValue::Other
                })
            })
            .collect(),
    )
}

pub(super) fn parse_info(bytes: &[u8]) -> Option<InfoValues> {
    let mut values = dictionary_values(bytes, &[IDENTIFIER_KEY, NAME_KEY, VERSION_KEY])?
        .into_iter()
        .map(|value| match value {
            Some(PlistValue::Text(text)) => Some(text),
            _ => None,
        });
    Some(InfoValues {
        identifier: values.next().flatten(),
        name: values.next().flatten(),
        version: values.next().flatten(),
    })
}

// The Security framework calls of the signature reading. Each code and
// dictionary reference is a Core Foundation object.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    /// `const CFStringRef kSecCodeInfoTeamIdentifier` in
    /// `<Security/SecCode.h>`.
    static kSecCodeInfoTeamIdentifier: Option<&'static CFString>;
    /// `const CFStringRef kSecCodeInfoPlatformIdentifier`.
    static kSecCodeInfoPlatformIdentifier: Option<&'static CFString>;
    /// `const CFStringRef kSecCodeInfoEntitlementsDict`.
    static kSecCodeInfoEntitlementsDict: Option<&'static CFString>;
    /// `OSStatus SecStaticCodeCreateWithPath(CFURLRef path, SecCSFlags
    /// flags, SecStaticCodeRef *staticCode)`.
    fn SecStaticCodeCreateWithPath(path: *const CFURL, flags: u32, code: *mut *mut CFType) -> i32;
    /// `OSStatus SecCodeCopySigningInformation(SecStaticCodeRef code,
    /// SecCSFlags flags, CFDictionaryRef *information)`.
    fn SecCodeCopySigningInformation(
        code: *const CFType,
        flags: u32,
        information: *mut *mut CFDictionary,
    ) -> i32;
}

/// `kSecCSDefaultFlags`.
const SEC_CS_DEFAULT_FLAGS: u32 = 0;
/// `kSecCSSigningInformation`: the team identifier.
const SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
/// `kSecCSRequirementInformation`: the entitlements.
const SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
/// `errSecCSUnsigned`: the code has no signature.
const ERR_SEC_CS_UNSIGNED: i32 = -67062;

/// Takes ownership of a reference that a `Copy` or `Create` call returned.
///
/// # Safety
///
/// `pointer` must be null or a Core Foundation object of type `T` with a
/// +1 retain count that the caller owns.
unsafe fn owned<T: objc2_core_foundation::Type>(pointer: *mut T) -> Option<CFRetained<T>> {
    // SAFETY: the caller guarantees the type and the ownership.
    std::ptr::NonNull::new(pointer).map(|pointer| unsafe { CFRetained::from_raw(pointer) })
}

/// Reads what the code signature of the bundle at `bundle` declares. The
/// call does not validate the resources of the bundle.
pub(super) fn read_signature(bundle: &Path) -> SignatureReading {
    let unavailable = |status: i32| SignatureReading::Unavailable {
        status: Some(status),
        reason: "signature_query_failed",
    };
    // SAFETY: the statics are constant strings of the framework. A null
    // value is `None`.
    let (Some(team_key), Some(platform_key), Some(entitlements_key)) = (
        unsafe { kSecCodeInfoTeamIdentifier },
        unsafe { kSecCodeInfoPlatformIdentifier },
        unsafe { kSecCodeInfoEntitlementsDict },
    ) else {
        return SignatureReading::Unavailable {
            status: None,
            reason: "signature_keys_unavailable",
        };
    };
    let Some(url) = CFURL::from_directory_path(bundle) else {
        return SignatureReading::Unavailable {
            status: None,
            reason: "path_not_representable",
        };
    };
    let mut code: *mut CFType = std::ptr::null_mut();
    // SAFETY: the URL lives for the call. The call writes one owned
    // `SecStaticCodeRef` into `code` on success.
    let status: i32 = unsafe {
        SecStaticCodeCreateWithPath(
            CFRetained::as_ptr(&url).as_ptr(),
            SEC_CS_DEFAULT_FLAGS,
            &raw mut code,
        )
    };
    // SAFETY: on success `code` is an owned code object; it is null
    // otherwise.
    let code: Option<CFRetained<CFType>> = unsafe { owned(code) };
    let Some(code) = code.filter(|_| status == 0) else {
        return unavailable(status);
    };
    let mut information: *mut CFDictionary = std::ptr::null_mut();
    // SAFETY: `code` is a live static code object. The call writes one
    // owned dictionary into `information` on success.
    let status: i32 = unsafe {
        SecCodeCopySigningInformation(
            CFRetained::as_ptr(&code).as_ptr(),
            SEC_CS_SIGNING_INFORMATION | SEC_CS_REQUIREMENT_INFORMATION,
            &raw mut information,
        )
    };
    // SAFETY: as for `code`.
    let information: Option<CFRetained<CFDictionary>> = unsafe { owned(information) };
    let Some(information) = information.filter(|_| status == 0) else {
        if status == ERR_SEC_CS_UNSIGNED {
            return SignatureReading::unsigned();
        }
        return unavailable(status);
    };
    // SAFETY: the keys of the signing information are strings; each value
    // is read through `downcast_ref`.
    let information: &CFDictionary<CFString, CFType> = unsafe { information.cast_unchecked() };
    let team_identifier: Option<String> = information
        .get(team_key)
        .and_then(|value| value.downcast_ref::<CFString>().map(ToString::to_string));
    let platform: bool = information.get(platform_key).is_some();
    let app_groups: Vec<String> = information
        .get(entitlements_key)
        .and_then(|value| {
            let entitlements: &CFDictionary = value.downcast_ref::<CFDictionary>()?;
            // SAFETY: each value is read through `downcast_ref`.
            let entitlements: &CFDictionary<CFString, CFType> =
                unsafe { entitlements.cast_unchecked() };
            let key: CFRetained<CFString> = CFString::from_str(GROUPS_ENTITLEMENT);
            let groups: CFRetained<CFType> = entitlements.get(&key)?;
            let groups: &CFArray = groups.downcast_ref::<CFArray>()?;
            // SAFETY: each element is read through `downcast_ref`.
            let groups: &CFArray<CFType> = unsafe { groups.cast_unchecked() };
            Some(
                groups
                    .iter()
                    .filter_map(|group| group.downcast_ref::<CFString>().map(ToString::to_string))
                    .collect(),
            )
        })
        .unwrap_or_default();
    SignatureReading::Read {
        team_identifier,
        platform,
        app_groups,
    }
}
