use std::path::Path;

use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MacAuthStatus {
    pub biometry_available: bool,
    pub device_auth_available: bool,
    pub keychain_user_presence_enforced: bool,
    pub label: String,
    pub note: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MacAppInfo {
    pub name: String,
    pub bundle_path: String,
    pub is_default: bool,
}

#[cfg(target_os = "macos")]
mod mac {
    use std::path::Path;
    use std::sync::mpsc;

    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString, NSWorkspace, NSWorkspaceOpenConfiguration};
    use objc2_foundation::{NSArray, NSError, NSFileManager, NSString, NSURL};
    use objc2_local_authentication::{LAContext, LAPolicy};

    use super::{MacAppInfo, MacAuthStatus};

    pub fn auth_status() -> MacAuthStatus {
        unsafe {
            let ctx = LAContext::new();
            let biometry = ctx
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok();
            let device_auth = ctx
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication)
                .is_ok();
            let label = if biometry {
                "Touch ID + Mac Password (App-Level)".to_string()
            } else if device_auth {
                "Mac Password (App-Level)".to_string()
            } else {
                "Unavailable".to_string()
            };
            MacAuthStatus {
                biometry_available: biometry,
                device_auth_available: device_auth,
                // Ad-hoc / unsigned local builds cannot enforce SecAccessControl user-presence
                // at the macOS Keychain ACL layer without Apple Keychain Sharing entitlements.
                keychain_user_presence_enforced: false,
                label,
                note: "Uses macOS LocalAuthentication (Touch ID with Mac password fallback) at the app level. Hardware keychain-enforced ACLs require a Developer-ID signed bundle with Keychain Sharing entitlements.".to_string(),
            }
        }
    }

    pub fn authenticate_user(reason: &str) -> Result<(), String> {
        let reason_str = NSString::from_str(reason);
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        unsafe {
            let ctx = LAContext::new();
            if let Err(err) = ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) {
                return Err(format!(
                    "Touch ID / Mac password unavailable: {}",
                    err.localizedDescription()
                ));
            }
            let block = RcBlock::new(move |success: Bool, err: *mut NSError| {
                if success.as_bool() {
                    let _ = tx.send(Ok(()));
                } else if !err.is_null() {
                    let desc = (&*err).localizedDescription().to_string();
                    let _ = tx.send(Err(desc));
                } else {
                    let _ = tx.send(Err("Authentication cancelled".to_string()));
                }
            });
            ctx.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthentication,
                &reason_str,
                &block,
            );
        }
        rx.recv()
            .map_err(|_| "Authentication interrupted".to_string())?
    }

    pub fn list_apps_for_file(path: &Path) -> Vec<MacAppInfo> {
        let Some(path_str) = path.to_str() else {
            return Vec::new();
        };
        let file_ns = NSString::from_str(path_str);
        let file_url = NSURL::fileURLWithPath(&file_ns);
        let ws = NSWorkspace::sharedWorkspace();
        let default_path = ws
            .URLForApplicationToOpenURL(&file_url)
            .and_then(|u| u.path())
            .map(|p| p.to_string());
        let urls = ws.URLsForApplicationsToOpenURL(&file_url);
        let fm = NSFileManager::defaultManager();
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..urls.count() {
            let app_url = urls.objectAtIndex(i);
            let Some(app_path_ns) = app_url.path() else {
                continue;
            };
            let bundle_path = app_path_ns.to_string();
            if !seen.insert(bundle_path.clone()) {
                continue;
            }
            let display = fm.displayNameAtPath(&app_path_ns).to_string();
            let name = display.strip_suffix(".app").unwrap_or(&display).to_string();
            let is_default = default_path.as_deref() == Some(bundle_path.as_str());
            out.push(MacAppInfo {
                name,
                bundle_path,
                is_default,
            });
        }
        out.sort_by(|a, b| b.is_default.cmp(&a.is_default).then_with(|| a.name.cmp(&b.name)));
        out
    }

    pub fn open_file_with_app(file_path: &Path, app_bundle_path: &Path) -> Result<(), String> {
        let file_str = file_path
            .to_str()
            .ok_or_else(|| "Invalid file path".to_string())?;
        let app_str = app_bundle_path
            .to_str()
            .ok_or_else(|| "Invalid application path".to_string())?;
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        unsafe {
            let file_ns = NSString::from_str(file_str);
            let app_ns = NSString::from_str(app_str);
            let file_url = NSURL::fileURLWithPath(&file_ns);
            let app_url = NSURL::fileURLWithPath(&app_ns);
            let urls = NSArray::from_slice(&[&*file_url]);
            let cfg = NSWorkspaceOpenConfiguration::new();
            let ws = NSWorkspace::sharedWorkspace();
            let block = RcBlock::new(
                move |_running: *mut objc2_app_kit::NSRunningApplication, err: *mut NSError| {
                    if err.is_null() {
                        let _ = tx.send(Ok(()));
                    } else {
                        let desc = (&*err).localizedDescription().to_string();
                        let _ = tx.send(Err(desc));
                    }
                },
            );
            ws.openURLs_withApplicationAtURL_configuration_completionHandler(
                &urls,
                &app_url,
                &cfg,
                Some(&*block),
            );
        }
        rx.recv()
            .map_err(|_| "Open With interrupted".to_string())?
    }

    pub fn clear_clipboard_if_matches(expected: &str) -> bool {
        unsafe {
            let pb = NSPasteboard::generalPasteboard();
            let Some(current) = pb.stringForType(NSPasteboardTypeString) else {
                return false;
            };
            if current.to_string() == expected {
                pb.clearContents();
                return true;
            }
            false
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod mac {
    use std::path::Path;

    use super::{MacAppInfo, MacAuthStatus};

    pub fn auth_status() -> MacAuthStatus {
        MacAuthStatus {
            biometry_available: false,
            device_auth_available: false,
            keychain_user_presence_enforced: false,
            label: "Unavailable".to_string(),
            note: "Touch ID is only available on macOS.".to_string(),
        }
    }

    pub fn authenticate_user(_reason: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn list_apps_for_file(_path: &Path) -> Vec<MacAppInfo> {
        Vec::new()
    }

    pub fn open_file_with_app(_file_path: &Path, _app_bundle_path: &Path) -> Result<(), String> {
        Err("Open With app selection is only implemented on macOS.".to_string())
    }

    pub fn clear_clipboard_if_matches(_expected: &str) -> bool {
        false
    }
}

pub fn auth_status() -> MacAuthStatus {
    mac::auth_status()
}

pub fn authenticate_user(reason: &str) -> Result<(), String> {
    mac::authenticate_user(reason)
}

pub fn list_apps_for_file(path: &Path) -> Vec<MacAppInfo> {
    mac::list_apps_for_file(path)
}

pub fn open_file_with_app(file_path: &Path, app_bundle_path: &Path) -> Result<(), String> {
    mac::open_file_with_app(file_path, app_bundle_path)
}

pub fn clear_clipboard_if_matches(expected: &str) -> bool {
    mac::clear_clipboard_if_matches(expected)
}
