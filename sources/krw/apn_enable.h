#ifndef APN_ENABLE_H
#define APN_ENABLE_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// One-click APN settings unlock on top of an already initialized krw_init().
///
/// 1. Escapes this app's own sandbox through kernel R/W (relinks one sandbox
///    extension class node into the read-write bucket and points it at "/").
/// 2. Patches the per-SIM carrier plists (com.apple.carrier_1.plist /
///    carrier_2.plist and carrier bundle carrier.plist files):
///      AllowEDGEEditing = true
///      AllowAttachAPNEditing = true
///    and drops MyAccountURLTitle / MyAccountURL / CarrierBookmarks, which is
///    exactly what IPCCReplacer's ShowAPNSettingSim1/2 do.
/// 3. Reads every patched plist back and verifies the keys.
///
/// Returns 0 when at least one carrier plist was patched and verified,
/// -1 otherwise.
FOUNDATION_EXPORT int apn_enable_run(void (^ _Nullable logger)(NSString *line));
FOUNDATION_EXPORT int apn_sandbox_escape(void (^ _Nullable logger)(NSString *line));
/// When enabled, patched carrier plists also switch the default data APN to
/// ctwap with the China Telecom WAP proxy 10.0.0.200:80.
FOUNDATION_EXPORT void apn_set_ctwap_preset(BOOL enabled);
/// Escalate this process's effective uid to 0 through kernel R/W so the
/// system reboot() call is permitted. Call while the KRW session is active.
FOUNDATION_EXPORT int apn_prepare_reboot(void (^ _Nullable logger)(NSString *line));

NS_ASSUME_NONNULL_END

#endif
