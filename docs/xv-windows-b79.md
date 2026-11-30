# xv Windows GUI B79 — review candidate

This branch uses desktop 1.14.6, core 1e583ac00113f6c0c8dec66ac3564e5ab9aac6e5 and the B78 Apple icon at f9dc23e5edbc526038743ca6e2b5a6ab1dd6177e. Windows x64 only. The resource generation is reproducible and checks the original PNG Git blob. The standard signed build path is retained; unsigned is explicit via XV_UNSIGNED_WINDOWS=1.

**Not an approved installer.** The daemon in the CI package is the canonical B79 build with Authenticode peer checks intact. A completely unsigned pair cannot be assumed to start the privileged service. GLM must review the existing owner-approved local exception separately, or sign both executables with the same local code-signing certificate (canonical core supports valid self-signed code-signing certificates). Do not silently overwrite the installed B79 deploy binary or profile data. Official updater is disabled for the custom version; no public release is created.

Review: confirm installer migration and rollback, GUI RPC schema, mode display, icon rendering and taskbar/tray states, service identity, profile preservation, subscription refresh, LAN and REALITY/XHTTP. Do not install before explicit GO.
