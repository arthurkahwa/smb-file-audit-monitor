# KerberosLogin (SwiftUI + GSS)

SwiftUI form that gets a Kerberos TGT from Active Directory via Apple's GSS framework (`gss_aapl_initial_cred`), reuses a cached ticket on launch (SSO), and destroys it on sign-out.

## Setup
- Project is generated with [XcodeGen](https://github.com/yonaskolb/XcodeGen) from `project.yml`: `brew install xcodegen && xcodegen generate`, then open `KerberosLogin.xcodeproj` and set your team. Don't edit the `.pbxproj` by hand.
- Sources live in `KerberosLogin/Sources`. iOS 17+, iPhone and iPad, bundle ID `local.lab.KerberosLogin`. GSS.framework is linked explicitly, and `import GSS` resolves through its module map.
- Info.plist (generated): `NSLocalNetworkUsageDescription` (Kerberos traffic to the DC on port 88 goes over the LAN).
- Swift 6 language mode with complete strict concurrency, and no GCD. `KerberosAuthenticator` is an `actor`: it serializes the blocking GSS calls and keeps the credential handle isolated. `@preconcurrency import GSS` covers the imported GSS OID globals (`__gss_*_oid_desc`).
- No credentials are compiled in. After a successful sign-in the username, domain and KDC host (never the password) go to `UserDefaults`, so the SSO check at launch knows which principal to look up.

## Tests
Both suites talk to the live realm and read their credentials from `.maestro/credentials.js` (gitignored). Copy `.maestro/credentials.example.js` and fill it in. They need a simulator or device that can reach the DC on port 88.

**Unit tests:** `KerberosLoginTests/RealmLoginTests.swift` (Swift Testing, tag `realm`) covers valid login, SSO reuse of the cached ticket, sign-out, rejected credentials, and the view model flow. The suite is skipped if the file is missing or incomplete. The file is read from the Mac's file system, so this works on the simulator but not on a device.

```sh
xcodebuild test -project KerberosLogin.xcodeproj -scheme KerberosLogin -destination 'platform=iOS Simulator,name=<iPhone>'
```

Each run makes one wrong-password attempt for the user, so keep the AD lockout threshold in mind.

**UI tests:** `.maestro/login.yaml` ([Maestro](https://maestro.dev)) launches the app with a clean state, types the credentials, signs in, checks the principal on the ticket screen, then signs out. Install a Debug build on the simulator first:

```sh
maestro test .maestro/login.yaml
```

Additional UI test suites:
- `.maestro/login-success.yaml` - Tests successful login scenarios including edge cases with spaces and proper domain normalization
- `.maestro/login-failure.yaml` - Tests various failure scenarios with invalid credentials, empty fields, and wrong inputs
- `.maestro/validation.yaml` - Tests input validation and edge cases with empty/whitespace fields
- `.maestro/edge-cases.yaml` - Tests special characters, long inputs, and malformed KDC hosts

Run any specific test suite with:
```sh
maestro test .maestro/<test-suite-name>.yaml
```

## Lab gotchas
- **`.local` realm:** iOS sends `*.local` lookups to mDNS (Bonjour), so DNS SRV discovery of the KDC usually fails. Enter the DC's IP as "KDC host". It is written to a temporary `krb5.conf` via `KRB5_CONFIG` before the first GSS call (the SSO check at launch, or the first sign-in). Heimdal reads it only once per process, so relaunch the app after changing the KDC host.
- **Clock skew:** the device and DC clocks must be within 5 minutes of each other.
- The device must be able to reach the DC on port 88 (TCP and UDP): same Wi-Fi, or VPN.

## Managed alternative
On MDM-managed devices, the Apple **Kerberos SSO extension** (`com.apple.extensiblesso`, type Kerberos, realm `LAB.LOCAL`, your app's bundle ID in `AppIdentifiers`) handles tickets for the whole system. `URLSession` then does Negotiate auth automatically, with no password code in the app.
