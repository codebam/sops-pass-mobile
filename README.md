# sops-pass-mobile

Mobile client for [sops-pass](../sops-pass) — browse, search, copy and generate TOTP
codes from the SOPS-encrypted password store in the private `codebam/nixos` repo,
**decrypted entirely on the phone** with a key generated on the device.

Targets Android (Expo SDK 58) and includes a committed native Autofill service. The full
app requires an Android development build (local or EAS) or a release build; stock Expo
Go cannot load that native code and is only suitable for JS/TS work that does not
exercise native Autofill.

## How it works

```
┌─ phone ────────────────────────────────┐      ┌─ github (private) ─┐
│ age keypair  (generated on-device)     │      │ codebam/nixos      │
│   private → expo-secure-store/Keystore │      │ secrets/           │
│   public  → .sops.yaml + updatekeys ───┼─────▶│  passwords.enc.yaml│
│ ciphertext cache (disk) + plaintext    │◀─────┤ (ciphertext only)  │
│ only in memory                         │      └────────────────────┘
└────────────────────────────────────────┘
```

- **On-device key** — since v1.1.0, the app generates a hybrid post-quantum
  ML-KEM-768 + X25519 age keypair (`age1pq1…`) with @noble/@scure. Existing classical
  X25519 keys (`age1…`) remain supported for backward compatibility and migration. The
  public recipient is added to the nixos repo; the private identity
  (`AGE-SECRET-KEY-PQ-1…`, or legacy `AGE-SECRET-KEY-1…`) never leaves the phone.
- **Sync** — fetches `secrets/passwords.enc.yaml` via the GitHub contents API with a
  fine-grained PAT (Contents: Read on that repo). The ciphertext is cached on disk;
  plaintext never touches disk.
- **Decrypt** — a faithful pure-TS port of SOPS v3 (validated against sops CLI
  v3.13.3): age stanza unwrap → per-value AES-256-GCM with sops AADs → SHA-512 MAC
  verification over the plaintext, so a tampered vault fails closed.
- **TOTP** — parity with `pass otp` (RFC 6238; SHA-1, 6 digits, 30 s), parsed from
  `otpauth://` URIs inside entry values.
- **Extras** — search, clipboard auto-clear (45 s, on by default), opt-in biometric
  unlock, lock-on-background, wipe.
- **Android Autofill** — fill usernames, passwords and TOTP codes in other Android apps
  and browsers through the committed native `AutofillService`.

## Dev setup

```sh
npm install
npm run fixtures   # generate sops-CLI fixtures (throwaway keys) for the test suite
npm test           # run the unit tests
npm run typecheck
npx expo run:android       # build/install the full app, including native Autofill
npx expo start --dev-client  # subsequent JS-only development with the installed build
```

Use a local development build or an EAS development build for the full app, and rebuild
after changing native code. Stock Expo Go cannot exercise the native Autofill service.
All Expo packages were installed with `npx expo install` (SDK-pinned) — keep it that way.

### Connecting the phone (firewall-aware)

The desktop firewall keeps LAN ports closed by design (`allowedTCPPorts = []`;
only `tailscale0` & co. are trusted), so the LAN development URL and QR code can never
connect from the phone. Connect over the tailnet instead — the phone
(`pixel-10a`) is already on it:

```sh
# Advertise a tailnet-reachable Metro URL to the development build:
EXPO_PACKAGER_HOSTNAME=<your-tailscale-ip> npx expo start --dev-client --port 8082
# Connect the installed development build to the URL printed by Expo.
```

The dev server reflects the requesting host, so manifest, JS bundle and hot reload
all stay on `tailscale0` — no firewall changes needed. (Note port 8081 is taken by
SearXNG on localhost, so Expo prompts for another port; pick one and stay
consistent.)

## Building a release APK

No Expo Go, no Metro — the JS is bundled and Hermes-compiled into the APK.

```sh
# one-time: Android SDK needs platform android-37.0 (base Android 17) + build-tools 37.0.0
sdkmanager "platform-tools" "platforms;android-37.0" "build-tools;37.0.0"

# compileSdk 37 resolves to platform hash "android-37", but the base platform
# installs as android-37.0 — link it once so AGP finds it:
ln -s android-37.0 "$ANDROID_HOME/platforms/android-37"

cd android && ./gradlew assembleRelease
# → app/build/outputs/apk/release/app-release.apk   (universal: all 4 ABIs)
```

Requires JDK 17+ (`JAVA_HOME` set) and `ANDROID_HOME` pointing at the SDK.
The release variant is signed with the React Native template's debug keystore —
fine for sideloading your own phone; use your own keystore for anything else.
The `android/` project is committed and hand-maintained, so `expo prebuild` is not
needed and must not overwrite its native Autofill changes.

## Android Autofill setup

After installing a development or release build, open **Settings → Android Autofill →
Enable Android Autofill** in sops-pass and confirm it as the Android Autofill provider.
Once enabled, use Android's Autofill prompt in a login form to unlock sops-pass and
choose a vault entry. This native integration is not available in stock Expo Go.

## Onboarding the phone (one time)

1. Open the app → **Generate key on this device** → copy the age recipient
   (`age1pq1…` for newly generated post-quantum keys, or `age1…` for legacy classical
   keys), later visible under Settings → Device key.
2. On the computer, from this repo:

   ```sh
   # NIXOS_DIR defaults to /persistent/etc/nixos; substitute an age1… recipient for a legacy key.
   scripts/add-mobile-key.sh age1pq1…
   ```

   It adds `&phone` to the key list and `*phone` to the creation rule in
   `.sops.yaml` (re-running it with a new recipient updates `&phone` in place),
   then runs `sops updatekeys secrets/passwords.enc.yaml` to re-wrap
   the vault data key (values are not re-encrypted).

   `sops updatekeys` needs exactly one identity that can decrypt the file today:
   - **YubiKey route** — plug the key in:
     `SOPS_AGE_KEY_FILE=secrets/identities/yubikey-5c.txt sops updatekeys …`
     (touch prompted by age-plugin-yubikey)
   - **Root route** — the sops-nix key is root-only:
     `doas env SOPS_AGE_KEY_FILE=/persistent/var/lib/sops-nix/key.txt sops updatekeys …`

   Then commit + push the nixos repo — the phone mirrors the committed state:
   `git -C /persistent/etc/nixos commit -am 'sops: add phone age recipient' && git -C /persistent/etc/nixos push`
3. Create a read-only token: GitHub → Settings → Developer settings →
   **Fine-grained tokens** → only `codebam/nixos`, permission **Contents: Read**.
4. In the app: Settings → paste the token → Save. Tap **Sync** on the vault screen.
5. Browse, tap an entry → Reveal / Copy / one-time code. Done.

## Sync settings (defaults)

owner `codebam` · repo `nixos` · branch `master` · path `secrets/passwords.enc.yaml` —
all editable in Settings. (The nixos repo's default branch is `master`; pointing at a
nonexistent branch yields GitHub's `404 — No commit found for the ref`.)

## Verification (what was actually tested)

- `npm test` — the decryptor is validated against real **sops CLI** output: a
  two-recipient file (the phone-cipher scenario), mac-only encryption, kmac/MAC
  tamper detection, wrong-identity rejection, unicode/multiline/typed/empty values,
  and exact plaintext equality with `sops -d`. TOTP vs RFC 6238 vectors; utf8 codec
  vs native `TextEncoder`/`TextDecoder` incl. malformed-input semantics.
- `npm run smoke` — headless-Chromium E2E of the real UI against the web export
  (boot → import fixture identity → stubbed GitHub fetch → decrypt → list → open
  TOTP entry). Requires `dist-web/` served (see script header).
- `npx expo export --platform android` — production Hermes bundle compiles clean
  (1430 modules).
- Regression for the nastiest device bug so far: React Native's fetch polyfill
  stringifies `ReadableStream` bodies, so `new Response(stream).arrayBuffer()`
  (age-encryption's internal read-out) yields the literal bytes
  `"[object ReadableStream]"` on Hermes — tests break `Response` the same way and
  require a full, MAC-verified decrypt anyway.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `GitHub 404` | token lacks Contents: Read on `codebam/nixos`, owner/repo/path/branch wrong — a nonexistent branch also 404s (`No commit found for the ref …`); this repo's default branch is `master` |
| `GitHub 401` | token invalid/expired/revoked |
| decrypt error mentioning the identity | phone recipient not in `.sops.yaml`, or `updatekeys` not run/committed/pushed |
| `MAC mismatch` | file changed after encryption, or not the sops-encrypted vault |
| Development build can't connect to Metro | Expected on LAN: the NixOS firewall blocks dev ports from `wlan0` by design. Connect over Tailscale — `EXPO_PACKAGER_HOSTNAME=<your-tailscale-ip> npx expo start --dev-client --port 8082`, then connect to the URL printed by Expo |
| Native Autofill is unavailable | Install and use a development or release build; stock Expo Go does not contain the app's native Autofill service |

## Repo layout

```
.github/workflows/ci.yml  CI: fixtures, unit tests and typecheck
android/            committed native Android project + AutofillService
src/lib/sops.ts       SOPS v3 decryptor (age unwrap, AES-GCM, MAC)
src/lib/age.ts        on-device age keygen + recipient derivation
src/lib/totp.ts       RFC 6238 TOTP + otpauth:// parsing (pass otp parity)
src/lib/utf8.ts       UTF-8 codec + guarded TextEncoder/TextDecoder fallback
src/lib/github.ts     contents-API vault fetch
src/lib/selftest.ts   bundled on-device key self-test (challenge file)
src/lib/storage.ts    secure-store secrets + ciphertext cache
src/state/AppContext.tsx  app state, lock, refresh
src/ui/               theme + component kit
src/app/              Expo Router screens: index (vault), setup, entry, settings
scripts/make-fixtures.sh  sops-CLI fixtures for tests
scripts/smoke-web.mjs     browser E2E
scripts/add-mobile-key.sh nixos repo onboarding (recipient + updatekeys)
test/fixtures/      generated by `npm run fixtures` (gitignored; not committed)
```

## Security notes

- Identity and PAT live in Keystore-backed secure storage; **Wipe everything** in
  Settings removes identity, token, settings and the cached ciphertext.
- The cached blob is ciphertext only; deleting the app removes it entirely.
- MAC verification happens before any entry is surfaced — tampered files fail closed.
- The PAT should be fine-grained to this one repo with Contents: Read; revoke it any
  time from GitHub (then update Settings).
- Plaintext values exist only in app memory (and the clipboard, which auto-clears).
