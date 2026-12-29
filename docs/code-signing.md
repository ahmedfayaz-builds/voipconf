# Windows code signing

VoIPconf's Windows executable (`voipconf-windows-x86_64.exe`) is signed in the
release workflow before it is attached to the GitHub Release. The download link
on <https://ahmedfayaz.com/apps/voipconf> points at
`releases/latest/download/...`, so a signed release is all the website needs.

## How it works

1. `release.yml` runs `cargo test` and builds `voipconf.exe` on `windows-latest`.
2. When signing is configured, it uploads the unsigned `.exe` as the
   `voipconf-windows-unsigned` artifact and submits that artifact to SignPath
   with `signpath/github-action-submit-signing-request`.
3. Tag builds (`v*`) use the `release-signing` policy, which waits for a
   manual approval in SignPath (up to 3 hours). Manual runs from the Actions
   tab use `test-signing`, which signs with SignPath's untrusted test
   certificate so the pipeline can be tried without a release.
4. SignPath signs and timestamps the file. The workflow copies it back and runs
   `scripts/verify-windows-signature.ps1`, which fails the job if the file is
   unsigned, has no timestamp, or (for releases) isn't trusted by Windows.
5. Only the final artifact (`voipconf-windows-latest`) goes into the release.

The tag must match the crate version (`v0.3.0` for `0.3.0`). The SignPath
artifact configuration checks that the `.exe` has `ProductName = VoIPconf` and
`ProductVersion = <version>`, which `build.rs` embeds.

If the SignPath secret and variable below are missing, the workflow skips
signing and releases an unsigned binary.

## One-time setup (SignPath Foundation, free for open source)

1. Apply at <https://signpath.org/apply> with this repository
   (`https://github.com/ahmedfayaz-builds/voipconf`).
2. Once approved, in SignPath:
   - create (or confirm) the project with slug `voipconf`, linked to this
     GitHub repository as a trusted build system;
   - add an artifact configuration with the contents of
     `.signpath/artifact-configuration.xml` (slug `initial`, or set
     `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG`);
   - create an API token for a CI user with submitter rights on the project.
3. In GitHub, Settings > Secrets and variables > Actions:
   - secret `SIGNPATH_API_TOKEN`
   - variable `SIGNPATH_ORGANIZATION_ID`
   - optional variables `SIGNPATH_PROJECT_SLUG` (default `voipconf`) and
     `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` (default `initial`)
4. Run the Release workflow by hand once (`workflow_dispatch`, test signing),
   then tag a release (e.g. `v0.3.1`).

## Signing on your own PC instead

With a certificate of your own (for example Certum's Open Source Code Signing
in the cloud, used through SimplySign Desktop), sign an existing release
locally:

```powershell
gh release download v0.3.0 -R ahmedfayaz-builds/voipconf -p "*.exe" -D dist
./scripts/sign-windows.ps1 -Thumbprint <thumbprint> -Files dist/*.exe
gh release upload v0.3.0 -R ahmedfayaz-builds/voipconf dist/*.exe --clobber
```

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org).

- Committers and reviewers: [Ahmed Fayaz](https://github.com/ahmedfayaz-builds)
- Approvers: [Ahmed Fayaz](https://github.com/ahmedfayaz-builds)

### Privacy policy

VoIPconf sends no analytics, crash reports, or telemetry. It communicates only
with local network interfaces and the LAN subnets or IP phone addresses you
explicitly target:

- local OS network inspection (`ipconfig` and `arp` on Windows, `ip` on
  Linux/macOS) to detect subnets and MAC OUIs;
- TCP port probes (`80` / `443`) and HTTP/HTTPS login, provisioning, and
  optional reboot requests to the phone IPs you scan or select.

Credentials and provisioning targets stay in memory only for the active session
and are never transmitted to any third party. Clicking the footer link opens
`https://ahmedfayaz.com` in your default browser.
