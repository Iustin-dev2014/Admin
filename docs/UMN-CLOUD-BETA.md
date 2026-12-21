# UMN Cloud Beta

UMN Cloud is served by the Admin API and uses the private UMN network only.

## Entry points

- File manager: `https://cloud.umn.internal`
- Account registration: `https://signup.api.umn.internal/cloud/sign-up`
- DASHBIRD: **Cloud Manager**

The HTTP endpoints redirect to HTTPS. Both Cloud hostnames are included in the UMN private DNS records and the Admin TLS certificate.

## Account lifecycle

1. A visitor opens `cloud.umn.internal` and chooses Sign in or Sign up.
2. Sign up is hosted separately on `signup.api.umn.internal/cloud/sign-up`.
3. Registration requires a username, a UMN Mail address (`@mail.umn.internal`) and a password of at least 12 characters.
4. UMN Mail sends a six-digit, single-use verification code. It expires after 10 minutes and allows up to five attempts.
5. The user must accept the displayed UMN Cloud Beta agreement before the account is created.
6. The user is redirected to Cloud and signed in.

Cloud login uses a separate signed, HTTP-only, Secure, SameSite=Lax cookie with a 30-day lifetime. Its signing key is derived from the stable UMN GitHub App private key, so a normal Admin workflow restart does not sign users out. Suspending an account increments its session version and invalidates existing Cloud sessions.

Passwords use PBKDF2-HMAC-SHA256 with a per-account random salt. Signup and login attempts are rate-limited. Verification codes are stored as keyed digests, not plaintext.

## Private file storage

- All users' files live in one private repository: `Iustin-dev2014/Admin-Vault`.
- The dedicated branch is `cloud-files`; each account is isolated under `users/<user-id>/`.
- File contents are encrypted with AES-256-GCM before being committed to Admin-Vault. Downloads and shared links are decrypted only by the UMN Cloud service.
- Folder names and file metadata are not encrypted; repository access remains restricted to authorized maintainers and the UMN GitHub App.
- File mutations trigger Vault synchronization. A periodic synchronization also runs every 60 seconds.
- Empty folders are represented by a hidden UMN marker so they survive Git synchronization.
- The account database is included in the signed, encrypted UMN Mail/Admin-Vault backup snapshot and is restored before the API starts.

**Key continuity:** file encryption and Cloud session signing depend on the UMN GitHub App private key. Do not rotate that key without a planned migration that decrypts and re-encrypts stored files and preserves active sessions as intended.

## Beta limits and recovery

- Maximum plaintext upload: 50 MiB per file.
- Default account quota: 100 MiB.
- Shared repository safety ceiling: 900 MiB total current file data and 900 MiB total allocated user quota.
- Admin can adjust quotas within the shared ceiling.
- Delete moves an item to the account recycle bin. Users and Admin can restore it.
- Git history provides up to 25 visible versions per file in the Cloud UI. Restoring a version creates a new Vault commit.
- Git history can retain earlier encrypted copies after a file is moved to the recycle bin or replaced. This beta does not promise secure erasure from historical Git objects.
- Share links can expire after 1, 7 or 30 days, or be created without an expiry. Users can revoke their links; Admin can revoke any link or disable sharing for an account.
- The file tree is capped for beta safety. GitHub repository size and API limits still apply.

## DASHBIRD Cloud Manager

The Cloud Manager tab displays account inventory, email addresses, account status, per-user usage and quota, global file metadata, share links, recycle-bin items, recent activity and Vault sync status. Admin can change quotas, suspend/reactivate accounts, enable/disable sharing, revoke links, move files to recycle bin and restore them.

## Verification

The Cloud CI workflow compiles the Cloud and backup modules and runs offline tests for:

- signup, six-digit verification and agreement acceptance;
- persistent login across Admin session-secret rotation;
- encrypted upload and plaintext download;
- user path isolation and host isolation;
- DASHBIRD file inventory and sharing permissions;
- HTTPS-only redirects;
- safe checkout of an existing Admin-Vault cloud-files branch.

Live startup additionally checks private DNS, TLS routing, the Cloud landing page, the signup page and Admin-Vault restore.
