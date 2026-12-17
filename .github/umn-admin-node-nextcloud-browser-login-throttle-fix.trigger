Deploy and verify the final UMN Shared Identity architecture on Admin main:
1. Restore the signed UMN Cloud accounts database at database/umn-cloud/umn-cloud.sqlite3; migrate any legacy SQLite path with its WAL sidecars without overwriting either copy.
2. Remove the obsolete encrypted duplicate password column from pending_signups; signup stores only the salted PBKDF2 hash in the one shared accounts table.
3. Nextcloud's umn_auth backend must read that exact live SQLite database and accept both UMN email and username.
4. Nextcloud password changes must update the same accounts row; verify with occ user:resetpassword and successful logins to both Nextcloud and UMN WebDAV.
5. Preserve /UMN Cloud as a global WebDAV mount of the existing UMN Cloud file tree; verify the same user's Nextcloud DAV and UMN Cloud DAV return HTTP 207.
6. Neutralize obsolete local Nextcloud password hashes for UMN-managed identities only; preserve all Nextcloud user rows, group membership, metadata and files.
7. Keep OIDC apps/configuration disabled and remove local account provisioning/password synchronization. Keep brute-force protection enabled and use successful-only smoke logins.
8. Preserve all existing UMN Cloud and Nextcloud data. Do not start, stop, or modify Minecraft Hosting.
