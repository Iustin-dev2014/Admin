Deploy the new UMN Shared Identity architecture on Admin main:
- restore the signed UMN Cloud SQLite accounts database into database/umn-cloud/umn-cloud.sqlite3;
- keep signup.api, UMN Cloud WebDAV and Nextcloud on that exact same live accounts database;
- enable the Nextcloud umn_auth backend so Nextcloud accepts both UMN email and username and validates the existing PBKDF2 hash directly;
- route Nextcloud password changes back into that same accounts database;
- keep /UMN Cloud as a global WebDAV mount of the existing UMN Cloud file tree, with login-credentials authentication;
- run successful-only smoke tests for email login, username login, Nextcloud DAV, UMN Cloud DAV and password rotation;
- remove local Nextcloud account provisioning and keep all OIDC login apps/configuration disabled;
- preserve existing Nextcloud data and all UMN Cloud files; do not delete user records or file data;
- do not start, stop, or modify Minecraft Hosting.
