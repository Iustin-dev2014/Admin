UMN SSO full repair: OIDC login button, cloud-scoped bearer tokens, token-refreshing WebDAV mount, per-user account isolation and end-to-end startup verification.
Additional verified fix: Nextcloud DAV local-address policy explicitly permits only the trusted loopback UMN WebDAV target.
Full token lifecycle repair: rotating 30-day refresh tokens, refresh replay protection, logout revocation, session-version binding, and token-refreshing per-user WebDAV.
Deployment health policy: Nextcloud/Filestash failures now fail the workflow honestly while independent Admin services and the Admin keep-alive loop continue.
Fix: authorization-code token exchange now inserts all eight OIDC refresh-token columns with matching SQL placeholders and values.
Fix: import the UMN OIDC module in the WebDAV bearer validator used by the SSO storage bridge.
Diagnostics: upload Nextcloud install output and full frontend/service logs as a private GitHub Actions artifact for immediate inspection.
Use the official Nextcloud Releases user_oidc 8.13.0 archive with SHA-256 verification; lint its real lib/AppInfo/Application.php bootstrap class.
Cleanup: remove every exact /UMN Cloud mount only when authentication_type is password::sessioncredentials; retain all remote file data and reject any different backend.
Internal HTTPS: UMN Identity is served on the Admin private HTTPS listener at port 8443; issuer, discovery, authorization and token endpoints now use the same explicit port.
OIDC canonical routing: https://api.umn.internal:8443/nextcloud/openid/{.well-known/openid-configuration,authorize,token,userinfo,jwks,logout}; Nextcloud container gets explicit private API host resolution.
