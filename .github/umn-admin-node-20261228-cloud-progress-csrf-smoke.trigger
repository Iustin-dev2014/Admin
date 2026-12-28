Deploy the latest main revision after the live diagnostic findings:
- Cache-progress route casing is fixed (cacheProgress#latest -> CacheProgressController).
- The browser-session WebDAV smoke now sends Nextcloud's current requesttoken header on PUT and DELETE, matching the actual Files UI.
- Run the live browser login, authenticated cache-progress GET, cookie-authenticated WebDAV PUT, progress-job verification, WebDAV DELETE HTTP 204 and no-new-cache-key assertions.
- Treat progress and WebDAV upload/delete smoke failures as hard failures and upload auth-smoke.log in diagnostics.
- Preserve all user files, trash, identities, mail, databases and fresh caches; reuse the already-saved llama.cpp, Qwen3, Gemma and MTX caches.
