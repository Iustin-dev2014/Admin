Deploy the latest main commit after the verified cache-progress route fix.
- Nextcloud route is now cacheProgress#latest so the generated class name matches CacheProgressController.php exactly on Linux.
- Deploy transactional WebDAV DELETE-to-Vault-trash behavior: move first, commit restore metadata second, restore the original path if the metadata transaction fails; post-delete cache-index cleanup, audit and Vault sync remain best-effort.
- Run the live browser-session upload, authenticated cache-progress polling, WebDAV DELETE and no-new-cache-key checks. These specific failures must fail the smoke gate, not be downgraded to warnings.
- Upload the auth-smoke logs in the Nextcloud diagnostics artifact.
- Preserve user files, trash, identities, mail, databases and all fresh cache namespaces. Reuse the saved llama.cpp, Qwen3, Gemma and MTX 3060 caches.
