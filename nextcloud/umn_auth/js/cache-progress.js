(function () {
    'use strict';
    if (window.__umnCloudCacheProgressInstalled) return;
    if (!window.OC || !window.OC.currentUser) return;
    window.__umnCloudCacheProgressInstalled = true;

    const endpoint = OC.generateUrl('/apps/umn_auth/cache-progress/latest');
    let lastDoneJob = '';
    let activePoll = false;
    let pollRequested = false;
    let pollFailures = 0;
    let pollTimer = null;
    let dialog = null;

    function ensureDialog() {
        if (dialog) return dialog;
        const style = document.createElement('style');
        style.textContent = [
            '#umn-cache-progress{position:fixed;right:22px;bottom:22px;z-index:200000;width:min(460px,calc(100vw - 32px));padding:20px;border:1px solid #315273;border-radius:18px;background:#0b1930;color:#f3f8ff;box-shadow:0 18px 70px #000b;font:14px/1.45 system-ui,sans-serif}',
            '#umn-cache-progress[hidden]{display:none}',
            '#umn-cache-progress .umn-brand{color:#65dfd0;font-size:10px;font-weight:800;letter-spacing:1.6px;margin-bottom:8px}',
            '#umn-cache-progress .umn-title{font-size:18px;font-weight:800;margin:0 0 7px}',
            '#umn-cache-progress .umn-stage{color:#c3d3e6;margin:0 0 13px}',
            '#umn-cache-progress .umn-track{height:10px;border-radius:99px;background:#061020;border:1px solid #315273;overflow:hidden}',
            '#umn-cache-progress .umn-fill{height:100%;width:0;background:linear-gradient(90deg,#55e4d2,#6b8cff);transition:width .25s ease}',
            '#umn-cache-progress .umn-meta{display:flex;justify-content:space-between;margin:8px 0 12px;font-size:12px;font-weight:800}',
            '#umn-cache-progress .umn-key{display:block;max-height:68px;overflow:auto;overflow-wrap:anywhere;padding:9px;border-radius:8px;background:#061020;color:#8eece0;font:11px/1.4 ui-monospace,monospace}',
            '#umn-cache-progress .umn-error{color:#ffabb7;margin-top:10px}',
            '#umn-cache-progress .umn-close{margin-top:13px;border:1px solid #466789;border-radius:9px;background:#142b48;color:#fff;padding:7px 12px;cursor:pointer}'
        ].join('');
        document.head.appendChild(style);

        dialog = document.createElement('section');
        dialog.id = 'umn-cache-progress';
        dialog.hidden = true;
        dialog.setAttribute('role', 'status');
        dialog.setAttribute('aria-live', 'polite');
        dialog.innerHTML = [
            '<div class="umn-brand">UMN CLOUD · PRIVATE STORAGE</div>',
            '<h2 class="umn-title">Saving your file and building its cache</h2>',
            '<p class="umn-stage"></p>',
            '<div class="umn-track"><div class="umn-fill"></div></div>',
            '<div class="umn-meta"><span class="umn-percent">0%</span><span class="umn-count">Queued</span></div>',
            '<div class="umn-key">Generating unique cache key…</div>',
            '<p class="umn-error" hidden></p>',
            '<button type="button" class="umn-close" hidden>Close</button>'
        ].join('');
        document.body.appendChild(dialog);
        dialog.querySelector('.umn-close').addEventListener('click', () => { dialog.hidden = true; });
        return dialog;
    }

    function rateLabel(bytesPerSecond) {
        const rate = Math.max(0, Number(bytesPerSecond) || 0);
        if (rate >= 1048576) return (rate / 1048576).toFixed(2) + ' MB/s';
        if (rate >= 1024) return (rate / 1024).toFixed(1) + ' KB/s';
        return Math.round(rate) + ' B/s';
    }

    function renderTransfer(loaded, total, bytesPerSecond, url) {
        const node = ensureDialog();
        const percent = total > 0 ? Math.max(1, Math.min(25, Math.round(loaded / total * 25))) : 1;
        node.hidden = false;
        node.querySelector('.umn-title').textContent = 'Saving to UMN Cloud';
        node.querySelector('.umn-stage').textContent =
            'Network transfer: ' + (loaded / 1048576).toFixed(2) + ' MB / ' +
            (total / 1048576).toFixed(2) + ' MB · ' + rateLabel(bytesPerSecond);
        node.querySelector('.umn-fill').style.width = percent + '%';
        node.querySelector('.umn-percent').textContent = rateLabel(bytesPerSecond);
        node.querySelector('.umn-count').textContent = total > 0 ? Math.round(loaded / total * 100) + '% of this transfer' : 'Transfer in progress';
        node.querySelector('.umn-key').textContent =
            'Network transfer is measured separately from server-side encryption, Vault synchronization and GitHub cache creation.\n' +
            String(url || '').slice(-180);
        node.querySelector('.umn-error').hidden = true;
        node.querySelector('.umn-close').hidden = true;
    }

    function render(job) {
        const node = ensureDialog();
        const percent = Math.max(0, Math.min(100, Number(job.percent || 0)));
        node.hidden = false;
        node.querySelector('.umn-stage').textContent = job.stage || 'Creating a unique cache key…';
        node.querySelector('.umn-fill').style.width = percent + '%';
        node.querySelector('.umn-percent').textContent = percent + '%';
        node.querySelector('.umn-count').textContent =
            job.completed !== undefined ? (job.completed + '/' + (job.total || '?') + ' objects') : 'Working';
        if (job.key) node.querySelector('.umn-key').textContent = job.key;
        const error = node.querySelector('.umn-error');
        const close = node.querySelector('.umn-close');
        if (job.status === 'failed') {
            pollRequested = false;
            error.textContent = job.error || 'Cache snapshot failed. Admin will retry on its next checkpoint.';
            error.hidden = false;
            close.hidden = false;
            return;
        }
        error.hidden = true;
        close.hidden = true;
        if (job.status === 'complete') {
            pollRequested = false;
            node.querySelector('.umn-stage').textContent = 'Unique cache keys saved and metadata index committed.';
            node.querySelector('.umn-fill').style.width = '100%';
            node.querySelector('.umn-percent').textContent = '100%';
            node.querySelector('.umn-count').textContent =
                (job.files || 0) + ' files · ' + (job.folders || 0) + ' folders';
            lastDoneJob = job.job_id || lastDoneJob;
            window.setTimeout(() => { if (node) node.hidden = true; }, 2200);
        }
    }

    function retryPoll(message) {
        if (!pollRequested) return;
        pollFailures += 1;
        const node = ensureDialog();
        node.hidden = false;
        node.querySelector('.umn-stage').textContent =
            'Change saved. ' + message + ' Retrying automatically…';
        node.querySelector('.umn-count').textContent = 'Server confirmation';
        if (pollFailures >= 4) {
            const error = node.querySelector('.umn-error');
            error.textContent = 'The file has been saved on the server; live cache progress is temporarily unavailable. Admin-Vault synchronization continues independently and retries at the next checkpoint.';
            error.hidden = false;
            node.querySelector('.umn-close').hidden = false;
        }
        pollTimer = window.setTimeout(poll, Math.min(5000, 750 + pollFailures * 500));
    }

    async function poll() {
        if (activePoll || !pollRequested) return;
        activePoll = true;
        try {
            const response = await fetch(endpoint, {
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { 'Accept': 'application/json' }
            });
            if (!response.ok) {
                retryPoll('The progress service returned HTTP ' + response.status + '.');
                return;
            }
            const data = await response.json();
            const job = data.job || {};
            if (!job.status || job.status === 'idle') {
                retryPoll('Waiting for Admin to register the file snapshot.');
                return;
            }
            pollFailures = 0;
            const id = job.job_id || '';
            if (job.status === 'complete' && id && id === lastDoneJob) {
                pollRequested = false;
                return;
            }
            render(job);
            if (job.status === 'queued' || job.status === 'running') {
                pollTimer = window.setTimeout(poll, 750);
            } else if (job.status === 'complete' || job.status === 'failed') {
                pollRequested = false;
            }
        } catch (error) {
            retryPoll('The progress service cannot be reached.');
        } finally {
            activePoll = false;
        }
    }

    function triggerPoll() {
        pollRequested = true;
        pollFailures = 0;
        if (pollTimer) window.clearTimeout(pollTimer);
        pollTimer = window.setTimeout(poll, 250);
    }

    function isCloudMutation(method, url) {
        // DELETE is a Vault-trash operation, not a cache snapshot operation.
        return ['PUT', 'MKCOL', 'MOVE', 'COPY'].includes(method)
            && /\/remote\.php\/(?:dav|webdav)\//i.test(url);
    }

    const originalOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
        this.__umnCloudMethod = String(method || 'GET').toUpperCase();
        this.__umnCloudUrl = String(url || '');
        return originalOpen.apply(this, arguments);
    };
    const originalSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function () {
        const method = this.__umnCloudMethod || 'GET';
        const url = this.__umnCloudUrl || '';
        if (isCloudMutation(method, url)) {
            if (method === 'PUT' && this.upload) {
                const started = performance.now();
                let lastAt = started;
                let lastLoaded = 0;
                this.upload.addEventListener('progress', event => {
                    if (!event.lengthComputable) return;
                    const current = performance.now();
                    const elapsed = Math.max(0.001, (current - lastAt) / 1000);
                    const speed = Math.max(0, event.loaded - lastLoaded) / elapsed;
                    lastAt = current;
                    lastLoaded = event.loaded;
                    renderTransfer(event.loaded, event.total, speed, url);
                });
                this.upload.addEventListener('load', () => {
                    const node = ensureDialog();
                    node.querySelector('.umn-stage').textContent =
                        'Network transfer complete. Waiting for Nextcloud to confirm the file commit and Admin-Vault sync queue…';
                    node.querySelector('.umn-fill').style.width = '28%';
                    node.querySelector('.umn-percent').textContent = '28%';
                    node.querySelector('.umn-count').textContent = 'Server processing';
                }, { once: true });
            }
            this.addEventListener('load', () => {
                if (this.status >= 200 && this.status < 300) {
                    triggerPoll();
                    return;
                }
                // Do not leave the custom panel frozen at 28% when Nextcloud
                // rejects the final DAV PUT/MOVE (for example with HTTP 403).
                render({
                    status: 'failed',
                    error: 'Nextcloud rejected the file operation (HTTP ' + this.status + '). The upload was not confirmed; check the server-side access policy and retry.'
                });
            }, { once: true });
            this.addEventListener('error', () => render({
                status: 'failed',
                error: 'The connection ended before Nextcloud confirmed the file operation.'
            }), { once: true });
            this.addEventListener('abort', () => render({
                status: 'failed',
                error: 'The upload was cancelled before Nextcloud confirmed the file operation.'
            }), { once: true });
        }
        return originalSend.apply(this, arguments);
    };

    const originalFetch = window.fetch;
    window.fetch = function (input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        const method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
        const result = originalFetch.apply(this, arguments);
        if (!isCloudMutation(method, String(url))) return result;
        return result.then(response => {
            if (response.ok) triggerPoll();
            return response;
        });
    };

    // Mark an already-completed previous job as seen; only new file mutations
    // should open the progress panel.
    fetch(endpoint, { credentials: 'same-origin', cache: 'no-store' })
        .then(response => response.ok ? response.json() : null)
        .then(data => {
            const job = data && data.job;
            if (job && job.status === 'complete') lastDoneJob = job.job_id || '';
            else if (job && (job.status === 'queued' || job.status === 'running')) {
                pollRequested = true;
                render(job);
                pollTimer = window.setTimeout(poll, 750);
            }
        })
        .catch(() => {});
})();
