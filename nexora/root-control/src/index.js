import { Dialog, showDialog } from '@jupyterlab/apputils';
import { Widget } from '@lumino/widgets';

const PLUGIN_ID = '@umn/nexora-root-control:plugin';

function xsrfToken() {
  const match = document.cookie.match(/(?:^|;\\s*)_xsrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

function installStyles() {
  if (document.getElementById('umn-nexora-root-control-style')) return;
  const style = document.createElement('style');
  style.id = 'umn-nexora-root-control-style';
  style.textContent = `
    .umn-root-control { display:flex; align-items:center; padding:5px 12px; }
    .umn-root-button { display:inline-flex; align-items:center; gap:11px; min-height:46px;
      padding:7px 17px; border:1px solid #d97706; border-radius:12px;
      color:#fff; background:linear-gradient(135deg,#9a3412,#c2410c 55%,#ea580c);
      box-shadow:0 3px 12px #9a341244; font:800 13px/1.1 system-ui,sans-serif;
      letter-spacing:.045em; cursor:pointer; transition:transform .15s,filter .15s; }
    .umn-root-button:hover { filter:brightness(1.12); transform:translateY(-1px); }
    .umn-root-button:disabled { opacity:.58; cursor:wait; transform:none; }
    .umn-root-button svg { width:29px; height:29px; flex:none; }
    .umn-root-label { display:flex; flex-direction:column; gap:3px; text-align:left; }
    .umn-root-label small { font-size:9px; font-weight:650; letter-spacing:.13em; opacity:.82; }
    .umn-root-dialog { max-width:540px; line-height:1.55; }
    .umn-root-dialog strong { color:#b45309; }
  `;
  document.head.appendChild(style);
}

const plugin = {
  id: PLUGIN_ID,
  autoStart: true,
  activate: app => {
    installStyles();
    const widget = new Widget();
    widget.id = 'umn-nexora-root-control';
    widget.addClass('umn-root-control');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'umn-root-button';
    button.innerHTML = `
      <svg viewBox="0 0 48 48" role="img" aria-label="Root shield" fill="none">
        <path d="M24 3.8 41 10v12.2c0 10.1-6.7 17.4-17 22C13.7 39.6 7 32.3 7 22.2V10L24 3.8Z" fill="#fff" fill-opacity=".16" stroke="white" stroke-width="2.4"/>
        <path d="M17.5 22.5v-4a6.5 6.5 0 0 1 13 0v4" stroke="white" stroke-width="2.8" stroke-linecap="round"/>
        <rect x="14" y="21" width="20" height="15" rx="3.5" fill="white"/>
        <path d="M24 26v5" stroke="#9a3412" stroke-width="2.8" stroke-linecap="round"/>
        <circle cx="24" cy="26" r="1.7" fill="#9a3412"/>
      </svg>
      <span class="umn-root-label">RESTART AS ROOT<small>ISOLATED CONTAINER · UID 0</small></span>`;
    button.addEventListener('click', async () => {
      const result = await showDialog({
        title: 'Restart NEXORA as ROOT?',
        body: 'This will checkpoint your current workspace, stop the current container, and recreate your isolated NEXORA container with UID 0 (root). Root access is limited to this gVisor container: Linux capabilities remain dropped, privilege escalation stays disabled, and the host and other containers remain isolated. Use this only when necessary. Your /workspace files are restored after restart.',
        buttons: [
          Dialog.cancelButton({ label: 'Cancel' }),
          Dialog.okButton({ label: 'Continue', accept: true })
        ]
      });
      if (!result.button.accept) return;
      button.disabled = true;
      const label = button.querySelector('.umn-root-label');
      label.innerHTML = 'RESTARTING…<small>CHECKPOINTING WORKSPACE</small>';
      try {
        const token = xsrfToken();
        if (!token) throw new Error('Security token missing. Reload JupyterLab and try again.');
        const response = await fetch('/hub/nexora/api/root-restart', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-XSRFToken': token },
          body: '{}'
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.message || payload.detail || `Server returned HTTP ${response.status}`);
        label.innerHTML = 'ROOT MODE READY<small>OPENING JUPYTERLAB…</small>';
        window.location.assign(payload.redirect_url || '/hub/user-redirect/lab');
      } catch (error) {
        button.disabled = false;
        label.innerHTML = 'RESTART AS ROOT<small>ISOLATED CONTAINER · UID 0</small>';
        await showDialog({
          title: 'Root restart failed',
          body: String(error && error.message ? error.message : error),
          buttons: [Dialog.okButton({ label: 'Close' })]
        });
      }
    });
    widget.node.appendChild(button);
    app.shell.add(widget, 'top');
  }
};

export default plugin;
