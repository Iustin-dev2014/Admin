import { Dialog, showDialog } from '@jupyterlab/apputils';
import { Widget } from '@lumino/widgets';

const PLUGIN_ID = '@umn/nexora-root-control:plugin';
const ENDPOINT = '/hub/nexora/api/root-restart';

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
      letter-spacing:.045em; cursor:pointer; transition:transform .15s,filter .15s,background .2s; }
    .umn-root-button:hover { filter:brightness(1.12); transform:translateY(-1px); }
    .umn-root-button:disabled { opacity:.58; cursor:wait; transform:none; }
    .umn-root-button.umn-root-active { border-color:#16a34a;
      background:linear-gradient(135deg,#166534,#15803d 55%,#22c55e);
      box-shadow:0 3px 14px #16a34a55; }
    .umn-root-button svg { width:29px; height:29px; flex:none; }
    .umn-root-label { display:flex; flex-direction:column; gap:3px; text-align:left; }
    .umn-root-label small { font-size:9px; font-weight:650; letter-spacing:.13em; opacity:.86; }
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
      <span class="umn-root-label">RUN AS ROOT<small>ISOLATED CONTAINER · UID 0</small></span>`;
    const label = button.querySelector('.umn-root-label');
    let rootMode = false;
    let busy = false;

    const paint = () => {
      button.classList.toggle('umn-root-active', rootMode);
      label.innerHTML = rootMode
        ? 'ROOT MODE ACTIVE<small>CLICK TO RETURN TO NORMAL USER</small>'
        : 'RUN AS ROOT<small>ISOLATED CONTAINER · UID 0</small>';
      button.setAttribute('aria-pressed', String(rootMode));
      button.title = rootMode ? 'Disable ROOT and restart as normal user' : 'Restart this container as ROOT';
    };

    const getXsrfAndState = async () => {
      const response = await fetch(ENDPOINT, { method: 'GET', credentials: 'same-origin', cache: 'no-store' });
      if (!response.ok) throw new Error(`Could not obtain Hub security token (HTTP ${response.status}).`);
      const markup = await response.text();
      const doc = new DOMParser().parseFromString(markup, 'text/html');
      const token = doc.querySelector('input[name="_xsrf"]')?.value;
      const state = doc.querySelector('[data-root-mode]')?.getAttribute('data-root-mode');
      if (!token || state === null) throw new Error('Hub security token or ROOT state is missing. Reload JupyterLab.');
      return { token, rootMode: state === 'true' };
    };

    const setMode = async targetMode => {
      const result = await showDialog({
        title: targetMode ? 'Restart NEXORA as ROOT?' : 'Return to normal user mode?',
        body: targetMode
          ? 'Your workspace will be checkpointed and this container restarted with UID 0. ROOT runs directly inside this gVisor container; nested systemd is intentionally disabled because gVisor does not provide writable cgroups. The poweroff, shutdown and halt commands request JupyterHub to checkpoint the workspace and stop only this container. The physical runner and other containers remain isolated. Changes outside /workspace are temporary.'
          : 'Your workspace will be checkpointed and this container restarted as the normal unprivileged user (UID 1000). Container-local ROOT privileges and CAP_SYS_BOOT will be removed.',
        buttons: [
          Dialog.cancelButton({ label: 'Cancel' }),
          Dialog.okButton({ label: targetMode ? 'Enable ROOT' : 'Disable ROOT', accept: true })
        ]
      });
      if (!result.button.accept || busy) return;
      busy = true;
      button.disabled = true;
      label.innerHTML = 'RESTARTING…<small>CHECKPOINTING WORKSPACE</small>';
      try {
        const { token } = await getXsrfAndState();
        const response = await fetch(ENDPOINT, {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
          body: new URLSearchParams({ _xsrf: token, root_mode: String(targetMode) }).toString()
        });
        const raw = await response.text();
        let payload = {};
        try { payload = JSON.parse(raw); } catch { payload = { message: raw.replace(/<[^>]*>/g, ' ').trim().slice(0, 500) }; }
        if (!response.ok) throw new Error(payload.message || payload.detail || `Server returned HTTP ${response.status}`);
        window.location.assign(payload.redirect_url || '/hub/user-redirect/lab');
      } catch (error) {
        busy = false;
        button.disabled = false;
        paint();
        await showDialog({
          title: 'Container mode change failed',
          body: String(error && error.message ? error.message : error),
          buttons: [Dialog.okButton({ label: 'Close' })]
        });
      }
    };

    button.addEventListener('click', () => setMode(!rootMode));
    widget.node.appendChild(button);
    app.shell.add(widget, 'top');
    button.disabled = true;
    label.innerHTML = 'CHECKING MODE…<small>READING CONTAINER STATE</small>';
    getXsrfAndState().then(state => {
      rootMode = state.rootMode;
      paint();
      button.disabled = false;
    }).catch(async error => {
      label.innerHTML = 'ROOT CONTROL UNAVAILABLE<small>RELOAD AFTER SIGN-IN</small>';
      await showDialog({ title: 'Could not read container mode', body: String(error.message || error), buttons: [Dialog.okButton({ label: 'Close' })] });
    });
  }
};

export default plugin;
