import { Dialog, showDialog } from '@jupyterlab/apputils';
import { Widget } from '@lumino/widgets';
import { IMainMenu } from '@jupyterlab/mainmenu';

const PLUGIN_ID = '@umn/nexora-root-control:plugin';
const ENDPOINT = '/hub/nexora/api/root-restart';

function installStyles() {
  if (document.getElementById('umn-nexora-root-control-style')) return;
  const style = document.createElement('style');
  style.id = 'umn-nexora-root-control-style';
  style.textContent = `
    .umn-root-control { display:flex; align-items:center; padding:0 4px; }
    .umn-root-button { display:inline-flex; align-items:center; gap:8px; min-height:32px;
      padding:4px 10px; border:1px solid var(--jp-border-color1);
      border-radius:var(--jp-border-radius); color:var(--jp-ui-font-color1);
      background:var(--jp-layout-color1); box-shadow:none;
      font:var(--jp-ui-font-size1) var(--jp-ui-font-family); cursor:pointer;
      transition:background .12s,border-color .12s; }
    .umn-root-button:hover { background:var(--jp-layout-color2); border-color:var(--jp-brand-color1); }
    .umn-root-button:disabled { opacity:.58; cursor:wait; }
    .umn-root-button.umn-root-active { border-color:var(--jp-success-color1);
      background:var(--jp-success-color1); color:white; }
    .umn-root-button svg { width:21px; height:21px; flex:none; }
    .umn-root-label { display:flex; flex-direction:column; gap:2px; text-align:left; }
    .umn-root-label small { font-size:var(--jp-ui-font-size0); font-weight:600; opacity:.8; }
    .umn-restore-warning { display:flex; align-items:flex-start; gap:12px; width:100%; box-sizing:border-box;
      padding:14px 18px; border:2px solid #b45309; border-radius:8px;
      background:#fff7ed; color:#7c2d12; font:600 var(--jp-ui-font-size1) var(--jp-ui-font-family);
      white-space:pre-wrap; line-height:1.5; box-shadow:0 3px 14px rgba(0,0,0,.16); }
    .umn-restore-warning strong { display:block; font-size:1.12em; margin-bottom:5px; }
    .umn-restore-warning button { margin-left:auto; flex:none; border:1px solid #9a3412; border-radius:5px;
      padding:5px 10px; background:#fff; color:#7c2d12; cursor:pointer; font:inherit; }
    .umn-restore-warning-widget { width:100%; padding:8px 12px; box-sizing:border-box; }
  `;
  document.head.appendChild(style);
}

const plugin = {
  id: PLUGIN_ID,
  autoStart: true,
  requires: [IMainMenu],
  activate: (app, mainMenu) => {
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

    // A failed workspace restore must never be silent: show a prominent,
    // dismissible warning from the marker written by the Hub during spawn.
    const restoreWarningWidget = new Widget();
    restoreWarningWidget.id = 'umn-nexora-restore-warning';
    restoreWarningWidget.addClass('umn-restore-warning-widget');
    restoreWarningWidget.node.hidden = true;
    const showRestoreWarning = async () => {
      try {
        const model = await app.serviceManager.contents.get('NEXORA_WORKSPACE_RESTORE_WARNING.txt');
        const message = typeof model.content === 'string' ? model.content.trim() : '';
        if (!message) return;
        const banner = document.createElement('section');
        banner.className = 'umn-restore-warning';
        banner.setAttribute('role', 'alert');
        banner.setAttribute('aria-live', 'assertive');
        const copy = document.createElement('div');
        const heading = document.createElement('strong');
        heading.textContent = '⚠️ AVERTISMENT IMPORTANT — WORKSPACE NERESTAURAT';
        const detail = document.createElement('div');
        detail.textContent = message;
        copy.append(heading, detail);
        const dismiss = document.createElement('button');
        dismiss.type = 'button';
        dismiss.textContent = 'Am înțeles';
        dismiss.addEventListener('click', () => { restoreWarningWidget.node.hidden = true; });
        banner.append(copy, dismiss);
        restoreWarningWidget.node.replaceChildren(banner);
        restoreWarningWidget.node.hidden = false;
      } catch (error) {
        console.warn('NEXORA restore warning marker could not be read:', error);
      }
    };
    app.shell.add(restoreWarningWidget, 'top');
    void showRestoreWarning();

    // Session clock: starts at five minutes; each click adds exactly five; each click adds exactly five,
    // with the server enforcing the hard thirty-minute ceiling.
    const timerWidget = new Widget();
    timerWidget.id = 'umn-nexora-session-clock';
    timerWidget.addClass('umn-root-control');
    const timerBox = document.createElement('div');
    timerBox.className = 'jp-Toolbar-item';
    timerBox.style.cssText = 'display:flex;align-items:center;gap:6px;padding:0 4px;color:var(--jp-ui-font-color1);font:var(--jp-ui-font-size1) var(--jp-ui-font-family)';
    const timerText = document.createElement('span');
    timerText.textContent = 'SESSION 05:00';
    timerText.style.cssText = 'font-variant-numeric:tabular-nums;min-width:76px;color:var(--jp-ui-font-color1)';
    const extendButton = document.createElement('button');
    extendButton.type = 'button'; extendButton.textContent = '+5 min';
    extendButton.className = 'jp-Button jp-mod-styled';
    extendButton.title = 'Extend session by five minutes';
    timerBox.append(timerText, extendButton); timerWidget.node.appendChild(timerBox);
    app.shell.add(timerWidget, 'top');

    const CONTROL = '/hub/nexora/api/control';
    const JOBS = '/hub/nexora/api/jobs';
    let controlState = null;
    let activePanel = null;
    let refreshBusy = false;
    const getXsrf = async () => {
      const r = await fetch(ENDPOINT, {credentials:'same-origin',cache:'no-store'});
      if (!r.ok) throw new Error('Hub security token unavailable (HTTP '+r.status+').');
      const d = new DOMParser().parseFromString(await r.text(),'text/html');
      const token = d.querySelector('input[name="_xsrf"]')?.value;
      if (!token) throw new Error('NEXORA security token missing; reload JupyterLab.');
      return token;
    };
    // Read each response once and validate status plus media shape. A login
    // redirect or proxy HTML page must not surface as an opaque JSON SyntaxError.
    const parseJsonResponse = async (response, context) => {
      const raw = await response.text();
      let data = null;
      try { data = JSON.parse(raw); } catch {}
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        const type = response.headers.get('content-type') || 'unknown content type';
        const preview = raw.replace(/<script[\s\S]*?<\/script>/gi, ' ')
          .replace(/<style[\s\S]*?<\/style>/gi, ' ')
          .replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 360);
        throw new Error(context + ': expected JSON, received ' + type +
          ' (HTTP ' + response.status + '). ' + (preview || 'Empty response.'));
      }
      if (!response.ok) {
        throw new Error(data.error || data.message || data.detail ||
          (context + ' failed (HTTP ' + response.status + ').'));
      }
      return data;
    };
    const postControl = async payload => {
      const token = await getXsrf();
      const r = await fetch(CONTROL,{method:'POST',credentials:'same-origin',
        headers:{'Content-Type':'application/json','X-XSRFToken':token},
        body:JSON.stringify(payload)});
      return parseJsonResponse(r,'NEXORA control API');
    };
    const INTERNET_COMMAND = 'umn-nexora:toggle-internet';
    app.commands.addCommand(INTERNET_COMMAND, {
      label: () => controlState?.stats?.internet_enabled === false ? 'Enable Internet' : 'Disable Internet',
      isEnabled: () => Boolean(controlState?.stats?.active),
      execute: async () => {
        if (!controlState?.stats?.active) {
          await showDialog({title:'NEXORA session inactive',body:'Start your notebook before changing internet access.',buttons:[Dialog.okButton({label:'Close'})]});
          return;
        }
        const enabled = controlState.stats.internet_enabled === false;
        try {
          const result = await postControl({action:'internet',enabled});
          if (controlState?.stats) controlState.stats.internet_enabled = result.internet_enabled;
          await refreshControl();
          await showDialog({
            title: enabled ? 'Internet enabled' : 'Internet disabled',
            body: enabled
              ? 'Outbound internet access is now allowed through the UMN proxy. The policy was changed at the runner firewall, not just in environment variables.'
              : 'Outbound internet access is blocked at the runner firewall. Private NEXORA Hub connectivity remains available.',
            buttons:[Dialog.okButton({label:'OK'})]
          });
        } catch (error) {
          await showDialog({title:'Could not change internet access',body:String(error.message||error),buttons:[Dialog.okButton({label:'Close'})]});
        }
      }
    });
    mainMenu.settingsMenu.addGroup([{command:INTERNET_COMMAND}], 50);

    const ACCELERATOR_API = '/hub/nexora/api/accelerator';
    const ACCELERATOR_COMMAND = 'umn-nexora:accelerator-settings';
    app.commands.addCommand(ACCELERATOR_COMMAND, {
      label: 'Accelerator · CPU / UMN VGPU',
      execute: async () => {
        const panel = new Widget();
        panel.addClass('nx-acc-root');
        panel.node.style.cssText = 'width:min(960px,92vw);max-width:92vw;max-height:78vh;overflow:auto;padding:22px;box-sizing:border-box;color:var(--jp-ui-font-color1);font:14px/1.5 var(--jp-ui-font-family)';
        panel.node.innerHTML = `
          <style>
            .nx-acc-root h2{font-size:21px;margin:2px 0 8px;line-height:1.3}
            .nx-acc-root .nx-acc-intro{font-size:14px;line-height:1.6;opacity:.78;margin:0 0 18px}
            .nx-acc-root .nx-acc-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
            .nx-acc-root .nx-acc-card{min-width:0;border:1px solid var(--jp-border-color2);border-radius:12px;padding:18px;background:var(--jp-layout-color1);box-sizing:border-box}
            .nx-acc-root .nx-acc-card.nx-acc-wide{grid-column:1/-1}
            .nx-acc-root .nx-acc-card h3{font-size:16px;margin:0 0 7px}
            .nx-acc-root .nx-acc-muted{opacity:.76;font-size:13px;line-height:1.55}
            .nx-acc-root .nx-acc-row{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:13px 0}
            .nx-acc-root .nx-acc-field{flex:1 1 220px;min-width:0;min-height:42px;padding:9px 12px;border:1px solid var(--jp-border-color1);border-radius:8px;background:var(--jp-input-background);color:var(--jp-ui-font-color1);font:14px var(--jp-ui-font-family);box-sizing:border-box}
            .nx-acc-root .nx-acc-button{display:inline-flex;justify-content:center;align-items:center;min-height:44px;padding:10px 18px;border:1px solid var(--jp-border-color1);border-radius:8px;background:var(--jp-layout-color2);color:var(--jp-ui-font-color1);font:600 14px var(--jp-ui-font-family);cursor:pointer;white-space:normal}
            .nx-acc-root .nx-acc-button:hover:not(:disabled){border-color:var(--jp-brand-color1);background:var(--jp-layout-color3)}
            .nx-acc-root .nx-acc-button:disabled{opacity:.48;cursor:wait}
            .nx-acc-root .nx-acc-primary{background:var(--jp-brand-color1);border-color:var(--jp-brand-color1);color:white}
            .nx-acc-root .nx-acc-good{color:var(--jp-success-color1)}
            .nx-acc-root .nx-acc-bad{color:var(--jp-error-color1)}
            .nx-acc-root .nx-acc-link{display:inline-flex;align-items:center;min-height:42px;color:var(--jp-brand-color1);font-weight:600}
            .nx-acc-root .nx-acc-script{width:100%;min-height:150px;box-sizing:border-box;font:12px/1.45 monospace;white-space:pre;resize:vertical}
            .nx-acc-root #nx-acc-status{padding:12px 14px;border-radius:8px;background:var(--jp-layout-color2);margin:16px 0 0;min-height:24px}
            @media(max-width:680px){.nx-acc-root{padding:12px!important}.nx-acc-root .nx-acc-grid{grid-template-columns:minmax(0,1fr)}.nx-acc-root .nx-acc-card.nx-acc-wide{grid-column:auto}.nx-acc-root .nx-acc-row{align-items:stretch;flex-direction:column}.nx-acc-root .nx-acc-field,.nx-acc-root .nx-acc-button{width:100%;flex-basis:auto}.nx-acc-root .nx-acc-link{justify-content:center}}
          </style>
          <h2>UMN NEXORA · Accelerator</h2>
          <p class="nx-acc-intro">Alege resursa pentru notebook. CPU este modul implicit și nu instalează driverul VGPU. Driverul VGPU se instalează numai când selectezi explicit o instanță VGPU.</p>
          <div class="nx-acc-grid">
            <section class="nx-acc-card">
              <h3>CPU · Standard</h3>
              <p class="nx-acc-muted">Modul simplu NEXORA. Fără instalarea bibliotecii VGPU.</p>
              <button id="nx-acc-cpu" class="nx-acc-button nx-acc-primary" style="width:100%">Use CPU</button>
            </section>
            <section class="nx-acc-card">
              <h3>VGPU · AI / Graphics</h3>
              <p id="nx-acc-driver" class="nx-acc-muted">Verific disponibilitatea pachetului…</p>
              <p id="nx-acc-account" class="nx-acc-muted"></p>
              <a id="nx-acc-portal" class="nx-acc-link" target="_blank" rel="noopener noreferrer">Open VGPU portal ↗</a>
            </section>
            <section class="nx-acc-card nx-acc-wide">
              <h3>Configurează instanța VGPU</h3>
              <div class="nx-acc-row">
                <select id="nx-acc-instance" class="nx-acc-field" aria-label="VGPU instance"><option value="">Selectează instanța VGPU</option></select>
                <select id="nx-acc-profile" class="nx-acc-field" aria-label="VGPU profile">
                  <option value="balanced">Balanced</option><option value="compute">Compute</option>
                  <option value="ai">AI</option><option value="graphics">Graphics</option><option value="mixed">Mixed</option>
                </select>
                <button id="nx-acc-select" class="nx-acc-button nx-acc-primary">Activate VGPU</button>
              </div>
              <div class="nx-acc-row">
                <select id="nx-acc-model" class="nx-acc-field" aria-label="VGPU model for new instance">
                  <option value="mtx2080">vGPU MTX 2080 · Compute Extreme · FREE</option>
                  <option value="mtx3060">vGPU MTX 3060 · Compute + Image + Video · FREE</option>
                </select>
              </div>
              <p class="nx-acc-muted">Ambele modele sunt virtuale, rulează exclusiv pe CPU și sunt gratuite. MTX 3060 adaugă generare de imagini și videoclipuri.</p>
              <div class="nx-acc-row">
                <input id="nx-acc-label" class="nx-acc-field" maxlength="48" value="NEXORA VGPU instance" aria-label="Instance name">
                <button id="nx-acc-create" class="nx-acc-button">Create instance</button>
                <button id="nx-acc-refresh" class="nx-acc-button">Refresh status</button>
              </div>
              <p class="nx-acc-muted">Conectarea conturilor verifică momentan aceeași adresă de e-mail confirmată în UMN și NEXORA. Instanțele trebuie să fie online și asociate înainte de activare.</p>
              <textarea id="nx-acc-script" class="nx-acc-field nx-acc-script" hidden readonly aria-label="Enrollment script"></textarea>
              <div class="nx-acc-row"><button id="nx-acc-copy" class="nx-acc-button" hidden>Copy enrollment script</button></div>
            </section>
          </div>
          <p id="nx-acc-status" role="status" aria-live="polite" class="nx-acc-muted">Se încarcă setările…</p>`;
        const q = id => panel.node.querySelector('#' + id);
        let state = null;
        let busy = false;
        const request = async (method, body) => {
          const headers = {'Content-Type':'application/json'};
          if (method === 'POST') headers['X-XSRFToken'] = await getXsrf();
          const response = await fetch(ACCELERATOR_API,{method,credentials:'same-origin',cache:'no-store',headers,
            body:method === 'POST' ? JSON.stringify(body) : undefined});
          return parseJsonResponse(response,'NEXORA Accelerator');
        };
        const status = (message, good=false) => {
          q('nx-acc-status').textContent=message;
          q('nx-acc-status').className=good?'nx-acc-good':'nx-acc-muted';
        };
        const dialog = new Dialog({title:'Accelerator · CPU / UMN VGPU',body:panel,
          buttons:[Dialog.cancelButton({label:'Close'})]});
        const closeDialog = () => dialog.resolve(Dialog.okButton({label:'Close'}));
        const refresh = async () => {
          q('nx-acc-refresh').disabled=true;
          try {
            state=await request('GET');
            const d=state.driver||{};
            q('nx-acc-driver').textContent=d.ok
              ? (d.installed?'✓ Driver vgpu-driver 3.0.0 instalat și protocol valid.':'✓ Driver disponibil. Se instalează numai la activarea VGPU.')
              : '✕ '+(d.message||'Sursa driverului nu este disponibilă.');
            q('nx-acc-driver').className=d.ok?'nx-acc-good':'nx-acc-bad';
            q('nx-acc-account').textContent=state.vgpu_linked
              ? 'Cont VGPU conectat: '+state.vgpu_username+' · e-mail verificat.'
              : 'Conectează un cont VGPU verificat cu aceeași adresă de e-mail.';
            q('nx-acc-portal').href=state.portal_url;
            q('nx-acc-instance').replaceChildren(new Option('Selectează instanța VGPU',''));
            for(const item of state.instances||[]){
              const option=new Option(item.label+' · '+(item.accelerator_model||'mtx2080').toUpperCase()+' · '+item.profile+' · '+item.state,item.id);
              option.disabled=item.state!=='online';q('nx-acc-instance').add(option);
            }
            if(state.selection?.instance_id)q('nx-acc-instance').value=state.selection.instance_id;
            q('nx-acc-profile').value=state.selection?.profile||'balanced';
            q('nx-acc-select').disabled=!d.ok||!state.vgpu_linked;
            q('nx-acc-create').disabled=!d.ok||!state.vgpu_linked;
            status('Accelerator curent: '+(state.selection?.mode||'cpu').toUpperCase()+(state.selection?.accelerator_model?' · '+state.selection.accelerator_model.toUpperCase():'')+'.');
          } catch(error) { status(String(error.message||error)); }
          finally {q('nx-acc-refresh').disabled=false;}
        };
        q('nx-acc-refresh').addEventListener('click',refresh);
        q('nx-acc-cpu').addEventListener('click',async()=>{
          if(busy)return;
          if(!state){status('Nu am putut citi setarea curentă. Apasă Refresh status și încearcă din nou.');return;}
          if((state.selection?.mode||'cpu')==='cpu'&&!state.driver?.installed){closeDialog();return;}
          busy=true;q('nx-acc-cpu').disabled=true;q('nx-acc-select').disabled=true;q('nx-acc-create').disabled=true;
          status('Se activează CPU… Se salvează workspace-ul, se elimină containerul curent și se verifică absența completă a driverului VGPU.');
          try{
            const result=await request('POST',{mode:'cpu'});
            if(result.redirect_url){
              status('✓ CPU activat. Containerul nou a fost verificat fără driverul VGPU; se redeschide JupyterLab…',true);
              window.location.assign(result.redirect_url);
              return;
            }
            status(result.message||'CPU salvat pentru următoarea pornire.',true);
            await showDialog({title:'CPU activat',body:result.message||'Acceleratorul CPU a fost selectat cu succes.',buttons:[Dialog.okButton({label:'OK'})]});
            closeDialog();
          }catch(e){status(String(e.message||e));busy=false;q('nx-acc-select').disabled=false;q('nx-acc-create').disabled=false;q('nx-acc-cpu').disabled=false;}
        });
        q('nx-acc-select').addEventListener('click',async()=>{
          if(busy)return;
          const instance_id=q('nx-acc-instance').value;
          if(!instance_id){status('Selectează o instanță VGPU online.');return;}
          busy=true;q('nx-acc-select').disabled=true;q('nx-acc-cpu').disabled=true;q('nx-acc-create').disabled=true;
          status('Se activează VGPU… Se salvează workspace-ul, se repornește notebookul și se instalează driverul la cerere.');
          try{
            const result=await request('POST',{mode:'vgpu',instance_id,profile:q('nx-acc-profile').value});
            if(result.redirect_url){status('✓ VGPU este activ. Se redeschide JupyterLab…',true);window.location.assign(result.redirect_url);}
            else{status(result.message||'VGPU a fost salvat.',true);}
          }catch(e){status(String(e.message||e));busy=false;q('nx-acc-select').disabled=false;q('nx-acc-cpu').disabled=false;q('nx-acc-create').disabled=false;}
        });
        q('nx-acc-create').addEventListener('click',async()=>{
          if(busy)return;
          q('nx-acc-create').disabled=true;
          try{
            const model=q('nx-acc-model').value;
            const profile=q('nx-acc-profile').value;
            const purposes=model==='mtx3060'
              ? (profile==='graphics'?['graphics','image','video','python']:['ai','scientific','image','video','python'])
              : (profile==='graphics'?['graphics','python']:['ai','scientific','python']);
            const result=await request('POST',{action:'create',config:{accelerator_model:model,label:q('nx-acc-label').value,profile,
              purposes,precision:'auto',priority:'normal',threads:'auto'}});
            q('nx-acc-script').value=result.enrollment_script;q('nx-acc-script').hidden=false;q('nx-acc-copy').hidden=false;
            status('Instanță creată: '+result.instance_id+'. Rulează scriptul într-o celulă Python, apoi Refresh status.',true);
            await refresh();
          }catch(e){status(String(e.message||e));}
          finally{q('nx-acc-create').disabled=false;}
        });
        q('nx-acc-copy').addEventListener('click',async()=>{
          try{await navigator.clipboard.writeText(q('nx-acc-script').value);status('Scriptul de enrollment a fost copiat.',true);}
          catch(e){status('Clipboard indisponibil; selectează și copiază scriptul manual.');}
        });
        void dialog.launch();
        const dialogContent=dialog.node.querySelector('.jp-Dialog-content');
        if(dialogContent){dialogContent.style.width='min(1000px,94vw)';dialogContent.style.maxWidth='94vw';}
        await refresh();
      }
    });
    mainMenu.settingsMenu.addGroup([{command:ACCELERATOR_COMMAND}], 49);

    const refreshControl = async () => {
      if(refreshBusy)return; refreshBusy=true;
      try {
        const r=await fetch(CONTROL,{credentials:'same-origin',cache:'no-store'});
        if(r.ok){controlState=await parseJsonResponse(r,'NEXORA Control Center');paintTimer();if(activePanel){const st=controlState.stats||{};const cpu=activePanel.node.querySelector('#nx-live-cpu');const ram=activePanel.node.querySelector('#nx-live-ram');const runner=activePanel.node.querySelector('#nx-live-runner');const disk=activePanel.node.querySelector('#nx-live-disk');const pids=activePanel.node.querySelector('#nx-live-pids');if(cpu)cpu.textContent=st.cpu_percent==null?'—':Number(st.cpu_percent).toFixed(1)+'%';if(ram)ram.textContent=(Number(st.memory_bytes||0)/1073741824).toFixed(2)+' / '+(Number(st.memory_limit_bytes||0)/1073741824).toFixed(2)+' GiB';if(runner)runner.textContent=st.runner||'—';if(disk)disk.textContent=(Number(st.workspace_bytes||0)/1048576).toFixed(1)+' MiB';if(pids)pids.textContent=String(st.pids||0);const ur=activePanel.node.querySelector('#nx-usage-ram');const uc=activePanel.node.querySelector('#nx-usage-cpu');if(ur)ur.textContent=(Number(controlState.usage?.peak_ram_24h||0)/1073741824).toFixed(2)+' GiB';if(uc)uc.textContent=Number(controlState.usage?.avg_cpu_24h||0).toFixed(1)+'%';}}else{await parseJsonResponse(r,'NEXORA Control Center');}
      } catch(e) { timerText.textContent='TIMER OFFLINE'; }
      finally {refreshBusy=false;}
    };
    const paintTimer = () => {
      const t=controlState?.timer;
      if(!t?.deadline){timerText.textContent='SESSION 05:00';extendButton.disabled=true;return;}
      const remaining=Math.max(0,Number(t.remaining_seconds)||0);
      const mm=String(Math.floor(remaining/60)).padStart(2,'0');
      const ss=String(remaining%60).padStart(2,'0');
      timerText.textContent='SESSION '+mm+':'+ss;
      extendButton.disabled=remaining<=0 || Number(t.budget_seconds)>=1800;
      extendButton.style.opacity=extendButton.disabled?'.45':'1';
      extendButton.title=extendButton.disabled?'Session expired or 30-minute maximum reached':'Extend session by five minutes';
    };
    extendButton.addEventListener('click',async()=>{
      extendButton.disabled=true;
      try{await postControl({action:'extend'});await refreshControl();}
      catch(e){await showDialog({title:'Could not extend session',body:String(e.message||e),buttons:[Dialog.okButton({label:'Close'})]});}
      finally{paintTimer();}
    });
    setInterval(()=>{
      if(controlState?.timer?.deadline){
        controlState.timer.remaining_seconds=Math.max(0,Number(controlState.timer.remaining_seconds||0)-1);
        paintTimer();
      }
    },1000);
    setInterval(refreshControl,15000);
    refreshControl();

    // Unified control center for live resources, usage, versions, jobs and sharing.
    const centerWidget = new Widget();
    centerWidget.id='umn-nexora-control-center';
    centerWidget.addClass('umn-root-control');
    const centerButton=document.createElement('button');
    centerButton.type='button';centerButton.textContent='NEXORA Center';
    centerButton.className='jp-Button jp-mod-styled';
    centerButton.title='Open the NEXORA control center';
    centerWidget.node.appendChild(centerButton);app.shell.add(centerWidget,'top');

    centerButton.addEventListener('click',async()=>{
      centerButton.disabled=true;
      try {
        const response=await fetch(CONTROL,{credentials:'same-origin',cache:'no-store'});
        const data=await parseJsonResponse(response,'NEXORA Control Center');controlState=data;paintTimer();
        const panel=new Widget();
        panel.node.style.cssText='width:min(920px,78vw);max-height:70vh;overflow:auto;padding:8px;color:var(--jp-ui-font-color1);font:13px system-ui';
        const esc=v=>String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
        const fmtBytes=n=>{let v=Number(n)||0;for(const u of ['B','KiB','MiB','GiB']){if(v<1024||u==='GiB')return v.toFixed(1)+' '+u;v/=1024;}return v.toFixed(1)+' GiB';};
        const stat=data.stats||{},usage=data.usage||{};
        panel.node.innerHTML=`
          <style>
          .nx-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
          .nx-card{background:var(--jp-layout-color1);border:1px solid var(--jp-border-color2);border-radius:var(--jp-border-radius);padding:13px;margin:8px 0}
          .nx-card h3{margin:0 0 9px;color:var(--jp-ui-font-color1)}.nx-muted{opacity:.7;font-size:12px}
          .nx-action{border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);padding:6px 10px;background:var(--jp-layout-color2);color:var(--jp-ui-font-color1);font:var(--jp-ui-font-size1) var(--jp-ui-font-family);cursor:pointer}
          .nx-field{padding:6px 8px;border:1px solid var(--jp-border-color1);border-radius:var(--jp-border-radius);background:var(--jp-input-background);color:var(--jp-ui-font-color1);font:var(--jp-ui-font-size1) var(--jp-ui-font-family);max-width:100%}
          .nx-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:7px 0}
          .nx-item{padding:8px 0;border-bottom:1px solid var(--jp-border-color2)}
          </style>
          <h2>UMN NEXORA · Control Center</h2>
          <div class="nx-grid">
            <div class="nx-card"><div class="nx-muted">RUNNER</div><h3 id='nx-live-runner'>${esc(stat.runner||'—')}</h3><div class="nx-muted">${stat.active?'Session active':'No active session'}</div></div>
            <div class="nx-card"><div class="nx-muted">CPU</div><h3 id='nx-live-cpu'>${stat.cpu_percent==null?'—':Number(stat.cpu_percent).toFixed(1)+'%'}</h3></div>
            <div class="nx-card"><div class="nx-muted">RAM</div><h3 id='nx-live-ram'>${fmtBytes(stat.memory_bytes)}</h3><div class="nx-muted">of ${fmtBytes(stat.memory_limit_bytes)}</div></div>
            <div class="nx-card"><div class="nx-muted">BACKGROUND JOBS</div><h3>${esc(usage.jobs_24h||0)} / 24h</h3><div class="nx-muted">${esc(usage.jobs_30d||0)} / 30 days</div></div><div class="nx-card"><div class="nx-muted">WORKSPACE</div><h3 id="nx-live-disk">${fmtBytes(stat.workspace_bytes)}</h3><div class="nx-muted">of 10 GB</div></div><div class="nx-card"><div class="nx-muted">PROCESSES</div><h3 id="nx-live-pids">${esc(stat.pids||0)}</h3></div>
          </div>
          <section class="nx-card"><h3>Autosave · Version History</h3><p class="nx-muted">Encrypted workspace checkpoints are created automatically. Restore replaces the active workspace with the selected checkpoint.</p><div id="nx-versions"></div></section>
          <section class="nx-card"><h3>Background Jobs</h3><textarea id="nx-job-code" class="nx-field" style="width:100%;height:100px;box-sizing:border-box;font-family:monospace" placeholder="Python code to execute in a separate gVisor job"></textarea><div class="nx-row"><button id="nx-run-job" class="nx-action">START BACKGROUND JOB</button><span class="nx-muted">Jobs run in separate gVisor containers and are canceled when the session timer expires.</span></div><div id="nx-jobs"></div></section>
          <section class="nx-card"><h3>Usage Center</h3><div class="nx-grid"><div>Jobs in 24h: <b>${esc(usage.jobs_24h||0)}</b></div><div>Execution time 24h: <b>${(Number(usage.job_ms_24h||0)/1000/60).toFixed(1)} min</b></div><div>Jobs in 30d: <b>${esc(usage.jobs_30d||0)}</b></div><div>Execution time 30d: <b>${(Number(usage.job_ms_30d||0)/1000/60).toFixed(1)} min</b></div><div>Peak RAM 24h: <b id="nx-usage-ram">${(Number(usage.peak_ram_24h||0)/1073741824).toFixed(2)} GiB</b></div><div>Average CPU 24h: <b id="nx-usage-cpu">${Number(usage.avg_cpu_24h||0).toFixed(1)}%</b></div></div></section>
          <section class="nx-card"><h3>Collaboration · Share project checkpoint</h3><p class="nx-muted">Share the latest saved workspace snapshot with another NEXORA account. View downloads the shared checkpoint; Edit a copy allows the recipient to work from a downloaded copy. Changes do not sync live to the owner.</p><div class="nx-row"><input id="nx-recipient" class="nx-field" placeholder="NEXORA username"><select id="nx-permission" class="nx-field"><option value="view">View</option><option value="edit">Edit a copy</option></select><button id="nx-share" class="nx-action">SHARE</button></div><div id="nx-shares"></div></section>`;
        const versions=panel.node.querySelector('#nx-versions');
        for(const v of (data.versions||[])){
          const row=document.createElement('div');row.className='nx-item';
          const date=new Date(Number(v.created_at)*1000).toLocaleString();
          row.innerHTML='<b>'+esc(date)+'</b> · '+esc(fmtBytes(v.size))+' · '+esc(v.generation);
          const btn=document.createElement('button');btn.className='nx-action';btn.textContent='RESTORE';btn.style.marginLeft='10px';
          btn.addEventListener('click',async()=>{if(!confirm('Restore this checkpoint? The current workspace will first be preserved by autosave.'))return;btn.disabled=true;try{await postControl({action:'restore',generation:v.generation});await showDialog({title:'Version restored',body:'The selected checkpoint is now active. Reload JupyterLab to refresh the file browser.',buttons:[Dialog.okButton({label:'Reload'})]});window.location.reload();}catch(e){btn.disabled=false;await showDialog({title:'Restore failed',body:String(e.message||e),buttons:[Dialog.okButton({label:'Close'})]});}});
          row.appendChild(btn);versions.appendChild(row);
        }
        if(!(data.versions||[]).length)versions.textContent='No saved versions yet; autosave will create the first checkpoint.';
        const loadJobs=async()=>{
          const box=panel.node.querySelector('#nx-jobs');
          try {
            const r=await fetch(JOBS,{credentials:'same-origin',cache:'no-store'});
            const d=await parseJsonResponse(r,'Background jobs list');
            box.innerHTML='';
            for(const j of (d.jobs||[])){
              const row=document.createElement('div');row.className='nx-item';
              row.textContent=j.id+' · '+j.state+' · '+(j.duration_ms||0)+' ms';
              if(['queued','running'].includes(j.state)){
                const cancel=document.createElement('button');cancel.className='nx-action';
                cancel.textContent='CANCEL';cancel.style.marginLeft='10px';
                cancel.addEventListener('click',async()=>{
                  cancel.disabled=true;
                  try{
                    const token=await getXsrf();
                    const response=await fetch(JOBS,{method:'POST',credentials:'same-origin',
                      headers:{'Content-Type':'application/json','X-XSRFToken':token},
                      body:JSON.stringify({action:'cancel',job_id:j.id})});
                    await parseJsonResponse(response,'Cancel background job');
                    await loadJobs();
                  }catch(e){
                    cancel.disabled=false;
                    await showDialog({title:'Could not cancel background job',body:String(e.message||e),buttons:[Dialog.okButton({label:'Close'})]});
                  }
                });
                row.appendChild(cancel);
              }
              if(j.output){
                const pre=document.createElement('pre');pre.textContent=j.output;
                pre.style.cssText='white-space:pre-wrap;max-height:130px;overflow:auto';row.appendChild(pre);
              }
              box.appendChild(row);
            }
          } catch(error) {
            box.textContent='Could not load background jobs: '+String(error.message||error);
          }
        };
        await loadJobs();
        const jobsRefresh=setInterval(loadJobs,5000);
        panel.node.querySelector('#nx-run-job').addEventListener('click',async e=>{const btn=e.currentTarget,code=panel.node.querySelector('#nx-job-code').value;btn.disabled=true;try{const token=await getXsrf();const r=await fetch(JOBS,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-XSRFToken':token},body:JSON.stringify({code})});await parseJsonResponse(r,'Background job request');await loadJobs();}catch(err){await showDialog({title:'Background job failed',body:String(err.message||err),buttons:[Dialog.okButton({label:'Close'})]});}finally{btn.disabled=false;}});
        panel.node.querySelector('#nx-share').addEventListener('click',async e=>{const btn=e.currentTarget;btn.disabled=true;try{const recipient=panel.node.querySelector('#nx-recipient').value;const permission=panel.node.querySelector('#nx-permission').value;const d=await postControl({action:'share',recipient,permission});await showDialog({title:'Share created',body:'Share ID: '+d.share_id+' · '+d.permission+' access granted to '+d.recipient+'.',buttons:[Dialog.okButton({label:'OK'})]});}catch(err){await showDialog({title:'Could not share project',body:String(err.message||err),buttons:[Dialog.okButton({label:'Close'})]});}finally{btn.disabled=false;}});
        const shareBox=panel.node.querySelector('#nx-shares');for(const sh of (data.shares||[])){const row=document.createElement('div');row.className='nx-item';row.textContent=sh.owner+' → '+sh.recipient+' · '+sh.permission+' · ';const link=document.createElement('a');link.href='/hub/nexora/api/shares/'+encodeURIComponent(sh.id)+'/download';link.textContent='Download checkpoint';link.style.color='var(--jp-brand-color1)';row.appendChild(link);if(sh.owner===data.username){const revoke=document.createElement('button');revoke.className='nx-action';revoke.textContent='REVOKE';revoke.style.marginLeft='10px';revoke.addEventListener('click',async()=>{revoke.disabled=true;try{await postControl({action:'revoke',share_id:sh.id});row.remove();}catch(e){revoke.disabled=false;}});row.appendChild(revoke);}shareBox.appendChild(row);}if(!(data.shares||[]).length)shareBox.textContent='No active project shares.';
        activePanel=panel;
        await showDialog({title:'UMN NEXORA Control Center',body:panel,buttons:[Dialog.okButton({label:'Close'})]});
        activePanel=null;
        clearInterval(jobsRefresh);
      } catch(error) {
        await showDialog({title:'Control Center unavailable',body:String(error.message||error),buttons:[Dialog.okButton({label:'Close'})]});
      } finally {centerButton.disabled=false;}
    });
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
