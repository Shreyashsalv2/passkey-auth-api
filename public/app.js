// Demo client for the Passkey Auth API. No framework; no third-party scripts.
const $ = (sel) => document.querySelector(sel);
let accessToken = null; // kept in memory only, never in localStorage
let expiresAt = 0;
let ttlTimer = null;

function log(method, path, status, note = '') {
  const li = document.createElement('li');
  li.className = status >= 400 ? 'bad' : 'ok';
  const code = document.createElement('code');
  code.textContent = `${method} ${path}`;
  const s = document.createElement('span');
  s.className = 'status';
  s.textContent = String(status);
  li.append(code, ' ', s);
  if (note) li.append(' ', note);
  $('#log').prepend(li);
}

async function api(method, path, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' });
  const data = res.status === 204 ? null : await res.json().catch(() => null);
  log(method, path, res.status, data?.error ? data.error.message : '');
  if (!res.ok) throw new Error(data?.error?.message ?? `Request failed (${res.status})`);
  return data;
}

function setSession(session) {
  accessToken = session.accessToken;
  expiresAt = Date.now() + session.expiresIn * 1000;
  $('#who').textContent = session.user.username;
  $('#signed-out').hidden = true;
  $('#signed-in').hidden = false;
  clearInterval(ttlTimer);
  const tick = () => {
    const s = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
    $('#ttl').textContent = `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
  };
  tick();
  ttlTimer = setInterval(tick, 1000);
  return loadPasskeys();
}

function clearSession() {
  accessToken = null;
  clearInterval(ttlTimer);
  $('#signed-out').hidden = false;
  $('#signed-in').hidden = true;
}

async function loadPasskeys() {
  const { passkeys } = await api('GET', '/api/me/passkeys');
  const ul = $('#passkeys');
  ul.replaceChildren();
  for (const p of passkeys) {
    const li = document.createElement('li');
    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = p.deviceType === 'multiDevice' ? 'Synced passkey' : 'Device-bound passkey';
    const meta = document.createElement('span');
    meta.className = 'muted';
    meta.textContent = ` · added ${new Date(p.createdAt).toLocaleString()}${p.lastUsedAt ? ` · last used ${new Date(p.lastUsedAt).toLocaleString()}` : ''}`;
    const id = document.createElement('code');
    id.textContent = `${p.id.slice(0, 16)}…`;
    info.append(title, meta, document.createElement('br'), id);
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'ghost small';
    del.textContent = 'Remove';
    del.disabled = passkeys.length <= 1;
    del.title = passkeys.length <= 1 ? 'You cannot remove your only passkey' : '';
    del.addEventListener('click', () => guard(async () => {
      await api('DELETE', `/api/me/passkeys/${encodeURIComponent(p.id)}`);
      await loadPasskeys();
    }));
    li.append(info, del);
    ul.append(li);
  }
}

async function guard(fn) {
  try {
    await fn();
  } catch (err) {
    // Cancelling the browser's passkey prompt is not an error worth shouting about.
    if (err?.name === 'NotAllowedError') log('—', 'passkey prompt cancelled or timed out', 0);
    else alert(err.message);
  }
}

function lib() {
  return window.SimpleWebAuthnBrowser;
}

$('#register-form').addEventListener('submit', (e) => {
  e.preventDefault();
  guard(async () => {
    const username = $('#reg-username').value;
    const { flowId, options } = await api('POST', '/api/auth/register/options', { username });
    const response = await lib().startRegistration({ optionsJSON: options });
    await setSession(await api('POST', '/api/auth/register/verify', { flowId, response }));
  });
});

$('#login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  guard(async () => {
    const username = $('#login-username').value.trim();
    const { flowId, options } = await api('POST', '/api/auth/login/options', username ? { username } : {});
    const response = await lib().startAuthentication({ optionsJSON: options });
    await setSession(await api('POST', '/api/auth/login/verify', { flowId, response }));
  });
});

$('#add-passkey').addEventListener('click', () => guard(async () => {
  const { flowId, options } = await api('POST', '/api/me/passkeys/options');
  const response = await lib().startRegistration({ optionsJSON: options });
  await api('POST', '/api/me/passkeys/verify', { flowId, response });
  await loadPasskeys();
}));

$('#refresh').addEventListener('click', () => guard(async () => {
  await setSession(await api('POST', '/api/auth/refresh'));
}));

$('#logout').addEventListener('click', () => guard(async () => {
  await api('POST', '/api/auth/logout');
  clearSession();
}));

window.addEventListener('load', async () => {
  if (!lib()?.browserSupportsWebAuthn()) $('#unsupported').hidden = false;
  // Resume a session if a refresh cookie is still valid.
  try {
    const res = await fetch('/api/auth/refresh', { method: 'POST', credentials: 'same-origin' });
    if (res.ok) {
      log('POST', '/api/auth/refresh', res.status, 'resumed session');
      await setSession(await res.json());
    }
  } catch {
    /* not signed in */
  }
});
