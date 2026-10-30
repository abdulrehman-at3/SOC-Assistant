// Thin fetch wrapper: JSON in/out, CSRF header on unsafe methods, uniform errors, session-loss hook.
export class ApiError extends Error {
  constructor(status, body) {
    const e = (body && body.error) || {};
    super(e.message || `Request failed (${status})`);
    this.status = status;
    this.code = e.code || 'error';
    this.fields = e.fields || null;
  }
}

export const hooks = { onSessionLost: null };
let csrf = null;
let authed = false;

export function setAuthed(value, token) {
  authed = value;
  csrf = value ? token || csrf : null;
}

async function getToken() {
  if (!csrf) {
    const res = await fetch('/api/auth/csrf', { credentials: 'same-origin' });
    csrf = (await res.json()).csrf_token;
  }
  return csrf;
}

export async function api(method, path, body, retried = false) {
  const headers = { Accept: 'application/json' };
  const init = { method, headers, credentials: 'same-origin' };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    headers['X-CSRF-Token'] = await getToken();
    init.body = JSON.stringify(body === undefined ? {} : body);
  }
  let res;
  try {
    res = await fetch('/api' + path, init);
  } catch (e) {
    throw new ApiError(0, { error: { message: 'Cannot reach the SOCAssist server' } });
  }
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty body */ }
  if (!res.ok) {
    if (res.status === 403 && data && data.error && data.error.code === 'csrf_failed' && !retried) {
      csrf = null;
      return api(method, path, body, true);
    }
    const err = new ApiError(res.status, data);
    if (res.status === 401 && authed && hooks.onSessionLost) hooks.onSessionLost(err);
    throw err;
  }
  return data;
}

export function qs(params) {
  const p = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && String(v) !== '') p.set(k, v);
  });
  const s = p.toString();
  return s ? '?' + s : '';
}

export const get = (path, params) => api('GET', path + qs(params));
export const post = (path, body) => api('POST', path, body);
export const put = (path, body) => api('PUT', path, body);
export const del = (path) => api('DELETE', path);

export const reportUrl = (caseId, fmt) => `/api/investigations/${encodeURIComponent(caseId)}/report?format=${fmt}&download=1`;

export async function login(username, password) {
  const token = await getToken();
  const res = await fetch('/api/auth/login', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token, Accept: 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data);
  setAuthed(true, data.csrf_token);
  return data.user;
}

export async function restore() {
  try {
    const data = await get('/auth/session');
    if (!data.authenticated) return null;
    setAuthed(true, data.csrf_token);
    return data.user;
  } catch (e) {
    return null;
  }
}

export async function logout() {
  try { await post('/auth/logout', {}); } catch (e) { /* ignore */ }
  setAuthed(false);
}
