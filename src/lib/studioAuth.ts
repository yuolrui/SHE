// In-memory Studio control-plane authentication helper (token is kept strictly in JS memory)

export interface StudioAuthStatus {
  configured: boolean;
  authenticated: boolean;
  envConfigured: boolean;
  localSetupAllowed: boolean;
}

type Listener = () => void;

let inMemoryToken: string | null = null;
let authStatus: StudioAuthStatus = {
  configured: false,
  authenticated: false,
  envConfigured: false,
  localSetupAllowed: false,
};
let authModalOpen = false;
let authNotice: string | null = null;
const listeners = new Set<Listener>();

function notify() {
  listeners.forEach((fn) => fn());
}

export function subscribeStudioAuth(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getStudioAuthSnapshot(): {
  token: string | null;
  status: StudioAuthStatus;
  modalOpen: boolean;
  notice: string | null;
} {
  return {
    token: inMemoryToken,
    status: authStatus,
    modalOpen: authModalOpen,
    notice: authNotice,
  };
}

export function openStudioAuthModal(notice?: string) {
  if (notice) authNotice = notice;
  authModalOpen = true;
  notify();
}

export function closeStudioAuthModal() {
  authModalOpen = false;
  authNotice = null;
  notify();
}

export async function refreshStudioAuthStatus(): Promise<StudioAuthStatus> {
  try {
    const headers: Record<string, string> = {};
    if (inMemoryToken) {
      headers.Authorization = `Bearer ${inMemoryToken}`;
    }
    const res = await fetch('/api/studio-auth/status', { headers });
    if (res.ok) {
      const data = await res.json();
      authStatus = {
        configured: Boolean(data.configured),
        authenticated: Boolean(data.authenticated),
        envConfigured: Boolean(data.envConfigured),
        localSetupAllowed: Boolean(data.localSetupAllowed),
      };
      if (!authStatus.authenticated && inMemoryToken) {
        inMemoryToken = null;
      }
      notify();
    }
  } catch {
    // Ignore transient polling failures
  }
  return authStatus;
}

export async function setupStudioPasscode(passcode: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch('/api/studio-auth/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passcode }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.token) {
    return { ok: false, error: data.error || 'Failed to configure passcode' };
  }
  inMemoryToken = data.token;
  authStatus = {
    configured: true,
    authenticated: true,
    envConfigured: false,
    localSetupAllowed: false,
  };
  authModalOpen = false;
  authNotice = null;
  notify();
  return { ok: true };
}

export async function loginStudioPasscode(passcode: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch('/api/studio-auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passcode }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.token) {
    return { ok: false, error: data.error || 'Invalid passcode' };
  }
  inMemoryToken = data.token;
  authStatus = { ...authStatus, configured: true, authenticated: true };
  authModalOpen = false;
  authNotice = null;
  notify();
  return { ok: true };
}

export function logoutStudioSession() {
  inMemoryToken = null;
  authStatus = { ...authStatus, authenticated: false };
  notify();
}

export async function studioFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers || {});
  if (inMemoryToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }
  const res = await fetch(input, { ...init, headers });
  if (res.status === 401) {
    if (inMemoryToken) {
      inMemoryToken = null;
      authStatus = { ...authStatus, authenticated: false };
    }
    notify();
  }
  return res;
}

export async function downloadCServerArchive(): Promise<{ ok: boolean; requiresAuth?: boolean }> {
  const res = await studioFetch('/api/c-server/download');
  if (res.status === 401) {
    openStudioAuthModal('Unlock the Studio control plane to download the source archive.');
    return { ok: false, requiresAuth: true };
  }
  if (!res.ok) {
    return { ok: false };
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'she-server.tar.gz';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return { ok: true };
}
