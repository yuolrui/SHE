import React, { useEffect, useState } from 'react';
import { Lock, ShieldCheck, X } from 'lucide-react';
import {
  closeStudioAuthModal,
  getStudioAuthSnapshot,
  loginStudioPasscode,
  setupStudioPasscode,
  subscribeStudioAuth,
} from '../lib/studioAuth';

export const StudioAuthModal: React.FC = () => {
  const [snap, setSnap] = useState(getStudioAuthSnapshot);
  const [passcode, setPasscode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    return subscribeStudioAuth(() => setSnap(getStudioAuthSnapshot()));
  }, []);

  if (!snap.modalOpen) return null;

  const isSetup = !snap.status.configured;
  const setupBlockedRemote = isSetup && !snap.status.localSetupAllowed;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = isSetup
        ? await setupStudioPasscode(passcode)
        : await loginStudioPasscode(passcode);
      if (!res.ok) {
        setError(res.error || 'Authentication failed');
      } else {
        setPasscode('');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              {isSetup ? <ShieldCheck className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
            </div>
            <div>
              <h3 className="text-sm font-bold text-white">
                {isSetup ? 'Set Studio Control-Plane Passcode' : 'Unlock Studio Control Plane'}
              </h3>
              <p className="text-[11px] text-slate-400">
                {isSetup
                  ? 'Initialize an admin passcode (min 12 chars, localhost only) to protect engine controls.'
                  : 'Enter your Studio admin passcode to authorize engine controls for this session.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeStudioAuthModal}
            className="text-slate-500 hover:text-slate-300"
            aria-label="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {snap.notice && (
          <div className="rounded-lg border border-amber-800/60 bg-amber-950/40 px-3 py-2 text-xs text-amber-300">
            {snap.notice}
          </div>
        )}

        {setupBlockedRemote ? (
          <div className="rounded-lg border border-rose-800/60 bg-rose-950/30 px-3 py-3 text-xs text-rose-200 space-y-2">
            <p className="font-semibold">Remote initial setup is disabled.</p>
            <p className="text-rose-300/90">
              Configure <code className="font-mono text-white">STUDIO_ADMIN_PASSCODE</code> in the server environment
              and restart, or perform initial setup directly from <code className="font-mono text-white">localhost</code>.
            </p>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                {isSetup ? 'New Admin Passcode' : 'Admin Passcode'}
              </label>
              <input
                type="password"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder={isSetup ? 'Enter at least 12 characters' : 'Enter Studio passcode'}
                autoFocus
                required
                minLength={isSetup ? 12 : 1}
                className="w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-600 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            {error && <p className="text-xs text-rose-400 font-mono">{error}</p>}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={closeStudioAuthModal}
                className="px-3 py-1.5 text-xs text-slate-400 hover:text-slate-200 rounded-md"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-1.5 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors disabled:opacity-50"
              >
                {submitting ? 'Verifying...' : isSetup ? 'Set Passcode & Unlock' : 'Unlock Session'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
