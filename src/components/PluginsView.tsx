import React, { useState, useEffect } from 'react';
import { Layers, ShieldCheck, FileText, CheckCircle2, RefreshCw, Settings, Save, Lock } from 'lucide-react';
import { openStudioAuthModal, studioFetch } from '../lib/studioAuth';

interface PluginInfo {
  name: string;
  version: string;
  hooks: string[];
  desc: string;
  active: boolean;
  tier?: 'core' | 'simulated';
  simulated?: boolean;
}

export const PluginsView: React.FC = () => {
  const [plugins, setPlugins] = useState<PluginInfo[]>([]);
  const [tierFilter, setTierFilter] = useState<'all' | 'core' | 'simulated'>('all');
  const [accessLogs, setAccessLogs] = useState<string[]>([]);
  const [confContent, setConfContent] = useState<string>('');
  const [requiresAuth, setRequiresAuth] = useState<boolean>(false);
  const [isSavingConf, setIsSavingConf] = useState<boolean>(false);
  const [confSavedMessage, setConfSavedMessage] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);

  const fetchData = async () => {
    try {
      const [pluginsRes, logsRes, confRes] = await Promise.all([
        fetch('/api/c-server/plugins'),
        studioFetch('/api/c-server/logs/access'),
        studioFetch('/api/c-server/config'),
      ]);

      if (pluginsRes.ok) {
        const pData = await pluginsRes.json();
        if (pData.plugins) setPlugins(pData.plugins);
      }
      if (logsRes.status === 401 || confRes.status === 401) {
        setRequiresAuth(true);
      } else {
        setRequiresAuth(false);
      }
      if (logsRes.ok) {
        const lData = await logsRes.json();
        if (lData.lines) setAccessLogs(lData.lines);
      }
      if (confRes.ok) {
        const cData = await confRes.json();
        if (cData.content) setConfContent(cData.content);
      }
    } catch {
      // Silently ignore network hiccup
    }
  };

  useEffect(() => {
    fetchData();
    if (!autoRefresh) return;
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, [autoRefresh]);

  const handleSaveConfig = async () => {
    setIsSavingConf(true);
    setConfSavedMessage(null);
    try {
      const res = await studioFetch('/api/c-server/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: confContent }),
      });
      if (res.status === 401) {
        openStudioAuthModal('Unlock the Studio control plane to update she.conf.');
        return;
      }
      if (res.ok) {
        setConfSavedMessage('Configuration saved to c_server/she.conf successfully!');
        setTimeout(() => setConfSavedMessage(null), 3000);
      }
    } catch {
      setConfSavedMessage('Failed to save configuration.');
    } finally {
      setIsSavingConf(false);
    }
  };

  const filteredPlugins = plugins.filter((p) => {
    if (tierFilter === 'all') return true;
    return (p.tier || (p.simulated ? 'simulated' : 'core')) === tierFilter;
  });

  const coreCount = plugins.filter((p) => p.tier === 'core').length;
  const simulatedCount = plugins.length - coreCount;

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
      {/* Intro Header */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6 space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
          <span className="text-emerald-400 font-bold">Modular she_plugin_t Subsystem</span>
          <span aria-hidden="true">·</span>
          <span>{coreCount} Core Engine Modules</span>
          <span aria-hidden="true">·</span>
          <span>{simulatedCount} Simulated Telemetry Modules</span>
        </div>
        <h2 className="text-xl font-bold text-white tracking-tight">
          SHE Modular Pipeline & Configuration Workbench
        </h2>
        <p className="text-xs text-slate-300 leading-relaxed max-w-3xl">
          Core HTTP/1.1 request handling, security enforcement, VHosts, compression, and access logging run on the C11 event loop,
          while extended research and hardware-offload prototypes expose deterministic simulated telemetry endpoints.
        </p>
      </div>

      {/* Active Modules Grid */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Registered Active Modules</h3>
          <div className="flex items-center gap-2">
            {(['all', 'core', 'simulated'] as const).map((tier) => (
              <button
                key={tier}
                onClick={() => setTierFilter(tier)}
                className={`px-2.5 py-1 text-xs font-mono rounded border transition-colors ${
                  tierFilter === tier
                    ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700'
                    : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                }`}
              >
                {tier === 'all' ? `All (${plugins.length})` : tier === 'core' ? `Core (${coreCount})` : `Simulated (${simulatedCount})`}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredPlugins.map((p) => {
            const isSecurityModule = p.name.includes('security') || p.name.includes('auth');
            const isCore = p.tier === 'core';
            return (
              <div
                key={p.name}
                className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3 relative overflow-hidden"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${
                      isSecurityModule
                        ? 'bg-emerald-500/10 border border-emerald-500/30 text-emerald-400'
                        : 'bg-sky-500/10 border border-sky-500/30 text-sky-400'
                    }`}>
                      {isSecurityModule ? <ShieldCheck className="w-4 h-4" /> : <Layers className="w-4 h-4" />}
                    </div>
                    <div>
                      <h4 className="text-sm font-bold text-white font-mono">{p.name}</h4>
                      <span className="text-[11px] text-slate-400 font-mono">
                        v{p.version} · {isCore ? 'Core Engine' : 'Simulated Prototype'}
                      </span>
                    </div>
                  </div>

                  <div
                    className={`flex items-center gap-1.5 text-xs font-mono px-2 py-0.5 rounded border ${
                      isCore
                        ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800/80'
                        : 'text-amber-300 bg-amber-950/40 border-amber-800/60'
                    }`}
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>{isCore ? 'Core' : 'Simulated'}</span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{p.desc}</p>

                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-500 text-[11px]">Lifecycle Hooks:</span>
                  <div className="flex flex-wrap gap-1.5">
                    {p.hooks.map((h) => (
                      <span
                        key={h}
                        className="px-2 py-0.5 rounded bg-slate-800 text-emerald-300 text-[10px] border border-slate-700/60"
                      >
                        {h}()
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Configuration File Editor (she.conf) */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col space-y-0">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 px-5 py-3.5 bg-slate-900 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <Settings className="w-4 h-4 text-emerald-400" />
            <div>
              <span className="text-xs font-bold text-white font-mono">c_server/she.conf (Runtime Directives)</span>
              <p className="text-[11px] text-slate-400">Controls bindings, rate limits, auth realm path, and virtual hosts</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {requiresAuth && (
              <button
                onClick={() => openStudioAuthModal('Unlock the Studio control plane to view/edit config and access logs.')}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono text-amber-300 bg-amber-950/50 border border-amber-800/70 rounded"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Unlock to Edit & View Logs</span>
              </button>
            )}
            {confSavedMessage && (
              <span className="text-xs text-emerald-400 font-mono flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3" />
                {confSavedMessage}
              </span>
            )}
            <button
              onClick={handleSaveConfig}
              disabled={isSavingConf}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded transition-colors disabled:opacity-50"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{isSavingConf ? 'Saving...' : 'Save she.conf'}</span>
            </button>
          </div>
        </div>

        <div className="p-4 bg-slate-950">
          <textarea
            value={confContent}
            onChange={(e) => setConfContent(e.target.value)}
            placeholder={requiresAuth ? 'Unlock the Studio session above to inspect and edit she.conf.' : ''}
            rows={12}
            className="w-full bg-slate-900/60 border border-slate-800 rounded-lg p-3 font-mono text-xs text-emerald-300 placeholder-slate-500 focus:outline-none focus:border-emerald-500 leading-relaxed"
          />
        </div>
      </div>

      {/* Live Access Log Stream (mod_accesslog) */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col space-y-0">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 px-5 py-3.5 bg-slate-900 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <FileText className="w-4 h-4 text-emerald-400" />
            <div>
              <span className="text-xs font-bold text-white font-mono">logs/access.log (mod_accesslog)</span>
              <p className="text-[11px] text-slate-400">Standard Common Log Format (CLF) / Combined HTTP Stream</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={() => setAutoRefresh(!autoRefresh)}
              className={`px-2.5 py-1 text-[11px] font-mono rounded border transition-colors ${
                autoRefresh
                  ? 'bg-emerald-950/60 text-emerald-400 border-emerald-800'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {autoRefresh ? 'Live Polling: On (3s)' : 'Live Polling: Paused'}
            </button>
            <button
              onClick={fetchData}
              className="flex items-center gap-1.5 px-2.5 py-1 text-xs text-slate-300 bg-slate-800 hover:bg-slate-700 rounded border border-slate-700 transition-colors"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div className="p-4 font-mono text-xs max-h-72 overflow-y-auto bg-slate-950 text-slate-300 space-y-1">
          {accessLogs.length === 0 ? (
            <div className="py-12 text-center text-slate-500">
              No access logs recorded yet. Send requests from the Security & Tester tab to see mod_accesslog stream output in real-time.
            </div>
          ) : (
            accessLogs.map((log, idx) => {
              const is200 = log.includes(' 200 ');
              const is206 = log.includes(' 206 ');
              const is304 = log.includes(' 304 ');
              const is401 = log.includes(' 401 ');
              const is429 = log.includes(' 429 ');
              const is404 = log.includes(' 404 ');

              return (
                <div key={idx} className="hover:bg-slate-900/50 py-0.5 px-1.5 rounded flex items-start gap-2">
                  <span className="text-slate-600 select-none text-[10px] w-6 shrink-0">{idx + 1}</span>
                  <span
                    className={`leading-relaxed break-all ${
                      is200 || is206
                        ? 'text-emerald-300'
                        : is304
                        ? 'text-sky-300'
                        : is401
                        ? 'text-amber-300'
                        : is429
                        ? 'text-rose-400 font-semibold'
                        : is404
                        ? 'text-amber-400'
                        : 'text-slate-300'
                    }`}
                  >
                    {log}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
