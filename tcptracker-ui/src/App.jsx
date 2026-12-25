import React, { useState, useEffect, useRef, useCallback } from 'react';
import Header from './components/Header';
import MetricsGrid from './components/MetricsGrid';
import IncidentTable from './components/IncidentTable';
import { useAlertFeed, fetchAlertHistory, FEED_STATUS } from './hooks/useAlertFeed';

const securePage = window.location.protocol === 'https:';
const defaultBackendHost = `${window.location.hostname}${securePage ? '' : ':8000'}`;
const defaultApiUrl = `${securePage ? 'https:' : 'http:'}//${defaultBackendHost}`;
const defaultWsUrl = `${securePage ? 'wss:' : 'ws:'}//${defaultBackendHost}/ws`;

export default function App() {
  const [alerts, setAlerts]       = useState([]);
  const [isPaused, setIsPaused]   = useState(false);
  const [historyState, setHistoryState] = useState('idle'); // idle | ok | error
  const [metrics, setMetrics]     = useState({
    blockedThreats: 0,
    peakVelocity:   0,
    peakConfidence: 0,
  });

  const isPausedRef = useRef(false);

  // ── One-time load of stored alerts from the backend ──────────────────────
  // Every row is a persisted BLOCKED alert, so it is a real incident. A cold or
  // read-only backend (history disabled) legitimately returns [] — that is not
  // an error and must not break the dashboard.
  useEffect(() => {
    const apiBase = import.meta.env.VITE_API_URL || defaultApiUrl;
    const controller = new AbortController();

    fetchAlertHistory(apiBase, { signal: controller.signal })
      .then((history) => {
        setHistoryState('ok');
        if (history.length === 0) return;
        setAlerts(history);
        const peak    = Math.max(...history.map((a) => Number(a.packets_per_sec) || 0));
        const peakCon = Math.max(...history.map((a) => Number(a.confidence)      || 0));
        setMetrics({
          blockedThreats: history.length,
          peakVelocity:   peak,
          peakConfidence: peakCon,
        });
      })
      .catch((err) => {
        if (err?.name === 'AbortError') return;
        setHistoryState('error');
      });

    return () => controller.abort();
  }, []);

  // ── Live feed with automatic reconnect + backoff ─────────────────────────
  const handleAlert = useCallback((payload) => {
    setMetrics((prev) => ({
      blockedThreats: prev.blockedThreats + 1,
      peakVelocity:   Math.max(prev.peakVelocity,   Number(payload.packets_per_sec) || 0),
      peakConfidence: Math.max(prev.peakConfidence, Number(payload.confidence)      || 0),
    }));
    setAlerts((prev) => [payload, ...prev].slice(0, 100));
  }, []);

  const { status: feedStatus } = useAlertFeed({
    url: import.meta.env.VITE_WS_URL || defaultWsUrl,
    onAlert: handleAlert,
    shouldDrop: () => isPausedRef.current,
  });

  const isConnected = feedStatus === FEED_STATUS.ONLINE;

  // ── Handlers ─────────────────────────────────────────────────────────────
  const handleClearLogs = () => {
    setAlerts([]);
    setMetrics({ blockedThreats: 0, peakVelocity: 0, peakConfidence: 0 });
  };

  const handleTogglePause = () => {
    isPausedRef.current = !isPausedRef.current;
    setIsPaused(isPausedRef.current);
  };

  const handleExportCSV = () => {
    if (alerts.length === 0) return;
    const headers = 'Timestamp,Attacker_IP,Target_Port,Packets_Per_Sec,Confidence,Status\n';
    const rows = alerts
      .map((a) =>
        [
          a.timestamp,
          a.attacker_ip,
          a.target_port,
          (Number(a.packets_per_sec) || 0).toFixed(2),
          (Number(a.confidence)      || 0).toFixed(2),
          a.status,
        ].join(',')
      )
      .join('\n');
    const blob = new Blob([headers + rows], { type: 'text/csv' });
    const url  = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href     = url;
    link.download = `threat_telemetry_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="h-screen bg-black text-zinc-300 flex flex-col selection:bg-zinc-700 selection:text-white">
      <div className="flex-1 flex flex-col border-x border-zinc-900 max-w-[1500px] w-full mx-auto relative shadow-[0_0_50px_rgba(0,0,0,1)]">

        <Header status={feedStatus} />

        {feedStatus === FEED_STATUS.OFFLINE && (
          <div className="bg-red-950/40 border-b border-red-900/60 text-red-400 font-mono text-[10px] uppercase tracking-widest px-4 py-2">
            ⚠ Live telemetry link is down — retrying automatically. Showing the
            last known state; new alerts are not arriving.
          </div>
        )}

        {historyState === 'error' && (
          <div className="bg-amber-950/30 border-b border-amber-900/50 text-amber-500 font-mono text-[10px] uppercase tracking-widest px-4 py-2">
            Stored alert history could not be loaded. Live feed is unaffected.
          </div>
        )}

        <MetricsGrid
          metrics={metrics}
          isConnected={isConnected}
          alertActive={alerts.length > 0}
          currentVelocity={isConnected && alerts.length > 0 ? (Number(alerts[0]?.packets_per_sec) || 0) : 0}
        />

        <IncidentTable
          alerts={alerts}
          onClear={handleClearLogs}
          isPaused={isPaused}
          onTogglePause={handleTogglePause}
          onExport={handleExportCSV}
        />

      </div>
    </div>
  );
}
