import React, { useState, useEffect } from 'react';

// Backend only emits BLOCKED alerts now — metrics reflect that correctly.
// metrics shape: { blockedThreats, peakVelocity, peakConfidence }
const MetricsGrid = ({ metrics, isConnected, alertActive, currentVelocity = 0 }) => {
  const [history, setHistory] = useState(Array(40).fill(0));

  // Only update sparkline from live WS velocity (not from historical load)
  useEffect(() => {
    if (isConnected) {
      setHistory((prev) => [...prev.slice(1), currentVelocity]);
    }
  }, [currentVelocity, isConnected]);

  const maxHistory = Math.max(...history, 100);

  return (
    <div className="grid grid-cols-4 gap-0 border-b border-zinc-800 font-mono bg-black">

      {/* 1. Threat State */}
      <div className={`p-4 border-r border-zinc-800 flex flex-col justify-between ${alertActive ? 'bg-red-950/30' : 'bg-black'}`}>
        <span className="text-[10px] text-zinc-500 uppercase tracking-widest mb-4">Threat State</span>
        <span className={`text-xl ${alertActive && isConnected ? 'text-red-500 animate-pulse' : 'text-zinc-300'}`}>
          {alertActive && isConnected ? 'CRITICAL_ANOMALY' : 'NOMINAL'}
        </span>
      </div>

      {/* 2. Live Velocity Sparkline */}
      <div className="p-4 border-r border-zinc-800 flex flex-col justify-between col-span-2">
        <div className="flex justify-between items-center mb-4">
          <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Network Velocity Matrix</span>
          <span className="text-[10px] text-zinc-400">
            PEAK: {(Number(metrics.peakVelocity) || 0).toFixed(0)} PKT/S
          </span>
        </div>
        <div className="h-8 flex items-end gap-[2px] w-full">
          {history.map((val, i) => {
            const heightPct = Math.max((val / maxHistory) * 100, 2);
            const isSpike   = val > maxHistory * 0.7 && val > 500;
            return (
              <div
                key={i}
                className={`flex-1 transition-all duration-75 ${isSpike ? 'bg-red-500' : 'bg-zinc-700'}`}
                style={{ height: `${heightPct}%` }}
              />
            );
          })}
        </div>
      </div>

      {/* 3. Blocked Threats counter (replaces totalInspected — backend no longer
           sends safe packets, so that counter was always equal to blockedThreats) */}
      <div className="p-4 flex flex-col justify-between bg-black border-r border-zinc-800">
        <span className="text-[10px] text-zinc-500 uppercase tracking-widest mb-4">Blocked Threats</span>
        <span className="text-2xl text-red-500">
          {String(metrics.blockedThreats || 0).padStart(6, '0')}
        </span>
      </div>

      {/* 4. Peak Confidence — new metric exposed by backend */}
      <div className="p-4 flex flex-col justify-between bg-black">
        <span className="text-[10px] text-zinc-500 uppercase tracking-widest mb-4">Peak Confidence</span>
        <span className="text-2xl text-amber-500">
          {(Number(metrics.peakConfidence) || 0).toFixed(1)}
          <span className="text-sm text-zinc-600 ml-1">%</span>
        </span>
      </div>

    </div>
  );
};

export default MetricsGrid;
