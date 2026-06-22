import React, { useState, useEffect } from 'react';

const MetricsGrid = ({ metrics, isConnected, alertActive, currentVelocity = 0 }) => {
  // Store the last 40 velocity readings to create a live chart
  const [history, setHistory] = useState(Array(40).fill(0));

  useEffect(() => {
    if (isConnected) {
      setHistory(prev => {
        const newHistory = [...prev.slice(1), currentVelocity];
        return newHistory;
      });
    }
  }, [currentVelocity, isConnected]);

  // Calculate the highest spike to scale the bars dynamically
  const maxHistory = Math.max(...history, 100); 

  return (
    <div className="grid grid-cols-4 gap-0 border-b border-zinc-800 font-mono bg-black">
      
      {/* 1. Threat State */}
      <div className={`p-4 border-r border-zinc-800 flex flex-col justify-between ${alertActive ? 'bg-red-950/30' : 'bg-black'}`}>
        <span className="text-[10px] text-zinc-500 uppercase tracking-widest mb-4">Threat State</span>
        <span className={`text-xl ${alertActive && isConnected ? 'text-red-500 animate-pulse' : 'text-zinc-300'}`}>
          {alertActive && isConnected ? "CRITICAL_ANOMALY" : "NOMINAL"}
        </span>
      </div>

      {/* 2. Live Velocity Sparkline (NEW) */}
      <div className="p-4 border-r border-zinc-800 flex flex-col justify-between col-span-2">
        <div className="flex justify-between items-center mb-4">
          <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Network Velocity Matrix</span>
          <span className="text-[10px] text-zinc-400">MAX: {metrics.peakVelocity.toFixed(0)} PKT/S</span>
        </div>
        
        {/* Pure CSS Brutalist Bar Chart */}
        <div className="h-8 flex items-end gap-[2px] w-full">
          {history.map((val, i) => {
            const heightPct = Math.max((val / maxHistory) * 100, 2); // Minimum 2% height for visibility
            const isSpike = val > (maxHistory * 0.7); // Color red if it's a massive spike
            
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

      {/* 3. Global Stats */}
      <div className="p-4 flex flex-col justify-between bg-black">
        <span className="text-[10px] text-zinc-500 uppercase tracking-widest mb-4">Processed Frames</span>
        <span className="text-2xl text-zinc-100">{metrics.totalInspected.toString().padStart(8, '0')}</span>
      </div>

    </div>
  );
};

export default MetricsGrid;