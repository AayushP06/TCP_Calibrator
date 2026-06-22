import React, { useState } from 'react';

const IncidentTable = ({ alerts, onClear, isPaused, onTogglePause, onExport }) => {
  const [filterIp, setFilterIp] = useState("");

  const handleCopy = (ip) => {
    navigator.clipboard.writeText(ip);
  };

  // Apply the IP Isolation filter
  const displayedAlerts = alerts.filter(a => a.attacker_ip.includes(filterIp));

  return (
    <div className="bg-black flex-1 flex flex-col min-h-0 font-mono">
      {/* Control Bar */}
      <div className="flex justify-between items-center p-4 border-b border-zinc-800">
        <div className="flex items-center gap-4">
          <span className="text-[10px] text-zinc-400 uppercase tracking-widest">&gt;&gt; Live Telemetry</span>
          
          <input 
            type="text" 
            placeholder="ISOLATE_IP..." 
            value={filterIp}
            onChange={(e) => setFilterIp(e.target.value)}
            className="bg-black border border-zinc-800 text-zinc-300 px-3 py-1 outline-none focus:border-zinc-500 text-[10px] w-48 placeholder-zinc-700"
          />
        </div>

        <div className="flex gap-2">
          <button onClick={onTogglePause} className={`text-[10px] uppercase tracking-widest border px-3 py-1 transition-colors ${isPaused ? 'border-amber-500/50 text-amber-500 bg-amber-950/20' : 'text-zinc-500 border-zinc-800 hover:border-zinc-500 hover:text-zinc-100 bg-zinc-950'}`}>
            {isPaused ? '[ RESUME_STREAM ]' : '[ PAUSE_STREAM ]'}
          </button>
          
          <button onClick={onExport} disabled={alerts.length === 0} className="text-[10px] text-zinc-500 hover:text-zinc-100 uppercase tracking-widest border border-zinc-800 hover:border-zinc-500 px-3 py-1 bg-zinc-950 transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
            [ EXPORT_CSV ]
          </button>

          <button onClick={onClear} disabled={alerts.length === 0} className="text-[10px] text-red-900 hover:text-red-500 uppercase tracking-widest border border-zinc-800 hover:border-red-900 px-3 py-1 bg-zinc-950 transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
            [ PURGE_LOGS ]
          </button>
        </div>
      </div>

      {/* Main Data Table */}
      {displayedAlerts.length === 0 ? (
        <div className="flex-1 flex items-center justify-center text-[10px] text-zinc-600 uppercase tracking-widest">
          {alerts.length > 0 ? "NO MATCHING IP FOUND..." : "AWAITING TCP FLOW DATA..."}
        </div>
      ) : (
        <div className="overflow-auto flex-1 p-4">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="text-[10px] text-zinc-600 uppercase tracking-widest border-b border-zinc-800">
                <th className="pb-3 font-normal">Timestamp</th>
                <th className="pb-3 font-normal">Source_IP</th>
                <th className="pb-3 font-normal">Dst_Port</th>
                <th className="pb-3 font-normal text-right">Flow_Velocity</th>
                <th className="pb-3 font-normal text-right">Confidence</th>
                <th className="pb-3 font-normal text-center">Mitigation</th>
              </tr>
            </thead>
            <tbody>
              {displayedAlerts.map((alert, idx) => (
                <tr key={idx} className="border-b border-zinc-900/50 hover:bg-zinc-900/30 group">
                  <td className="py-2.5 text-zinc-500">{alert.timestamp}</td>
                  <td className="py-2.5 text-red-500">{alert.attacker_ip}</td>
                  <td className="py-2.5 text-zinc-300">{alert.target_port}</td>
                  <td className="py-2.5 text-right text-zinc-400">{alert.packets_per_sec.toFixed(1)} PKT/S</td>
                  <td className="py-2.5 text-right text-zinc-300">{(alert.confidence).toFixed(2)}%</td>
                  <td className="py-2.5 text-center flex justify-center gap-2">
                    <span className="text-[10px] bg-red-950/50 text-red-500 border border-red-900/50 px-2 py-0.5">
                      {alert.status}
                    </span>
                    <button 
                      onClick={() => handleCopy(alert.attacker_ip)}
                      className="text-[10px] text-zinc-500 border border-zinc-800 px-2 py-0.5 hover:text-white hover:border-zinc-500 opacity-0 group-hover:opacity-100 transition-opacity"
                      title="Copy IP to Firewall"
                    >
                      COPY_IP
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default IncidentTable;