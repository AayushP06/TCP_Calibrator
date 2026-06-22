import React, { useState, useEffect, useRef } from 'react';
import Header from './components/Header';
import MetricsGrid from './components/MetricsGrid';
import IncidentTable from './components/IncidentTable';

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [isConnected, setIsConnected] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [precision, setPrecision] = useState(0.95);
  const [metrics, setMetrics] = useState({
    totalInspected: 0,
    blockedThreats: 0,
    peakVelocity: 0
  });

  // We use a ref for the pause state so the WebSocket listener always has the freshest value
  const isPausedRef = useRef(false);
  const wsRef = useRef(null);

  useEffect(() => {
    const ws = new WebSocket('ws://localhost:8000/ws');
    wsRef.current = ws;

    ws.onopen = () => setIsConnected(true);
    ws.onclose = () => setIsConnected(false);
    
    ws.onmessage = (event) => {
      const payload = JSON.parse(event.data);
      
      // Update background metrics even if paused
      setMetrics((prev) => ({
        totalInspected: prev.totalInspected + 1,
        blockedThreats: prev.blockedThreats + 1,
        peakVelocity: Math.max(prev.peakVelocity, payload.packets_per_sec)
      }));

      // If paused, drop the packet from the UI table to freeze the screen
      if (isPausedRef.current) return;

      setAlerts((prev) => [payload, ...prev].slice(0, 100)); 
    };

    return () => ws.close();
  }, []);

  const handleClearLogs = () => {
    setAlerts([]); 
    setMetrics({ totalInspected: 0, blockedThreats: 0, peakVelocity: 0 });
  };

  const handleTogglePause = () => {
    isPausedRef.current = !isPausedRef.current;
    setIsPaused(isPausedRef.current);
  };

  const handleExportCSV = () => {
    if (alerts.length === 0) return;
    const headers = "Timestamp,Attacker_IP,Target_Port,Packets_Per_Sec,Confidence,Status\n";
    const rows = alerts.map(a => `${a.timestamp},${a.attacker_ip},${a.target_port},${a.packets_per_sec.toFixed(2)},${a.confidence.toFixed(2)},${a.status}`).join("\n");
    const blob = new Blob([headers + rows], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `threat_telemetry_${Date.now()}.csv`;
    link.click();
  };

  const handlePrecisionChange = (newVal) => {
    setPrecision(newVal);
    // Send the new threshold back to the Python backend
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'UPDATE_THRESHOLD', value: newVal }));
    }
  };

  return (
    <div className="h-screen bg-black text-zinc-300 flex flex-col selection:bg-zinc-700 selection:text-white">
      <div className="flex-1 flex flex-col border-x border-zinc-900 max-w-[1400px] w-full mx-auto relative shadow-[0_0_50px_rgba(0,0,0,1)]">
        
        <Header 
          isConnected={isConnected} 
          precision={precision} 
          onPrecisionChange={handlePrecisionChange} 
        />
        
        <MetricsGrid 
          metrics={metrics} 
          isConnected={isConnected} 
          alertActive={alerts.length > 0} 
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