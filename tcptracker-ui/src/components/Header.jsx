import React from 'react';

const Header = ({ isConnected, precision, onPrecisionChange }) => (
  <header className="border-b border-zinc-800 bg-black text-zinc-400 font-mono text-[10px] uppercase tracking-widest p-4 flex justify-between items-center select-none">
    <div className="flex gap-12">
      <div className="flex flex-col">
        <span className="text-zinc-600 mb-1">System</span>
        <span className="text-zinc-100 font-bold">TCP_TRACKER // CORE</span>
      </div>
      <div className="flex flex-col">
        <span className="text-zinc-600 mb-1">Classifier Engine</span>
        <span className="text-zinc-300">XGBoost_v1.2</span>
      </div>
      
      {/* Interactive Precision Slider */}
      <div className="flex flex-col w-32">
        <span className="text-zinc-600 mb-1 flex justify-between">
          <span>Precision Lock</span>
          <span className={precision < 0.8 ? "text-amber-500" : "text-zinc-300"}>{precision.toFixed(2)}</span>
        </span>
        <input 
          type="range" 
          min="0.50" 
          max="0.99" 
          step="0.01" 
          value={precision} 
          onChange={(e) => onPrecisionChange(parseFloat(e.target.value))}
          className="w-full accent-zinc-500 h-1 bg-zinc-900 appearance-none rounded-none outline-none cursor-pointer"
        />
      </div>
    </div>
    
    <div className="flex flex-col items-end">
      <span className="text-zinc-600 mb-1">Uplink Status</span>
      <div className="flex items-center gap-2">
        <span className={isConnected ? "text-green-500" : "text-red-500"}>
          {isConnected ? "[ ACTIVE ]" : "[ OFFLINE ]"}
        </span>
        <div className={`w-3 h-3 border ${isConnected ? 'bg-green-500/20 border-green-500' : 'bg-red-500/20 border-red-500'}`}></div>
      </div>
    </div>
  </header>
);

export default Header;