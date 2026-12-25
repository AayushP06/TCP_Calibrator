import React from 'react';
import { FEED_STATUS } from '../hooks/useAlertFeed';

const LABELS = {
  [FEED_STATUS.ONLINE]: { text: '[ ACTIVE ]', color: 'text-green-500', dot: 'bg-green-500/20 border-green-500' },
  [FEED_STATUS.CONNECTING]: { text: '[ LINKING ]', color: 'text-amber-500', dot: 'bg-amber-500/20 border-amber-500 animate-pulse' },
  [FEED_STATUS.OFFLINE]: { text: '[ OFFLINE ]', color: 'text-red-500', dot: 'bg-red-500/20 border-red-500' },
};

const Header = ({ status = FEED_STATUS.CONNECTING, isConnected }) => {
  // Accept the legacy boolean too, so either calling convention works.
  const resolved = typeof isConnected === 'boolean'
    ? (isConnected ? FEED_STATUS.ONLINE : FEED_STATUS.OFFLINE)
    : status;
  const view = LABELS[resolved] || LABELS[FEED_STATUS.CONNECTING];

  return (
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

        <div className="flex flex-col">
          <span className="text-zinc-600 mb-1">Dashboard access</span>
          <span className="text-zinc-300 font-bold">PUBLIC VIEW // READ ONLY</span>
        </div>
      </div>

      <div className="flex flex-col items-end">
        <span className="text-zinc-600 mb-1">Uplink Status</span>
        <div className="flex items-center gap-2">
          <span className={view.color}>{view.text}</span>
          <div className={`w-3 h-3 border ${view.dot}`} />
        </div>
      </div>
    </header>
  );
};

export default Header;
