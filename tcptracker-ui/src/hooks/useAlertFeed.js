import { useCallback, useEffect, useRef, useState } from 'react';

// Connection lifecycle for the live telemetry feed.
// "connecting" -> first attempt / after a drop while backing off
// "online"     -> socket open and receiving
// "offline"    -> repeatedly failing; UI should say so plainly
export const FEED_STATUS = {
  CONNECTING: 'connecting',
  ONLINE: 'online',
  OFFLINE: 'offline',
};

// Reconnect backoff: start fast, double up to a ceiling, add jitter so many
// dashboards recovering from the same outage don't stampede the sensor.
const BASE_RETRY_MS = 1000;
const MAX_RETRY_MS = 30000;

export function nextRetryDelay(attempt) {
  const exponential = Math.min(BASE_RETRY_MS * 2 ** Math.max(0, attempt - 1), MAX_RETRY_MS);
  const jitter = exponential * 0.2 * Math.random();
  return Math.round(exponential + jitter);
}

/**
 * Subscribe to the TCPTracker alert stream with automatic reconnection.
 *
 * @param {object} options
 * @param {string} options.url                WebSocket URL.
 * @param {(alert: object) => void} options.onAlert  Called for each parsed alert.
 * @param {() => boolean} [options.shouldDrop]      Return true to ignore an alert
 *        (for example while the analyst has paused the stream).
 */
export function useAlertFeed({ url, onAlert, shouldDrop }) {
  const [status, setStatus] = useState(FEED_STATUS.CONNECTING);
  const [lastError, setLastError] = useState(null);

  const wsRef = useRef(null);
  const attemptRef = useRef(0);
  const retryTimerRef = useRef(null);
  const closedByUsRef = useRef(false);

  // Keep the latest callbacks in refs so the effect can mount once.
  const onAlertRef = useRef(onAlert);
  const shouldDropRef = useRef(shouldDrop);
  useEffect(() => { onAlertRef.current = onAlert; }, [onAlert]);
  useEffect(() => { shouldDropRef.current = shouldDrop; }, [shouldDrop]);

  const clearRetry = () => {
    if (retryTimerRef.current) {
      clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }
  };

  const connect = useCallback(() => {
    if (closedByUsRef.current) return;
    clearRetry();

    let ws;
    try {
      ws = new WebSocket(url);
    } catch (err) {
      // Construction can throw (bad URL / blocked scheme).
      setStatus(FEED_STATUS.OFFLINE);
      setLastError(err?.message || 'websocket construction failed');
      return;
    }
    wsRef.current = ws;
    setStatus(FEED_STATUS.CONNECTING);

    ws.onopen = () => {
      attemptRef.current = 0;
      setLastError(null);
      setStatus(FEED_STATUS.ONLINE);
    };

    ws.onmessage = (event) => {
      let payload;
      try {
        payload = JSON.parse(event.data);
      } catch {
        // Ignore malformed frames rather than tearing down the feed.
        return;
      }
      if (!payload || typeof payload !== 'object') return;
      if (shouldDropRef.current && shouldDropRef.current()) return;
      onAlertRef.current?.(payload);
    };

    ws.onerror = () => {
      setLastError('connection error');
    };

    ws.onclose = () => {
      if (closedByUsRef.current) return;
      wsRef.current = null;
      attemptRef.current += 1;

      // After a few failed attempts, tell the operator it is genuinely down
      // instead of showing an endless "connecting" spinner.
      setStatus(attemptRef.current >= 3 ? FEED_STATUS.OFFLINE : FEED_STATUS.CONNECTING);

      const delay = nextRetryDelay(attemptRef.current);
      retryTimerRef.current = setTimeout(connect, delay);
    };
  }, [url]);

  useEffect(() => {
    closedByUsRef.current = false;
    connect();

    // Reconnect promptly when the tab becomes visible again after sleep or
    // backgrounding, instead of waiting out a long backoff timer.
    const onVisibility = () => {
      if (document.visibilityState === 'visible' && wsRef.current === null) {
        attemptRef.current = 0;
        connect();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      closedByUsRef.current = true;
      clearRetry();
      document.removeEventListener('visibilitychange', onVisibility);
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  return { status, lastError };
}

/**
 * Fetch alert history once, tolerating a cold or read-only backend.
 * A non-array body (e.g. `{}` from an error) resolves to an empty list.
 */
export async function fetchAlertHistory(apiBase, { signal } = {}) {
  const res = await fetch(`${apiBase}/api/alerts/history`, { signal });
  if (!res.ok) {
    throw new Error(`history request failed: ${res.status}`);
  }
  const body = await res.json();
  return Array.isArray(body) ? body : [];
}
