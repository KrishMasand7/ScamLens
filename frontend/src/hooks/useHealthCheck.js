import { useEffect, useState } from 'react';
import { fetchSystemHealth } from '@/services/healthService';

export function useHealthCheck() {
  const [status, setStatus] = useState('checking');
  const [meta, setMeta] = useState(null);

  useEffect(() => {
    let active = true;

    async function check() {
      try {
        const res = await fetchSystemHealth();
        if (!active) return;
        setStatus('online');
        setMeta(res?.data ?? null);
      } catch {
        if (!active) return;
        setStatus('offline');
      }
    }

    check();
    const timer = setInterval(check, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  return { status, meta };
}
