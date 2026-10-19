import { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { getHealth } from '../api/health';
import { getCampaigns } from '../api/campaigns';
import { getLiveDetections } from '../api/detections';

const AppContext = createContext(null);

export function AppProvider({ children }) {
  const [wazuhConnected, setWazuhConnected] = useState(false);
  const [backendOnline,  setBackendOnline]  = useState(false);
  const [activeCampaign, setActiveCampaign] = useState(null);
  const [liveAlertCount, setLiveAlertCount] = useState(0);

  const pollHealth = useCallback(async () => {
    try {
      const healthRes = await getHealth();
      setBackendOnline(true);
      setWazuhConnected(healthRes.data?.wazuh_api === 'ok');

      if (healthRes.data?.active_campaign) {
        setActiveCampaign(healthRes.data.active_campaign);
      } else {
        try {
          const campaignsRes = await getCampaigns();
          const list = Array.isArray(campaignsRes.data)
            ? campaignsRes.data
            : (campaignsRes.data?.campaigns ?? campaignsRes.data?.results ?? []);
          const running = list.find(c => c.status === 'running') ?? null;
          setActiveCampaign(running);
        } catch {
          setActiveCampaign(null);
        }
      }
    } catch {
      setBackendOnline(false);
      setWazuhConnected(false);
      setActiveCampaign(null);
    }
  }, []);

  const pollAlerts = useCallback(async () => {
    try {
      const res = await getLiveDetections();
      const data = Array.isArray(res.data)
        ? res.data
        : (res.data?.alerts ?? res.data?.results ?? res.data?.data ?? []);
      setLiveAlertCount(data.length);
    } catch {
      // keep previous count
    }
  }, []);

  useEffect(() => {
    pollHealth();
    pollAlerts();
    const h = setInterval(pollHealth, 10000);
    const a = setInterval(pollAlerts, 5000);
    return () => { clearInterval(h); clearInterval(a); };
  }, [pollHealth, pollAlerts]);

  return (
    <AppContext.Provider value={{
      wazuhConnected,
      backendOnline,
      activeCampaign,
      setActiveCampaign,
      liveAlertCount,
      refreshHealth: pollHealth,
    }}>
      {children}
    </AppContext.Provider>
  );
}

export const useApp = () => useContext(AppContext);