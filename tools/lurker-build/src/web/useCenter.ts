import { useCallback, useEffect, useRef, useState } from "react";
import { message, type Api, type Snapshot } from "./api";

export function useCenter(api: Api) {
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const current = useRef<AbortController | null>(null);

  const refresh = useCallback(
    async (manual = true) => {
      if (!manual && current.current) return;
      current.current?.abort();
      const controller = new AbortController();
      current.current = controller;
      if (manual) setRefreshing(true);
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        const snapshot = await api.state(controller.signal);
        if (current.current === controller) {
          setData(snapshot);
          setError("");
        }
      } catch (err) {
        if (current.current === controller)
          setError(
            controller.signal.aborted
              ? "The command center timed out."
              : message(err),
          );
      } finally {
        clearTimeout(timer);
        if (current.current === controller) {
          current.current = null;
          setRefreshing(false);
        }
      }
    },
    [api],
  );
  useEffect(() => {
    void refresh();
    const poll = () => {
      if (!document.hidden) void refresh(false);
    };
    const timer = setInterval(poll, 2000);
    document.addEventListener("visibilitychange", poll);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", poll);
      current.current?.abort();
      current.current = null;
    };
  }, [refresh]);
  return { data, error, refresh, refreshing };
}
