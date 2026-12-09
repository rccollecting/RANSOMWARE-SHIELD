"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { type ApiError, toApiError } from "./api";

/** Refresco de las vistas en vivo: un evento debe verse en <= 10 s. */
export const POLL_MS = 5000;

interface Snapshot<T> {
  key: string;
  data?: T;
  error?: ApiError;
  updatedAt?: Date;
  done: boolean;
}

export interface PollState<T> {
  data: T | undefined;
  error: ApiError | undefined;
  /** Primera carga en curso (todavía sin datos ni error). */
  loading: boolean;
  /** Hay datos en pantalla, pero el último refresco falló por red o servidor. */
  stale: boolean;
  updatedAt: Date | undefined;
  refresh: () => Promise<void>;
}

/**
 * Carga `fetcher` y lo repite cada `intervalMs` (0 = una sola vez). Si un
 * refresco falla conserva los últimos datos, marca `stale` y sigue
 * reintentando. Cambiar `key` descarta los datos anteriores.
 */
export function usePolling<T>(key: string, fetcher: () => Promise<T>, intervalMs: number = POLL_MS): PollState<T> {
  const fetcherRef = useRef(fetcher);
  const tickRef = useRef<() => Promise<void>>(async () => {});
  const [snap, setSnap] = useState<Snapshot<T>>({ key, done: false });

  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  useEffect(() => {
    let active = true;
    let seq = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const tick = async (): Promise<void> => {
      const mine = ++seq;
      clearTimeout(timer);
      try {
        const data = await fetcherRef.current();
        if (!active || mine !== seq) return;
        setSnap({ key, data, updatedAt: new Date(), done: true });
      } catch (e) {
        if (!active || mine !== seq) return;
        const error = toApiError(e);
        setSnap((prev) =>
          prev.key === key ? { ...prev, error, done: true } : { key, error, done: true },
        );
      } finally {
        if (active && mine === seq && intervalMs > 0) {
          timer = setTimeout(() => void tick(), intervalMs);
        }
      }
    };

    tickRef.current = tick;
    void tick();

    const onVisible = () => {
      if (document.visibilityState === "visible") void tick();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      active = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [key, intervalMs]);

  const refresh = useCallback(() => tickRef.current(), []);

  const current = snap.key === key ? snap : { key, done: false };
  const data = current.data;
  const error = current.error;
  return {
    data,
    error,
    loading: !current.done,
    stale: data !== undefined && error !== undefined && error.transient,
    updatedAt: current.updatedAt,
    refresh,
  };
}
