"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Icon } from "./Icon";

export type ToastTone = "ok" | "error" | "info";
type Notify = (message: string, tone?: ToastTone) => void;

interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

const ToastContext = createContext<Notify | null>(null);
const DURATION_MS = 5000;

/** Aviso breve tras una acción ("Comentario agregado"). Fuera del provider no hace nada. */
export function useToast(): Notify {
  return useContext(ToastContext) ?? noop;
}

function noop() {}

/** `onNotify`: cada aviso sigue a un cambio, así que el marco refresca sus contadores. */
export function ToastProvider({ children, onNotify }: { children: ReactNode; onNotify?: () => void }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(0);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());
  const onNotifyRef = useRef(onNotify);

  useEffect(() => {
    onNotifyRef.current = onNotify;
  });

  const dismiss = useCallback((id: number) => {
    clearTimeout(timers.current.get(id));
    timers.current.delete(id);
    setItems((list) => list.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback<Notify>(
    (message, tone = "ok") => {
      nextId.current += 1;
      const id = nextId.current;
      setItems((list) => [...list.slice(-2), { id, message, tone }]);
      timers.current.set(
        id,
        setTimeout(() => dismiss(id), DURATION_MS),
      );
      onNotifyRef.current?.();
    },
    [dismiss],
  );

  useEffect(() => {
    const map = timers.current;
    return () => map.forEach((t) => clearTimeout(t));
  }, []);

  return (
    <ToastContext.Provider value={notify}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {items.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`}>
            <Icon name={t.tone === "ok" ? "check" : t.tone === "error" ? "error" : "info"} size={18} />
            <span className="toast-text">{t.message}</span>
            <button type="button" className="icon-btn" aria-label="Cerrar aviso" onClick={() => dismiss(t.id)}>
              <Icon name="close" size={16} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
