"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { isTotpError } from "@/lib/api";

/** El usuario cerró el pedido de código: la acción no se ejecutó. */
export class TotpCancelled extends Error {
  constructor() {
    super("Acción cancelada.");
    this.name = "TotpCancelled";
  }
}

export function isCancelled(e: unknown): boolean {
  return e instanceof TotpCancelled;
}

export interface TotpRequest {
  /** Qué se va a hacer, en una línea: "Marcar WS-01 como protegido". */
  title: string;
  description?: string;
}

export type RunWithTotp = <T>(request: TotpRequest, action: (code: string) => Promise<T>) => Promise<T>;

const TotpContext = createContext<RunWithTotp | null>(null);

/**
 * Re-autenticación TOTP antes de cada acción sensible:
 * `await runWithTotp({title}, (code) => api.algo(..., code))`.
 * Si el server responde totp_required o totp_invalid, vuelve a pedir el código.
 */
export function useTotp(): RunWithTotp {
  const ctx = useContext(TotpContext);
  if (!ctx) throw new Error("useTotp fuera de TotpProvider");
  return ctx;
}

interface Pending {
  id: number;
  request: TotpRequest;
  action: (code: string) => Promise<unknown>;
  resolve: (v: unknown) => void;
  reject: (e: unknown) => void;
}

export function TotpProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null);
  const nextId = useRef(0);
  const current = useRef<Pending | null>(null);

  const run = useCallback<RunWithTotp>(
    (request, action) =>
      new Promise((resolve, reject) => {
        // Un pedido nuevo reemplaza al anterior, que queda cancelado.
        current.current?.reject(new TotpCancelled());
        nextId.current += 1;
        const next: Pending = { id: nextId.current, request, action, resolve: resolve as (v: unknown) => void, reject };
        current.current = next;
        setPending(next);
      }),
    [],
  );

  const done = useCallback(() => {
    current.current = null;
    setPending(null);
  }, []);

  return (
    <TotpContext.Provider value={run}>
      {children}
      {pending && <TotpDialog key={pending.id} pending={pending} onDone={done} />}
    </TotpContext.Provider>
  );
}

const CODE_RE = /^[0-9]{6}$/;

function TotpDialog({ pending, onDone }: { pending: Pending; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const descId = useId();

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const cancel = useCallback(() => {
    if (busy) return;
    pending.reject(new TotpCancelled());
    onDone();
  }, [busy, pending, onDone]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") cancel();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [cancel]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const value = code.trim();
    if (!CODE_RE.test(value)) {
      setError("Ingresá los 6 dígitos de tu app autenticadora.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await pending.action(value);
      pending.resolve(result);
      onDone();
    } catch (err) {
      if (isTotpError(err)) {
        setBusy(false);
        setCode("");
        setError(err.message || "El código no es válido. Probá con el código nuevo.");
        inputRef.current?.focus();
        return;
      }
      pending.reject(err);
      onDone();
    }
  }

  return (
    <div className="modal-backdrop">
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
      >
        <form onSubmit={submit} noValidate>
          <h2 id={titleId}>Confirmá con tu código TOTP</h2>
          <div id={descId}>
            <p className="modal-action">{pending.request.title}</p>
            {pending.request.description && <p className="muted">{pending.request.description}</p>}
          </div>
          <label className="field">
            <span>Código de 6 dígitos</span>
            <input
              ref={inputRef}
              className="totp-input"
              name="totp"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              aria-invalid={error ? true : undefined}
              disabled={busy}
            />
          </label>
          {error && (
            <p className="form-error" role="alert">
              {error}
            </p>
          )}
          <div className="modal-buttons">
            <button type="button" className="btn" onClick={cancel} disabled={busy}>
              Cancelar
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? "Verificando…" : "Confirmar"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
