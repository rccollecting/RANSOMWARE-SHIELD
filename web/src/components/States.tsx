import type { Violation } from "@shield/contracts";
import type { ReactNode } from "react";
import type { ApiError } from "@/lib/api";
import { formatTime } from "@/lib/format";

export function Loading({ label = "Cargando…" }: { label?: string }) {
  return (
    <p className="state state-loading" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" /> {label}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="state state-empty">{children}</p>;
}

export function ViolationList({ violations }: { violations: Violation[] }) {
  if (violations.length === 0) return null;
  return (
    <ul className="violations">
      {violations.map((v, i) => (
        <li key={`${v.rule}-${v.field}-${i}`}>
          <strong>{v.message}</strong>
          <span className="muted">
            {" "}
            (regla <code>{v.rule}</code>
            {v.field ? (
              <>
                , campo <code>{v.field}</code>
              </>
            ) : null}
            )
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Mensaje del server ({error}) y, si es un 422 de policyguard, las violaciones. */
export function ErrorMessage({ error, onRetry }: { error: ApiError | null | undefined; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div className="alert alert-error" role="alert">
      <p>{error.message}</p>
      <ViolationList violations={error.violations} />
      {onRetry && (
        <button type="button" className="btn btn-small" onClick={onRetry}>
          Reintentar
        </button>
      )}
    </div>
  );
}

/** La actualización en vivo se cortó: los datos en pantalla pueden estar viejos. */
export function StaleBanner({ updatedAt, onRetry }: { updatedAt?: Date; onRetry?: () => void }) {
  return (
    <div className="alert alert-warning stale" role="status">
      <strong>Datos desactualizados.</strong> Se perdió la conexión con el servidor; reintentamos cada 5 s.
      {updatedAt && <> Última actualización: {formatTime(updatedAt, true)}.</>}
      {onRetry && (
        <button type="button" className="btn btn-small" onClick={onRetry}>
          Reintentar ahora
        </button>
      )}
    </div>
  );
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-header">
      <h1>{title}</h1>
      {children && <div className="page-header-extra">{children}</div>}
    </header>
  );
}

/** Bloque típico de una vista con polling: carga, error sin datos, datos viejos. */
export function PollStatus({
  loading,
  error,
  stale,
  hasData,
  updatedAt,
  onRetry,
}: {
  loading: boolean;
  error?: ApiError;
  stale: boolean;
  hasData: boolean;
  updatedAt?: Date;
  onRetry: () => void;
}) {
  if (loading) return <Loading />;
  if (stale) return <StaleBanner updatedAt={updatedAt} onRetry={onRetry} />;
  if (error) return <ErrorMessage error={error} onRetry={hasData ? undefined : onRetry} />;
  return null;
}

export function NoPermission() {
  return (
    <div className="alert alert-info" role="status">
      No tenés permiso para ver esta sección.
    </div>
  );
}
