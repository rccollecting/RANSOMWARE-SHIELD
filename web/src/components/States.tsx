import type { Violation } from "@shield/contracts";
import Link from "next/link";
import type { ReactNode } from "react";
import type { ApiError } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { Icon, type IconName } from "./Icon";

export function Loading({ label = "Cargando…" }: { label?: string }) {
  return (
    <p className="state state-loading" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" /> {label}
    </p>
  );
}

/** Estado vacío: qué pasa y, si hay, qué se puede hacer. */
export function Empty({ children, icon, action }: { children: ReactNode; icon?: IconName; action?: ReactNode }) {
  return (
    <div className="state state-empty">
      {icon && (
        <span className="state-icon">
          <Icon name={icon} size={28} />
        </span>
      )}
      <p>{children}</p>
      {action}
    </div>
  );
}

/** "En vivo": la vista se refresca sola. Muestra la hora del último dato. */
export function LiveIndicator({ updatedAt, stale = false }: { updatedAt?: Date; stale?: boolean }) {
  if (!updatedAt) return null;
  return (
    <span className={stale ? "live live-stale" : "live"} title={`Última actualización: ${formatTime(updatedAt, true)}`}>
      <span className="live-dot" aria-hidden="true" />
      {stale ? "Sin conexión" : `En vivo · ${formatTime(updatedAt, true)}`}
    </span>
  );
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
      <Icon name="error" size={20} className="alert-icon" />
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

/**
 * Encabezado de página: volver (en los detalles), título, una línea que
 * explica la sección, etiquetas junto al título y acciones a la derecha.
 */
export function PageHeader({
  title,
  description,
  back,
  actions,
  children,
}: {
  title: string;
  description?: ReactNode;
  back?: { href: string; label: string };
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <header className="page-header">
      {back && (
        <Link href={back.href} className="back-link">
          <Icon name="back" size={18} />
          {back.label}
        </Link>
      )}
      <div className="page-header-row">
        <div className="page-header-main">
          <div className="page-title">
            <h1>{title}</h1>
            {children && <div className="page-header-extra">{children}</div>}
          </div>
          {description && <p className="page-description">{description}</p>}
        </div>
        {actions && <div className="page-actions">{actions}</div>}
      </div>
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
