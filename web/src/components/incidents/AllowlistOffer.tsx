"use client";

import type { AllowlistEntry, SignalRecord } from "@shield/contracts";
import { useMemo, useState } from "react";
import { AllowlistForm } from "../AllowlistForm";
import { candidatesFromSignals, type AllowlistCandidate } from "@/lib/allowlist";

/**
 * Después de marcar un falso positivo: ofrece agregar el proceso a la
 * allowlist con el SHA-256 o el firmante + ruta de las señales. Solo un owner
 * lo puede hacer en E1 (con TOTP); el resto ve los datos para pasárselos.
 */
export function AllowlistOffer({
  signals,
  incidentTitle,
  canAdd,
  onAdd,
}: {
  signals: SignalRecord[];
  incidentTitle: string;
  canAdd: boolean;
  onAdd: (entry: AllowlistEntry) => Promise<void>;
}) {
  const candidates = useMemo(
    () => candidatesFromSignals(signals, `Falso positivo: ${incidentTitle}`),
    [signals, incidentTitle],
  );
  const [selected, setSelected] = useState<AllowlistCandidate | null>(null);
  const [added, setAdded] = useState<string[]>([]);

  return (
    <section className="card" aria-labelledby="offer-title">
      <h2 id="offer-title">¿Agregar a la allowlist?</h2>
      {candidates.length === 0 ? (
        <p className="muted">Las señales no traen SHA-256 ni firmante: no hay nada para agregar a la allowlist.</p>
      ) : (
        <>
          {!canAdd && (
            <p className="muted">
              Solo un owner puede agregar entradas a la allowlist. Pasale estos datos si corresponde.
            </p>
          )}
          <ul className="candidates">
            {candidates.map((c) => (
              <li key={c.key}>
                <div>
                  {c.image && <div className="mono small">{c.image}</div>}
                  <div className="mono small">{c.description}</div>
                </div>
                {canAdd &&
                  (added.includes(c.key) ? (
                    <span className="tag tag-ok">Agregado</span>
                  ) : (
                    <button type="button" className="btn btn-small" onClick={() => setSelected(c)}>
                      Agregar a allowlist
                    </button>
                  ))}
              </li>
            ))}
          </ul>
        </>
      )}
      {canAdd && selected && (
        <AllowlistForm
          key={selected.key}
          initial={selected.draft}
          onCancel={() => setSelected(null)}
          onSubmit={async (entry) => {
            await onAdd(entry);
            setAdded((a) => [...a, selected.key]);
            setSelected(null);
          }}
        />
      )}
    </section>
  );
}
