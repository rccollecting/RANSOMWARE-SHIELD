"use client";

import type { Role, User } from "@shield/contracts";
import { useState, type FormEvent } from "react";
import { Icon } from "@/components/Icon";
import { Empty, ErrorMessage, NoPermission, PageHeader, PollStatus } from "@/components/States";
import { useToast } from "@/components/Toast";
import { isCancelled, useTotp } from "@/components/TotpProvider";
import { api, toApiError, type ApiError } from "@/lib/api";
import { ROLE_LABEL, formatDateTime } from "@/lib/format";
import { ASSIGNABLE_ROLES, can } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const MIN_PASSWORD = 12;

function CreateUserForm({ onCreated, onCancel }: { onCreated: () => Promise<void>; onCancel: () => void }) {
  const runWithTotp = useTotp();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(null);
    const mail = email.trim();
    if (!/^[^\s@]+@[^\s@]+$/.test(mail)) return setLocalError("Ingresá un email válido.");
    if (password.length < MIN_PASSWORD)
      return setLocalError(`La contraseña inicial tiene que tener al menos ${MIN_PASSWORD} caracteres.`);
    if (password !== confirm) return setLocalError("Las contraseñas no coinciden.");
    setLocalError(null);
    setBusy(true);
    try {
      const user = await runWithTotp(
        { title: `Crear el usuario ${mail}`, description: `Rol: ${ROLE_LABEL[role]}.` },
        (code) => api.createUser({ email: mail, role, password }, code),
      );
      setDone(`Se creó ${user.email}. En su primer ingreso va a tener que enrolar TOTP.`);
      setEmail("");
      setPassword("");
      setConfirm("");
      await onCreated();
    } catch (err) {
      if (!isCancelled(err)) setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} noValidate aria-label="Alta de usuario">
      <div className="field-row">
        <div className="field field-grow">
          <label htmlFor="nu-email">Email</label>
          <input id="nu-email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="nu-role">Rol</label>
          <select id="nu-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ASSIGNABLE_ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="field-row">
        <div className="field field-grow">
          <label htmlFor="nu-pass">Contraseña inicial (mínimo {MIN_PASSWORD} caracteres)</label>
          <input
            id="nu-pass"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        <div className="field field-grow">
          <label htmlFor="nu-pass2">Repetir contraseña</label>
          <input
            id="nu-pass2"
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </div>
      </div>
      {localError && (
        <p className="form-error" role="alert">
          {localError}
        </p>
      )}
      <ErrorMessage error={error} />
      {done && (
        <div className="alert alert-ok" role="status">
          {done}
        </div>
      )}
      <div className="form-buttons">
        <button type="button" className="btn" onClick={onCancel} disabled={busy}>
          {done ? "Cerrar" : "Cancelar"}
        </button>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          Crear usuario
        </button>
      </div>
    </form>
  );
}

function userState(u: User, now: number): { label: string; locked: boolean } {
  if (u.disabled) return { label: "Deshabilitado", locked: false };
  if (u.locked_until && new Date(u.locked_until).getTime() > now) {
    return { label: `Bloqueado hasta ${formatDateTime(u.locked_until)}`, locked: true };
  }
  return { label: "Activo", locked: false };
}

function Users() {
  const { user: me } = useSession();
  const runWithTotp = useTotp();
  const poll = usePolling("users", () => api.users(), 15000);
  const notify = useToast();
  const [error, setError] = useState<ApiError | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const users = poll.data?.users;
  const now = poll.updatedAt?.getTime() ?? 0;

  async function act(u: User, label: string, fn: () => Promise<unknown>) {
    setBusy(u.id);
    setError(null);
    try {
      await fn();
      notify(`${label}: ${u.email}.`);
      await poll.refresh();
    } catch (e) {
      if (!isCancelled(e)) setError(toApiError(e));
    } finally {
      setBusy(null);
    }
  }

  const changeRole = (u: User, role: Role) =>
    act(u, "Rol cambiado", () =>
      runWithTotp({ title: `Cambiar el rol de ${u.email} a ${ROLE_LABEL[role]}` }, (code) =>
        api.updateUser(u.id, { role }, code),
      ),
    );
  const setDisabled = (u: User, disabled: boolean) =>
    act(u, disabled ? "Usuario deshabilitado" : "Usuario habilitado", () =>
      runWithTotp(
        {
          title: `${disabled ? "Deshabilitar" : "Habilitar"} a ${u.email}`,
          description: disabled ? "Su sesión se corta en la próxima solicitud." : undefined,
        },
        (code) => api.updateUser(u.id, { disabled }, code),
      ),
    );
  const unlock = (u: User) => act(u, "Cuenta desbloqueada", () => api.unlockUser(u.id));
  const resetTotp = (u: User) => {
    if (!window.confirm(`¿Resetear el TOTP de ${u.email}? Va a tener que enrolarlo de nuevo en el próximo ingreso.`)) {
      return Promise.resolve();
    }
    return act(u, "TOTP reseteado", () =>
      runWithTotp({ title: `Resetear el TOTP de ${u.email}` }, (code) => api.resetUserTotp(u.id, code)),
    );
  };

  return (
    <>
      <PageHeader
        title="Usuarios"
        description="Quién entra a la consola y con qué rol. Todos usan contraseña y código TOTP."
        actions={
          !adding ? (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Icon name="plus" size={18} />
              Nuevo usuario
            </button>
          ) : undefined
        }
      />
      {adding && (
        <section className="card">
          <h2>Nuevo usuario</h2>
          <CreateUserForm onCreated={poll.refresh} onCancel={() => setAdding(false)} />
        </section>
      )}
      <ErrorMessage error={error} />
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!users}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {users &&
        (users.length === 0 ? (
          <Empty>No hay usuarios.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-responsive">
              <thead>
                <tr>
                  <th scope="col">Email</th>
                  <th scope="col">Rol</th>
                  <th scope="col">TOTP</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Último ingreso</th>
                  <th scope="col">
                    <span className="sr-only">Acciones</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const self = u.id === me.id;
                  const st = userState(u, now);
                  const editableRole = !self && u.role !== "platform_admin";
                  const disabled = busy === u.id;
                  return (
                    <tr key={u.id} className={u.disabled ? "row-muted" : undefined}>
                      <th scope="row">
                        {u.email}
                        {self && <span className="tag">vos</span>}
                      </th>
                      <td data-label="Rol">
                        {editableRole ? (
                          <select
                            aria-label={`Rol de ${u.email}`}
                            value={u.role}
                            disabled={disabled}
                            onChange={(e) => void changeRole(u, e.target.value as Role)}
                          >
                            {ASSIGNABLE_ROLES.map((r) => (
                              <option key={r} value={r}>
                                {ROLE_LABEL[r]}
                              </option>
                            ))}
                          </select>
                        ) : (
                          ROLE_LABEL[u.role]
                        )}
                      </td>
                      <td data-label="TOTP">
                        {u.totp_enrolled ? (
                          <span className="tag tag-ok">Enrolado</span>
                        ) : (
                          <span className="tag tag-warn">Pendiente</span>
                        )}
                      </td>
                      <td data-label="Estado">
                        <span className={st.locked ? "tag tag-warn" : u.disabled ? "tag" : undefined}>{st.label}</span>
                      </td>
                      <td data-label="Último ingreso">{formatDateTime(u.last_login_at, "Nunca")}</td>
                      <td className="actions-cell">
                        {st.locked && (
                          <button type="button" className="btn btn-small" disabled={disabled} onClick={() => void unlock(u)}>
                            Desbloquear
                          </button>
                        )}
                        {!self && (
                          <>
                            <button
                              type="button"
                              className="btn btn-small"
                              disabled={disabled || !u.totp_enrolled}
                              onClick={() => void resetTotp(u)}
                            >
                              Resetear TOTP
                            </button>
                            <button
                              type="button"
                              className={`btn btn-small ${u.disabled ? "" : "btn-danger"}`}
                              disabled={disabled}
                              onClick={() => void setDisabled(u, !u.disabled)}
                            >
                              {u.disabled ? "Habilitar" : "Deshabilitar"}
                            </button>
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ))}
    </>
  );
}

export default function UsersPage() {
  const { user } = useSession();
  return can(user.role, "manage_users") ? <Users /> : <NoPermission />;
}
