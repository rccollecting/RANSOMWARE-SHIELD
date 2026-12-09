"use client";

import type { User } from "@shield/contracts";
import { createContext, useContext, type ReactNode } from "react";
import { can, type Capability } from "./roles";

export interface Session {
  user: User;
  logout: () => Promise<void>;
}

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ value, children }: { value: Session; children: ReactNode }) {
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession fuera de SessionProvider");
  return s;
}

/** ¿El usuario de la sesión puede hacer esto? (solo para mostrar u ocultar controles). */
export function useCan(cap: Capability): boolean {
  const s = useContext(SessionContext);
  return can(s?.user.role, cap);
}
