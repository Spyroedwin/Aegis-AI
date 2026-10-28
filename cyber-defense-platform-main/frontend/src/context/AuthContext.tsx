// src/context/AuthContext.tsx
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import type { AuthState, AuthUser } from "../types/auth";
import { setTokenRef } from "../api/apiClient";

interface AuthContextValue {
  auth: AuthState | null;
  login: (token: string, user: AuthUser) => void;
  refreshToken: (token: string) => void;
  logout: () => void;
  isAuthenticated: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);
AuthContext.displayName = "AuthContext";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [auth, setAuth] = useState<AuthState | null>(null);

  // Keep the shared token ref in sync whenever auth changes
  useEffect(() => {
    setTokenRef(auth?.token ?? null);
  }, [auth]);

  const login = useCallback((token: string, user: AuthUser) => {
    setAuth({ token, user });
  }, []);

  const refreshToken = useCallback((token: string) => {
    setAuth((prev) => (prev ? { ...prev, token } : null));
  }, []);

  const logout = useCallback(() => {
    setAuth(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      auth,
      login,
      refreshToken,
      logout,
      isAuthenticated: auth !== null,
    }),
    [auth, login, refreshToken, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
