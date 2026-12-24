import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { ApiError, request, type Role, type SessionInfo, setCsrf, setExpiredHandler } from "./api";

interface Session {
  user: SessionInfo["user"] | null;
  loading: boolean;
  error: string;
  expired: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  /** Whether the user has at least this role. The server decides; this only hides what would be refused. */
  can: (role: Role) => boolean;
}

const Context = createContext<Session | null>(null);
const ORDER: Role[] = ["viewer", "analyst", "admin"];

export function SessionProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [user, setUser] = useState<SessionInfo["user"] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [expired, setExpired] = useState(false);

  const accept = useCallback((info: SessionInfo) => {
    setCsrf(info.csrf_token);
    setExpired(false);
    setUser(info.user);
  }, []);

  useEffect(() => {
    request<SessionInfo>("GET", "/auth/session")
      .then(accept)
      .catch((problem: unknown) => {
        if (!(problem instanceof ApiError && problem.status === 401)) setError(String((problem as Error).message));
      })
      .finally(() => setLoading(false));
  }, [accept]);

  useEffect(() => {
    setExpiredHandler(() => {
      setUser((current) => {
        if (current) setExpired(true);
        return null;
      });
      client.clear();
    });
  }, [client]);

  const value = useMemo<Session>(
    () => ({
      user,
      loading,
      error,
      expired,
      login: async (username, password) => {
        const info = await request<SessionInfo>("POST", "/auth/login", { body: { username, password } });
        client.clear();
        setError("");
        accept(info);
      },
      logout: async () => {
        // The session must end even if the page is left before the server has answered.
        await request("POST", "/auth/logout", { keepalive: true });
        setUser(null);
        client.clear();
      },
      can: (role) => user !== null && ORDER.indexOf(user.role) >= ORDER.indexOf(role),
    }),
    [user, loading, error, expired, accept, client],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useSession(): Session {
  const session = useContext(Context);
  if (!session) throw new Error("SessionProvider is missing");
  return session;
}
