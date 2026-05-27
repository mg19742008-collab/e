import {
  createContext,
  useContext,
  useEffect,
  useState,
  ReactNode,
} from "react";
import { supabase } from "../lib/supabase";
import type { User, Session } from "@supabase/supabase-js";

interface Profile {
  id: string;
  email: string;
  plan: string;
  is_ceo: boolean;
  api_key_validated: boolean;
  created_at: string;
}

interface AuthContextType {
  user: User | null;
  profile: Profile | null;
  session: Session | null;
  loading: boolean;
  signUp: (
    email: string,
    password: string
  ) => Promise<{ error: Error | null }>;
  signIn: (
    email: string,
    password: string
  ) => Promise<{ error: Error | null }>;
  signOut: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  checkAPIKeyStatus: () => Promise<{ valid: boolean; reason?: string }>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);

  // =========================
  // FETCH PROFILE with retry
  // =========================
  const fetchProfile = async (userId: string, retries = 3): Promise<Profile | null> => {
    for (let i = 0; i < retries; i++) {
      try {
        const { data, error } = await supabase
          .from("profiles")
          .select("*")
          .eq("id", userId)
          .maybeSingle();

        if (error) {
          console.error("Profile fetch error:", error);
          if (i < retries - 1) {
            await new Promise(resolve => setTimeout(resolve, 500));
            continue;
          }
          return null;
        }

        if (data) {
          return data;
        }

        // Profile doesn't exist yet, wait and retry
        if (i < retries - 1) {
          await new Promise(resolve => setTimeout(resolve, 500));
        }
      } catch (err) {
        console.error("Unexpected profile error:", err);
        if (i < retries - 1) {
          await new Promise(resolve => setTimeout(resolve, 500));
        }
      }
    }
    return null;
  };

  // =========================
  // REFRESH PROFILE
  // =========================
  const refreshProfile = async () => {
    try {
      if (user) {
        const profileData = await fetchProfile(user.id);
        setProfile(profileData);
      }
    } catch (err) {
      console.error("Refresh profile error:", err);
    }
  };

  // =========================
  // CHECK API KEY STATUS
  // =========================
  const checkAPIKeyStatus = async (): Promise<{ valid: boolean; reason?: string }> => {
    try {
      const {
        data: { session },
      } = await supabase.auth.getSession();

      if (!session) {
        return { valid: false, reason: "No session" };
      }

      const response = await fetch(
        `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/api-keys?action=check-validation`,
        {
          method: "GET",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${session.access_token}`,
          },
        }
      );

      const data = await response.json();

      if (!data.valid) {
        // Clear validation status
        await supabase
          .from("profiles")
          .update({ api_key_validated: false })
          .eq("id", session.user.id);

        setProfile(prev => prev ? { ...prev, api_key_validated: false } : null);
      }

      return data;
    } catch (err) {
      console.error("Check API key status error:", err);
      return { valid: false, reason: "Failed to check API key" };
    }
  };

  // =========================
  // AUTH INIT
  // =========================
  useEffect(() => {
    let mounted = true;

    const initAuth = async () => {
      try {
        const {
          data: { session },
        } = await supabase.auth.getSession();

        if (!mounted) return;

        setSession(session);
        setUser(session?.user ?? null);

        if (session?.user) {
          const profileData = await fetchProfile(session.user.id);
          if (!mounted) return;
          setProfile(profileData);
        } else {
          setProfile(null);
        }
      } catch (err) {
        console.error("Init auth error:", err);
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    };

    initAuth();

    // =========================
    // AUTH STATE CHANGES
    // =========================
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, session) => {
      // Use setTimeout to avoid deadlock
      setTimeout(async () => {
        if (!mounted) return;

        try {
          setSession(session);
          setUser(session?.user ?? null);

          if (session?.user) {
            // For new signups, profile is created by trigger
            // Retry fetching profile if it doesn't exist immediately
            const profileData = await fetchProfile(session.user.id, 5);

            if (!mounted) return;

            setProfile(profileData);
          } else {
            setProfile(null);
          }
        } catch (err) {
          console.error("Auth state error:", err);
        } finally {
          if (mounted) {
            setLoading(false);
          }
        }
      }, 0);
    });

    return () => {
      mounted = false;
      subscription.unsubscribe();
    };
  }, []);

  // =========================
  // SIGN UP
  // =========================
  const signUp = async (email: string, password: string) => {
    try {
      const { error } = await supabase.auth.signUp({
        email,
        password,
      });

      return { error };
    } catch (e) {
      return { error: e as Error };
    }
  };

  // =========================
  // TRACK LOGIN
  // =========================
  const trackLogin = async (email: string, success: boolean) => {
    try {
      const {
        data: { session },
      } = await supabase.auth.getSession();

      await fetch(
        `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/api-keys?action=track-login`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${session?.access_token}`,
          },
          body: JSON.stringify({
            email,
            ipAddress: null,
            userAgent: navigator.userAgent,
            success,
          }),
        }
      );
    } catch (err) {
      console.error("Track login error:", err);
    }
  };

  // =========================
  // SIGN IN
  // =========================
  const signIn = async (email: string, password: string) => {
    try {
      const { error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (!error) {
        await trackLogin(email, true);
      } else {
        await trackLogin(email, false);
      }

      return { error };
    } catch (e) {
      await trackLogin(email, false);

      return { error: e as Error };
    }
  };

  // =========================
  // SIGN OUT
  // =========================
  const signOut = async () => {
    try {
      await supabase.auth.signOut();

      setUser(null);
      setProfile(null);
      setSession(null);
    } catch (err) {
      console.error("Sign out error:", err);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        profile,
        session,
        loading,
        signUp,
        signIn,
        signOut,
        refreshProfile,
        checkAPIKeyStatus,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);

  if (context === undefined) {
    throw new Error("useAuth must be used within an AuthProvider");
  }

  return context;
}