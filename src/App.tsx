import { useEffect, useState } from "react";
import { Shield } from "lucide-react";
import { AuthProvider, useAuth } from "./contexts/AuthContext";
import LandingPage from "./pages/LandingPage";
import AuthPage from "./pages/AuthPage";
import APIKeyPage from "./pages/APIKeyPage";
import Dashboard from "./pages/Dashboard";
import AdminPanel from "./pages/AdminPanel";

function AppContent() {
  const { user, profile, loading } = useAuth();
  const [route, setRoute] = useState<string>("");

  useEffect(() => {
    const handleHashChange = () => {
      const hash = window.location.hash.slice(1) || "";
      setRoute(hash);
    };

    handleHashChange();

    window.addEventListener("hashchange", handleHashChange);

    return () => {
      window.removeEventListener("hashchange", handleHashChange);
    };
  }, []);

  // =========================
  // LOADING SCREEN
  // =========================
  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center gap-4">
        <Shield className="w-10 h-10 text-white animate-pulse" />
        <div className="flex items-center gap-1">
          <div className="w-2 h-2 rounded-full bg-white animate-bounce" style={{ animationDelay: "0ms" }} />
          <div className="w-2 h-2 rounded-full bg-white animate-bounce" style={{ animationDelay: "150ms" }} />
          <div className="w-2 h-2 rounded-full bg-white animate-bounce" style={{ animationDelay: "300ms" }} />
        </div>
      </div>
    );
  }

  // =========================
  // ADMIN ROUTE (CEO only)
  // =========================
  if (route === "admin") {
    if (!user) {
      window.location.hash = "#login";
      return null;
    }

    if (!profile?.api_key_validated) {
      window.location.hash = "#apikey";
      return null;
    }

    if (!profile?.is_ceo) {
      window.location.hash = "#dashboard";
      return null;
    }

    return <AdminPanel />;
  }

  // =========================
  // DASHBOARD ROUTE
  // =========================
  if (route === "dashboard") {
    if (!user) {
      window.location.hash = "#login";
      return null;
    }

    if (!profile?.api_key_validated) {
      window.location.hash = "#apikey";
      return null;
    }

    return <Dashboard />;
  }

  // =========================
  // API KEY PAGE
  // =========================
  if (route === "apikey") {
    if (!user) {
      window.location.hash = "#login";
      return null;
    }

    if (profile?.api_key_validated) {
      if (profile?.is_ceo) {
        window.location.hash = "#admin";
      } else {
        window.location.hash = "#dashboard";
      }
      return null;
    }

    return <APIKeyPage />;
  }

  // =========================
  // LOGIN / REGISTER
  // =========================
  if (route === "login" || route === "register") {
    if (user) {
      if (!profile?.api_key_validated) {
        window.location.hash = "#apikey";
      } else if (profile?.is_ceo) {
        window.location.hash = "#admin";
      } else {
        window.location.hash = "#dashboard";
      }
      return null;
    }

    return <AuthPage />;
  }

  // =========================
  // DEFAULT ROUTE
  // =========================

  // Si usuario logueado → verificar API key
  if (user) {
    if (!profile?.api_key_validated) {
      window.location.hash = "#apikey";
    } else if (profile?.is_ceo) {
      window.location.hash = "#admin";
    } else {
      window.location.hash = "#dashboard";
    }
    return null;
  }

  // Si no → landing
  return <LandingPage />;
}

export default function App() {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
}