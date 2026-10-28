import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { AuthProvider } from "./context/AuthContext";
import { AegisChatProvider } from "./context/AegisChatContext";
import { ThemeProvider } from "./context/ThemeContext";
import { AppRouter } from "./router/AppRouter";
import "./index.css";

const root = document.getElementById("root");
if (!root) throw new Error("Root element not found");

createRoot(root).render(
  <StrictMode>
    <ThemeProvider>
      <AuthProvider>
        <AegisChatProvider>
          <AppRouter />
        </AegisChatProvider>
      </AuthProvider>
    </ThemeProvider>
  </StrictMode>,
);
