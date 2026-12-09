import { createRoot } from "react-dom/client";
import "@fontsource/barlow-condensed/latin-600.css";
import "@fontsource/barlow-condensed/latin-700.css";
import "@fontsource/barlow-condensed/latin-800.css";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-sans/latin-700.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "@fontsource/ibm-plex-mono/latin-600.css";
import "./styles.css";
import { App } from "./App";

try {
  const saved = localStorage.getItem("boxe-console.theme");
  if (saved === "light" || saved === "dark") {
    document.documentElement.dataset.theme = saved;
  }
} catch { /* ignore storage restrictions */ }

async function start() {
  // A mock build answers /api in the browser. The flag is a build-time
  // literal, so a production build drops this branch and the mock with it.
  if (import.meta.env.VITE_MOCK === "1") {
    const { installMock } = await import("./mock/server");
    installMock();
  }
  const el = document.getElementById("root");
  if (el) createRoot(el).render(<App />);
}

void start();
