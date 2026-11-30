import { createRoot } from "react-dom/client";
import "@fontsource-variable/geist/wght.css";
import "@fontsource-variable/geist-mono/wght.css";
import "./styles.css";
import { App } from "./App";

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
