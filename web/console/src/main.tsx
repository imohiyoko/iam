import "@imohiyoko/ui/palette.css";
import "@imohiyoko/ui/base.css";
import "@imohiyoko/ui/components.css";
import "./app.css";
import { ToastProvider } from "@imohiyoko/ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { t } from "./i18n";

document.title = t("運営者の画面");
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ToastProvider>
      <App />
    </ToastProvider>
  </StrictMode>,
);
