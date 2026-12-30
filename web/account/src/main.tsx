import "@imohiyoko/ui/palette.css";
import "@imohiyoko/ui/base.css";
import "@imohiyoko/ui/components.css";
import "./app.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { t } from "./i18n";
import { Root } from "./Root";

document.title = t("アカウント");
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
