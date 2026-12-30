import "@imohiyoko/ui/palette.css";
import "@imohiyoko/ui/base.css";
import "@imohiyoko/ui/components.css";
import "./app.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Root } from "./Root";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
