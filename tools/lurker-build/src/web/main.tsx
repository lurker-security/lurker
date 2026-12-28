import { createRoot } from "react-dom/client";
import { apiClient } from "./api";
import { App } from "./App";
import "./base.css";

createRoot(document.getElementById("root")!).render(<App api={apiClient()} />);
