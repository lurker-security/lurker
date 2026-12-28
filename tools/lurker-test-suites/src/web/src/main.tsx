import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { takeSession } from "./api"
import { App } from "./App"
import "./app.css"

takeSession()
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
