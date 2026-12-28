import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { App } from "./App"
import { createClient, takeToken } from "./api"
import "./base.css"
import "./workspace.css"

const client = createClient(takeToken())
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App client={client} />
  </StrictMode>,
)
