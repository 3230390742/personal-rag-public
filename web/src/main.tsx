import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { initializeManagementTokenFromLocation } from "./api";
import "./index.css";

initializeManagementTokenFromLocation();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
