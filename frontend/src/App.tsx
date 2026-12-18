import { useEffect, useState } from "react";
import api from "./services/api";

function App() {
  const [status, setStatus] = useState("Checking...");
  const [database, setDatabase] = useState("Checking...");

  useEffect(() => {
    api
      .get("/health")
      .then((response) => {
        setStatus(response.data.api);
        setDatabase(response.data.database);
      })
      .catch(() => {
        setStatus("Unavailable");
        setDatabase("Unavailable");
      });
  }, []);

  return (
    <main style={{ padding: 40, fontFamily: "Arial" }}>
      <h1>CyberSentinel</h1>
      <p>AI-Powered Website Security Assessment Platform</p>
      <hr />
      <h2>System Health</h2>
      <p>Backend: {status}</p>
      <p>Database: {database}</p>
    </main>
  );
}

export default App;
