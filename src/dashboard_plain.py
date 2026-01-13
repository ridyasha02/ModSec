# src/dashboard_plain.py
import os
from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOG_PATH = os.path.join(BASE_DIR, "logs", "plain.log")

TEMPLATE = """
<!doctype html>
<html>
<head>
  <title>ModSec Plain Modbus Dashboard</title>
  <link rel="stylesheet"
        href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
  <style>
    body { background:#0f172a; color:#e5e7eb; }
    .card { background:#1f2937; border-radius:12px; }
    pre { max-height:350px; overflow-y:scroll; background:#020617; color:#e5e7eb; padding:10px; }
    .metric { font-size:26px; font-weight:bold; color:#38bdf8; }
  </style>
  <script>
    function refresh() {
      fetch("/api/data")
        .then(r => r.json())
        .then(d => {
          document.getElementById("reqs").innerText = d.metrics.requests;
          document.getElementById("resps").innerText = d.metrics.responses;
          document.getElementById("errors").innerText = d.metrics.errors;
          document.getElementById("logs").innerText = d.logs;
        });
    }
    setInterval(refresh, 1500);
    window.onload = refresh;
  </script>
</head>
<body>
<div class="container py-4">
  <h1 class="mb-4 text-info">ModSec — Plain Modbus TCP (No Encryption)</h1>

  <div class="row mb-4">
    <div class="col-md-4">
      <div class="card p-3">
        <h5>Total Requests</h5>
        <div class="metric" id="reqs">0</div>
      </div>
    </div>
    <div class="col-md-4">
      <div class="card p-3">
        <h5>Total Responses</h5>
        <div class="metric" id="resps">0</div>
      </div>
    </div>
    <div class="col-md-4">
      <div class="card p-3">
        <h5>Errors</h5>
        <div class="metric" id="errors">0</div>
      </div>
    </div>
  </div>

  <div class="card p-3">
    <h4>Plain Modbus Traffic Log (client → server, no encryption)</h4>
    <pre id="logs">Waiting for traffic... run mb_client_plain.py</pre>
  </div>
</div>
</body>
</html>
"""

def parse_logs():
    metrics = {"requests": 0, "responses": 0, "errors": 0}
    if not os.path.exists(LOG_PATH):
        return metrics, "No logs yet. Run mb_client_plain.py"

    with open(LOG_PATH, "r") as f:
        lines = f.readlines()

    # basic stats
    for line in lines:
        if "REQUEST" in line:
            metrics["requests"] += 1
        if "RESPONSE" in line:
            metrics["responses"] += 1
        if "ERROR" in line:
            metrics["errors"] += 1

    # show last ~80 lines
    last = "".join(lines[-80:])
    return metrics, last or "Log file empty."

@app.route("/")
def home():
    return render_template_string(TEMPLATE)

@app.route("/api/data")
def api_data():
    metrics, logs = parse_logs()
    return jsonify({"metrics": metrics, "logs": logs})

if __name__ == "__main__":
    print("Plain Modbus dashboard at http://127.0.0.1:5000")
    from flask import Flask
    app.run(port=5000, debug=False)
