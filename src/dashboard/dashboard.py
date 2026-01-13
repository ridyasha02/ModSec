import os, yaml, time
from flask import Flask, render_template, jsonify, request, redirect, url_for, session
from auth import require_login

# ============================================================
# CORRECT PATH RESOLUTION
# ============================================================

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))          # E:\ModSec\src\dashboard
BASE_DIR    = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))   # E:\ModSec
SRC_DIR     = os.path.join(BASE_DIR, "src")
CONFIG_DIR  = os.path.join(BASE_DIR, "configs")
LOG_DIR     = os.path.join(BASE_DIR, "logs")

TEMPLATE_DIR = os.path.join(CURRENT_DIR, "templates")
STATIC_DIR   = os.path.join(CURRENT_DIR, "static")

print("CURRENT_DIR:", CURRENT_DIR)
print("BASE_DIR:", BASE_DIR)
print("TEMPLATES:", TEMPLATE_DIR)
print("STATIC:", STATIC_DIR)
print("CONFIG PATH:", os.path.join(CONFIG_DIR, "config.yaml"))
print("LOG PATH:", os.path.join(LOG_DIR, "proxy.log"))

# Flask
app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)
app.secret_key = "MODSEC_KEY"

# ============================================================
# LOAD CONFIG
# ============================================================

CFG_PATH = os.path.join(CONFIG_DIR, "config.yaml")
LOG_PATH = os.path.join(LOG_DIR, "proxy.log")

if not os.path.exists(CFG_PATH):
    raise FileNotFoundError("config.yaml missing at: " + CFG_PATH)

with open(CFG_PATH, "r") as f:
    cfg = yaml.safe_load(f)


# ============================================================
# LOG PARSER
# ============================================================

def parse_logs():
    metrics = {
        "csp_in": 0,
        "csp_out": 0,
        "ssp_in": 0,
        "ssp_out": 0,
        "alerts": []
    }

    if not os.path.exists(LOG_PATH):
        return metrics, "No logs yet."

    with open(LOG_PATH, "r") as f:
        log_text = f.read()

    for line in log_text.splitlines():

        if "CSP_IN" in line:  metrics["csp_in"] += 1
        if "CSP_OUT" in line: metrics["csp_out"] += 1
        if "SSP_IN" in line:  metrics["ssp_in"] += 1
        if "SSP_OUT" in line: metrics["ssp_out"] += 1

        # Alerts
        if any(a in line for a in ["decrypt_fail", "blocked_fc", "tamper", "replay", "ALERT"]):
            metrics["alerts"].append({
                "msg": line,
                "severity": "HIGH"
            })

    return metrics, log_text


# ============================================================
# ATTACK SIMULATION
# ============================================================

def append_alert(kind: str):
    os.makedirs(LOG_DIR, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")

    msgs = {
        "replay": "ALERT replay_attack_simulated",
        "tamper": "ALERT tamper_attack_simulated",
        "scan":   "ALERT abnormal_scan_detected"
    }

    line = f"{ts} {msgs[kind]}\n"

    with open(LOG_PATH, "a") as f:
        f.write(line)


@app.route("/api/attack/<kind>", methods=["POST"])
@require_login
def attack(kind):
    if kind not in ["replay", "tamper", "scan"]:
        return jsonify({"status": "error", "msg": "Invalid attack"}), 400

    append_alert(kind)
    return jsonify({"status": "ok", "attack": kind})


# ============================================================
# API: DASHBOARD INFO
# ============================================================

@app.route("/api/data")
@require_login
def api_data():
    metrics, logs = parse_logs()
    mode = "SECURE" if cfg.get("mode", {}).get("secure") else "PLAIN"

    return jsonify({
        "metrics": metrics,
        "logs": logs,
        "mode": mode
    })


# ============================================================
# UI ROUTES
# ============================================================

@app.route("/")
@require_login
def home():
    return render_template("dashboard.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("user") == "admin" and request.form.get("password") == "modsec123":
            session["logged_in"] = True
            return redirect("/")
        return render_template("login.html", error="Invalid credentials")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ============================================================

if __name__ == "__main__":
    print("Dashboard running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
