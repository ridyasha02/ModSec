# src/mb_client_plain.py
import os
import logging
from datetime import datetime
from pymodbus.client import ModbusTcpClient

# -------- paths --------
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOG_PATH = os.path.join(BASE_DIR, "logs", "plain.log")

os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s %(message)s"
)
log = logging.getLogger("plain_client")

SERVER_IP = "127.0.0.1"
SERVER_PORT = 15020   # direct to Modbus server

def log_event(kind, msg, **extra):
    entry = {"kind": kind, "msg": msg}
    entry.update(extra)
    log.info(entry)

def run_client():
    client = ModbusTcpClient(SERVER_IP, port=SERVER_PORT)
    if not client.connect():
        print("[Client] Failed to connect to Modbus server")
        return

    print(f"[Client] Connected directly to Modbus server at {SERVER_IP}:{SERVER_PORT}")
    log_event("INFO", "client_connected", server=f"{SERVER_IP}:{SERVER_PORT}")

    # ---- Request 1: Read holding registers 0–1 ----
    print("[Client] Read holding registers [0..1]")
    rr = client.read_holding_registers(0, 2, unit=1)
    if rr.isError():
        print("Read error:", rr)
        log_event("ERROR", "read_failed", fc=3, addr=0, count=2, error=str(rr))
    else:
        print("Registers:", rr.registers)
        log_event("REQUEST", "read_holding", fc=3, addr=0, count=2)
        log_event("RESPONSE", "read_holding", values=rr.registers)

    # ---- Request 2: Try a write (FC=6) ----
    print("[Client] Writing single register 0 = 999 (still plaintext)")
    wr = client.write_register(0, 999, unit=1)
    if wr.isError():
        print("Write error:", wr)
        log_event("ERROR", "write_failed", fc=6, addr=0, value=999, error=str(wr))
    else:
        log_event("REQUEST", "write_single", fc=6, addr=0, value=999)
        log_event("RESPONSE", "write_single", status="ok")

    # ---- Verify again ----
    print("[Client] Read holding registers [0..1] again")
    rr2 = client.read_holding_registers(0, 2, unit=1)
    if rr2.isError():
        print("Read error:", rr2)
        log_event("ERROR", "read_failed_2", fc=3, addr=0, count=2, error=str(rr2))
    else:
        print("Registers after write:", rr2.registers)
        log_event("REQUEST", "read_holding_2", fc=3, addr=0, count=2)
        log_event("RESPONSE", "read_holding_2", values=rr2.registers)

    client.close()
    log_event("INFO", "client_disconnected")
    print("[Client] Done. Check logs/plain.log and Wireshark.")

if __name__ == "__main__":
    run_client()
