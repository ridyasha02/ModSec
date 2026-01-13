import socket
import threading
import yaml
import struct
import logging
import os

from crypto import (
    PSKEntry,
    handle_client_hello_and_build_server_resp,
    Session,
)

# ------------------ Config & Logging ------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(BASE_DIR, "configs", "config.yaml")

if not os.path.exists(CFG_PATH):
    raise FileNotFoundError(f"Config file missing: {CFG_PATH}")

with open(CFG_PATH, "r") as f:
    cfg = yaml.safe_load(f)

logfile = cfg["logging"]["logfile"]
log_path = os.path.join(BASE_DIR, logfile)
log_dir = os.path.dirname(log_path)
if log_dir and not os.path.exists(log_dir):
    os.makedirs(log_dir, exist_ok=True)

logging.basicConfig(
    filename=log_path,
    level=getattr(logging, cfg["logging"]["level"].upper(), logging.INFO),
    format="%(asctime)s %(message)s",
)
log = logging.getLogger("ssp")

net = cfg["network"]
SSP_HOST = net.get("ssp_host", net.get("ssp_listen_host", "127.0.0.1"))
SSP_PORT = net.get("ssp_port", net.get("ssp_listen_port", 16002))
PLC_HOST = net.get("modbus_server_host", "127.0.0.1")
PLC_PORT = net.get("modbus_server_port", 15020)

PSK = PSKEntry(
    id=cfg["psk"]["id"],
    key=bytes.fromhex(cfg["psk"]["key_hex"]),
)


# ------------------ Helpers ------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed")
        buf += chunk
    return buf


# ------------------ Handler ------------------

def handle_csp(csp_sock: socket.socket, addr):
    log.info({"event": "connect", "side": "ssp", "peer": str(addr)})
    print(f"[SSP] CSP connected from {addr}")

    try:
        # ---- Handshake: receive M1 ----
        m1_len = struct.unpack("!I", recv_exact(csp_sock, 4))[0]
        m1 = recv_exact(csp_sock, m1_len)

        ok, m2, sk = handle_client_hello_and_build_server_resp(PSK, m1, "SSP")
        if not ok:
            log.error({"event": "handshake_failed", "side": "ssp"})
            csp_sock.close()
            return

        csp_sock.sendall(struct.pack("!I", len(m2)) + m2)
        session = Session(sk, issuer="SSP")
        log.info({"event": "handshake_ok", "side": "ssp", "peer": str(addr)})

        # Connect to Modbus PLC
        plc_sock = socket.create_connection((PLC_HOST, PLC_PORT))
        log.info({"event": "plc_connect", "host": PLC_HOST, "port": PLC_PORT})
        print(f"[SSP] Connected to PLC at {PLC_HOST}:{PLC_PORT}")

        while True:
            # Read encrypted frame from CSP
            try:
                hdr = recv_exact(csp_sock, 4)
            except ConnectionError:
                break

            frame_len = struct.unpack("!I", hdr)[0]
            cose = recv_exact(csp_sock, frame_len)

            try:
                adu = session.decrypt_pdu(cose, expected_iss="client1")
            except Exception as e:
                log.warning({"event": "decrypt_fail", "side": "ssp", "error": str(e)})
                continue

            log.info({"event": "SSP_IN", "len": len(adu)})

            # Forward plaintext ADU to PLC
            plc_sock.sendall(adu)

            # Receive response from PLC: MBAP(7) + body
            mbap = recv_exact(plc_sock, 7)
            length = int.from_bytes(mbap[4:6], "big")
            body = recv_exact(plc_sock, length - 1)
            resp_adu = mbap + body

            log.info({"event": "SSP_OUT", "len": len(resp_adu)})

            # Encrypt and send back
            resp_cose = session.encrypt_pdu(resp_adu)
            csp_sock.sendall(struct.pack("!I", len(resp_cose)) + resp_cose)

    except Exception as e:
        log.exception("SSP handler error: %s", e)
    finally:
        try:
            csp_sock.close()
        except:
            pass
        log.info({"event": "disconnect", "side": "ssp", "peer": str(addr)})
        print(f"[SSP] CSP disconnected: {addr}")


# ------------------ Main ------------------

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((SSP_HOST, SSP_PORT))
    s.listen(5)
    print(f"[SSP] Listening on {SSP_HOST}:{SSP_PORT} (SECURE MODE)")
    log.info({"event": "ssp_start", "listen": f"{SSP_HOST}:{SSP_PORT}"})

    try:
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_csp, args=(conn, addr), daemon=True)
            t.start()
    finally:
        s.close()


if __name__ == "__main__":
    main()
