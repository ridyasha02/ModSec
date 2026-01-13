import socket
import threading
import yaml
import struct
import logging
import os

from crypto import (
    PSKEntry,
    build_client_hello,
    client_process_server_resp,
    Session,
)

# ------------------ Config & Logging ------------------

# BASE_DIR = E:\ModSec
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
log = logging.getLogger("csp")

# Network config (support both csp_host / csp_listen_host naming)
net = cfg["network"]
CSP_HOST = net.get("csp_host", net.get("csp_listen_host", "127.0.0.1"))
CSP_PORT = net.get("csp_port", net.get("csp_listen_port", 1502))
SSP_HOST = net.get("ssp_host", net.get("ssp_listen_host", "127.0.0.1"))
SSP_PORT = net.get("ssp_port", net.get("ssp_listen_port", 16002))

# PSK config
PSK = PSKEntry(
    id=cfg["psk"]["id"],
    key=bytes.fromhex(cfg["psk"]["key_hex"]),
)

policy = cfg.get("policy", {})
allowed_fcs = set(policy.get("allow_functions", []))
denied_fcs = set(policy.get("deny_functions", []))


# ------------------ Helpers ------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed")
        buf += chunk
    return buf


def read_mbap_adu(sock: socket.socket) -> bytes:
    """Read full Modbus TCP ADU: MBAP(7) + PDU."""
    mbap = recv_exact(sock, 7)
    length = int.from_bytes(mbap[4:6], "big")  # includes Unit ID + PDU
    rest = recv_exact(sock, length - 1)        # PDU (+ maybe more)
    return mbap + rest


def get_fc(adu: bytes) -> int | None:
    """Function code = first byte of PDU => adu[7]."""
    return adu[7] if len(adu) > 7 else None


def build_exception_response(request_adu: bytes) -> bytes:
    """
    Build a valid Modbus exception response:
    - Same Transaction ID / Protocol ID / Unit ID
    - Function code | 0x80
    - Exception code 0x01 (Illegal Function)
    """
    if len(request_adu) < 8:
        return request_adu  # fallback

    transaction_id = request_adu[0:2]
    protocol_id = request_adu[2:4]
    unit_id = request_adu[6:7]
    fc = request_adu[7]

    exc_pdu = bytes([fc | 0x80, 0x01])  # Illegal Function
    length = (1 + len(exc_pdu)).to_bytes(2, "big")  # unit(1) + pdu

    mbap = transaction_id + protocol_id + length + unit_id
    return mbap + exc_pdu


# ------------------ Client Handler ------------------

def handle_client(client_sock: socket.socket, addr):
    log.info({"event": "connect", "side": "csp", "peer": str(addr)})
    print(f"[CSP] Client connected from {addr}")

    try:
        # Connect to SSP
        ssp_sock = socket.create_connection((SSP_HOST, SSP_PORT))

        # ---------- Handshake ----------
        client_id = "client1"
        hello_bytes, nc = build_client_hello(PSK, client_id)

        # send M1 (length-prefixed)
        ssp_sock.sendall(struct.pack("!I", len(hello_bytes)) + hello_bytes)

        # recv M2
        m2_len = struct.unpack("!I", recv_exact(ssp_sock, 4))[0]
        m2 = recv_exact(ssp_sock, m2_len)

        ok, sk = client_process_server_resp(PSK, client_id, nc, m2)
        if not ok:
            log.error({"event": "handshake_failed", "side": "csp"})
            client_sock.close()
            ssp_sock.close()
            return

        session = Session(sk, issuer="client1")
        log.info({"event": "handshake_ok", "side": "csp", "peer": str(addr)})

        # ---------- Data loop ----------
        while True:
            try:
                adu = read_mbap_adu(client_sock)
            except ConnectionError:
                break

            fc = get_fc(adu)
            log.info({"event": "CSP_IN", "fc": fc})
            # Policy: block some function codes
            if fc in denied_fcs or (allowed_fcs and fc not in allowed_fcs):
                log.warning({"event": "blocked_fc", "fc": fc})
                exc_resp = build_exception_response(adu)
                client_sock.sendall(exc_resp)
                continue

            # Encrypt and send to SSP
            cose = session.encrypt_pdu(adu)
            ssp_sock.sendall(struct.pack("!I", len(cose)) + cose)
            log.info({"event": "CSP_OUT", "len": len(cose)})

            # Get encrypted response from SSP
            hdr = recv_exact(ssp_sock, 4)
            resp_len = struct.unpack("!I", hdr)[0]
            resp_cose = recv_exact(ssp_sock, resp_len)

            try:
                resp_adu = session.decrypt_pdu(resp_cose, expected_iss="SSP")
            except Exception as e:
                log.warning({"event": "decrypt_fail", "side": "csp", "error": str(e)})
                break

            client_sock.sendall(resp_adu)

    except Exception as e:
        log.exception("CSP handler error: %s", e)
    finally:
        try:
            client_sock.close()
        except:
            pass
        log.info({"event": "disconnect", "side": "csp", "peer": str(addr)})
        print(f"[CSP] Client disconnected: {addr}")


# ------------------ Main ------------------

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((CSP_HOST, CSP_PORT))
    s.listen(5)
    print(f"[CSP] Listening on {CSP_HOST}:{CSP_PORT} (SECURE MODE)")
    log.info({"event": "csp_start", "listen": f"{CSP_HOST}:{CSP_PORT}"})

    try:
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    finally:
        s.close()


if __name__ == "__main__":
    main()
