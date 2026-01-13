# src/dashboard/modsec_helpers.py
import os, socket, struct, cbor2
import src.crypto as core_modsec # assume top-level import path; if import issue, adjust

def capture_sample_ciphertext(cfg, payload=None, just_return=False):
    """
    If payload is None, try to read last captured ciphertext saved at BASE_DIR/sample_cipher.bin.
    Otherwise, build a COSE-encrypted sample using PSK from config (local simulation).
    """
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    sample_path = os.path.join(base, "sample_cipher.bin")
    # If payload None and sample exists -> send it (replay)
    if payload is None:
        if not os.path.exists(sample_path):
            raise FileNotFoundError("No sample_cipher.bin found. Generate with aes_demo.")
        data = open(sample_path,"rb").read()
        # For demo, try to send to SSP (cfg has ssp port)
        ssp_host = cfg["network"]["ssp_listen_host"]
        ssp_port = cfg["network"]["ssp_listen_port"]
        s = socket.socket()
        s.connect((ssp_host, ssp_port))
        s.sendall(struct.pack("!I", len(data)) + data)
        s.close()
        return "replayed"
    # Otherwise build a sample using PSK and return bytes base64
    psk = bytes.fromhex(cfg["psk"]["key_hex"])
    psk_entry = core_modsec.PSKEntry(id=cfg["psk"]["id"], key=psk)
    # Create temporary handshake -> derive SK (use client_hello/server_resp locally)
    m1, nc = core_modsec.build_client_hello(psk_entry, "client1_demo")
    ok, m2, sk = core_modsec.handle_client_hello_and_build_server_resp(psk_entry, m1, "SSP_demo")
    session = core_modsec.Session(sk, issuer="client1_demo")
    if isinstance(payload, str):
        payload = payload.encode()
    cose = session.encrypt_pdu_cose(payload, iss="client1_demo")
    # save sample
    open(sample_path,"wb").write(cose)
    if just_return:
        return {"sample_len":len(cose)}
    return "saved"
