import os
import time
import cbor2
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ============================================================
# CONSTANTS
# ============================================================

AES_KEY_LEN = 16      # 128-bit AES key per epoch
IV_LEN = 12           # AES-GCM nonce length
HMAC_TRUNC = 16       # Used in handshake auth
EPOCH_SECONDS = 5     # 🔥 KEY ROTATION INTERVAL
# ============================================================

def _rand(n): 
    return os.urandom(n)

def _hkdf(material: bytes, info: bytes = b"modsec-session", length: int = AES_KEY_LEN):
    hk = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hk.derive(material)

def _hmac_trunc(key: bytes, data: bytes, outlen: int = HMAC_TRUNC) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()[:outlen]

@dataclass
class PSKEntry:
    id: str
    key: bytes


# ============================================================
#  🔐 HANDSHAKE — MUTUAL PSK AUTH + HKDF MASTER KEY
# ============================================================

def build_client_hello(psk: PSKEntry, client_id: str):
    nc = _rand(16)
    mac = _hmac_trunc(psk.key, client_id.encode() + nc)
    return cbor2.dumps([nc, client_id, mac]), nc

def handle_client_hello_and_build_server_resp(psk: PSKEntry, hello_bytes: bytes, server_id: str):
    """
    Validates ClientHello → returns (ok, ServerHello, master_key)
    """
    try:
        nc, idc, macc = cbor2.loads(hello_bytes)
    except Exception:
        return False, None, None

    # Verify client MAC
    if _hmac_trunc(psk.key, idc.encode() + nc) != macc:
        return False, None, None

    # Build ServerHello
    ns = _rand(16)
    macs = _hmac_trunc(psk.key, idc.encode() + nc + server_id.encode() + ns)
    resp = cbor2.dumps([server_id, ns, macs])

    # Master session key
    session_key = _hkdf(psk.key + nc + ns)

    return True, resp, session_key

def client_process_server_resp(psk: PSKEntry, client_id: str, nc: bytes, resp_bytes: bytes):
    """
    Client validates ServerHello → returns (ok, master_key)
    """
    try:
        server_id, ns, macs = cbor2.loads(resp_bytes)
    except Exception:
        return False, None

    expected = _hmac_trunc(psk.key, client_id.encode() + nc + server_id.encode() + ns)
    if expected != macs:
        return False, None

    session_key = _hkdf(psk.key + nc + ns)
    return True, session_key


# ============================================================
#  🔐 COSE WRAPPER (protected header, unprotected header, ciphertext)
# ============================================================

def _build_cose(protected: dict, unprotected: dict, ciphertext: bytes) -> bytes:
    prot_b = cbor2.dumps(protected)
    return cbor2.dumps([prot_b, unprotected, ciphertext])

def _parse_cose(cbor_bytes: bytes):
    prot_b, unprot, ct = cbor2.loads(cbor_bytes)
    protected = cbor2.loads(prot_b)
    return protected, unprot, ct


# ============================================================
#  🔐 SESSION WITH AES-GCM KEY ROTATION EVERY 5 SECONDS
# ============================================================

class Session:
    """
    A secure communication session:
      • master_key from handshake
      • derived AES-GCM sub-key rotates every 5 seconds
      • COSE protected headers
      • replay protection using sequence numbers
    """

    def __init__(self, session_key: bytes, issuer: str):
        # Master key derived ONCE during handshake
        self.master_key = session_key[:AES_KEY_LEN]

        # Runtime key data
        self.current_epoch = None
        self.aesgcm = None

        # Replay prevention
        self.seq_send = 0
        self.seq_recv = -1

        self.issuer = issuer

    # --------------------------------------------------------
    # 🔄 KEY ROTATION: derive AES-GCM key from MASTER KEY + EPOCH
    # --------------------------------------------------------
    def _get_epoch_key(self):
        """
        Every 5 seconds, derive a new AES-GCM key:
            epoch = floor(time / 5)
            sub_key = HKDF(master_key || epoch)
        """
        now_epoch = int(time.time() // EPOCH_SECONDS)

        if self.aesgcm is None or now_epoch != self.current_epoch:
            epoch_bytes = now_epoch.to_bytes(8, "big")

            sub_key = _hkdf(self.master_key + epoch_bytes)

            # AES-GCM uses 128-bit key here
            actual_key = sub_key[:AES_KEY_LEN]

            self.aesgcm = AESGCM(actual_key)
            self.current_epoch = now_epoch

        return self.aesgcm

    # --------------------------------------------------------
    #  🔐 ENCRYPT PDU
    # --------------------------------------------------------
    def encrypt_pdu(self, pdu: bytes):
        aesgcm = self._get_epoch_key()

        seq = self.seq_send
        self.seq_send += 1

        iv = _rand(IV_LEN)

        protected = {
            "alg": "AES-GCM",
            "epoch": self.current_epoch,
        }
        unprotected = {
            "iv": iv,
            "seq": seq,
            "iss": self.issuer,
        }

        aad = cbor2.dumps(protected) + cbor2.dumps(unprotected)

        ct = aesgcm.encrypt(iv, pdu, aad)

        return _build_cose(protected, unprotected, ct)

    # --------------------------------------------------------
    #  🔐 DECRYPT PDU
    # --------------------------------------------------------
    def decrypt_pdu(self, cose_bytes: bytes, expected_iss: str):
        protected, unprotected, ct = _parse_cose(cose_bytes)

        if protected.get("alg", "").upper() not in ("AES-GCM", "AESGCM"):
            raise ValueError("Unexpected algorithm")

        iv = unprotected["iv"]
        seq = unprotected["seq"]
        iss = unprotected["iss"]
        epoch_in_msg = protected.get("epoch")

        # Replay protection
        if seq <= self.seq_recv:
            raise ValueError("Replay detected / sequence rollback")

        if iss != expected_iss:
            raise ValueError("Issuer mismatch")

        if epoch_in_msg is None:
            raise ValueError("Missing epoch in header")

        # derive epoch-specific subkey
        epoch_bytes = int(epoch_in_msg).to_bytes(8, "big")
        sub_key = _hkdf(self.master_key + epoch_bytes)
        aesgcm = AESGCM(sub_key[:AES_KEY_LEN])

        aad = cbor2.dumps(protected) + cbor2.dumps(unprotected)

        pt = aesgcm.decrypt(iv, ct, aad)

        # Update last accepted sequence number
        self.seq_recv = seq

        return pt
