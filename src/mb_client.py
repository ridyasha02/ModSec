from pymodbus.client import ModbusTcpClient

def run_client():
    client = ModbusTcpClient("127.0.0.1", port=1502)
    if not client.connect():
        print("Failed to connect to CSP")
        return
    print("[Client] Connected to CSP at 127.0.0.1:1502")

    print("[Client] Read holding registers 0-1")
    rr = client.read_holding_registers(0, 2, unit=1)
    print("Read Result:", rr if rr.isError() else rr.registers)

    print("[Client] Attempt write single register (should be blocked in both modes)")
    wr = client.write_register(0, 999, unit=1)
    print("Write Result:", wr)

    print("[Client] Read holding registers 0-1 again")
    rr2 = client.read_holding_registers(0, 2, unit=1)
    print("Read2 Result:", rr2 if rr2.isError() else rr2.registers)

    client.close()

if __name__ == "__main__":
    run_client()
