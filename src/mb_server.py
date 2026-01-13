import asyncio, logging
from pymodbus.server import StartAsyncTcpServer
from pymodbus.datastore import ModbusSlaveContext, ModbusServerContext, ModbusSequentialDataBlock

logging.basicConfig()
log = logging.getLogger()
log.setLevel(logging.INFO)

async def run_server():
    store = ModbusSlaveContext(
        di=ModbusSequentialDataBlock(0, [17]*200),
        co=ModbusSequentialDataBlock(0, [17]*200),
        hr=ModbusSequentialDataBlock(0, [17]*200),
        ir=ModbusSequentialDataBlock(0, [17]*200),
    )
    ctx = ModbusServerContext(slaves=store, single=True)
    print("Modbus server on 127.0.0.1:15020 (PLC)")
    await StartAsyncTcpServer(context=ctx, address=("127.0.0.1", 15020))

if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        print("Server stopped")
