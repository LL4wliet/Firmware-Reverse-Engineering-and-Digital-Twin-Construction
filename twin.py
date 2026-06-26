"""
m340_twin/twin.py

Schneider Electric Modicon M340 Digital Twin
Entry point — wires all components together.

Architecture derived from firmware subsystem analysis:
  14 subsystems identified -> 4 modeled in this prototype:
  1. VxWorks kernel (task scheduler, msgQ, semaphores)
  2. PLC scan cycle (plc_scan_cycle @ 0x00437374)
  3. Modbus TCP server (ModbusFC125 handler chain)
  4. I/O image (process data table)

Usage:
    python twin.py                    # start twin on port 502
    python twin.py --port 5020        # alternate port (non-root)
    python twin.py --test             # run self-test and exit
"""

import argparse
import logging
import signal
import sys
import time
import threading
import struct

from vxworks_kernel import VxWorksKernel, TASK_PRIORITY
from plc_runtime    import PLCScanCycle, IOImage, PLCState
from modbus_server  import ModbusTCPServer, M340DeviceIdentity

# ─────────────────────────────────────────────────────────────
#  Logging setup
# ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("m340_twin")


# ─────────────────────────────────────────────────────────────
#  Sample application logic (the PLC program)
#  In a real deployment this would be the Unity Pro compiled
#  application. Here we implement a simple demo logic.
# ─────────────────────────────────────────────────────────────
def sample_app_logic(io: IOImage, cycle: int):
    """
    Demo PLC application logic.
    - Toggles coil 0 every 100 cycles
    - Increments register 0 every cycle
    - Mirrors discrete input 0 to coil 1
    """
    # Counter register
    current = io.get_register(0)
    io.set_register(0, (current + 1) & 0xFFFF)

    # Toggle heartbeat coil every 100 cycles
    if cycle % 100 == 0:
        current_coil = io.get_coil(0)
        io.set_coil(0, not current_coil)

    # Mirror input 0 to output coil 1
    io.set_coil(1, io.discrete_inputs.get(0, False))


# ─────────────────────────────────────────────────────────────
#  M340 Digital Twin
# ─────────────────────────────────────────────────────────────
class M340DigitalTwin:
    """
    Schneider Electric Modicon M340 Digital Twin.

    Firmware-grounded behavioral model constructed from:
    - Static analysis of VxWorks 6.4 ARM binary
    - 9,296 functions recovered, 14 subsystems identified
    - Key functions: plc_scan_cycle, plc_io_update,
      plc_state_machine, ModbusFC125 handler chain
    """

    VERSION      = "1.0.0"
    DEVICE_MODEL = "BMXP342020"
    FIRMWARE_VER = "SV3.10"

    def __init__(self, modbus_port: int = 502,
                 cycle_ms: int = 10):
        logger.info("=" * 55)
        logger.info("  Modicon M340 Digital Twin v%s", self.VERSION)
        logger.info("  Model: %s  Firmware: %s",
                    self.DEVICE_MODEL, self.FIRMWARE_VER)
        logger.info("  Grounded in VxWorks 6.4 ARM firmware analysis")
        logger.info("=" * 55)

        # ── VxWorks Kernel ──────────────────────────────────
        self.kernel = VxWorksKernel()

        # ── I/O Image ───────────────────────────────────────
        self.io = IOImage()

        # ── I/O Event Queue ─────────────────────────────────
        # Models the msgQ used between IOScanning and plc_io_update
        self.io_queue = self.kernel.msgq_create(
            "io_event_queue", max_msgs=64, max_msg_len=16
        )

        # ── PLC Scan Cycle ──────────────────────────────────
        self.scan = PLCScanCycle(
            io_image=self.io,
            msg_queue=self.io_queue,
            cycle_ms=cycle_ms
        )
        self.scan.register_app_logic(sample_app_logic)

        # ── Device Identity ─────────────────────────────────
        # Values from M340 BMXP342020 firmware header
        self.device_id = M340DeviceIdentity(
            hardware_id   = 0x06010301,
            firmware_ver  = 0x030A,
            firmware_date = "2019-05-24",
            serial_number = "M340-TWIN-{}".format(
                self.DEVICE_MODEL),
            mac_address   = b'\x00\x80\xF4\xAA\xBB\xCC',
            crash_code    = 0x0000,
            msg_priority  = 0x0001,
        )

        # ── Modbus TCP Server ────────────────────────────────
        self.modbus = ModbusTCPServer(
            io_image=self.io,
            device_id=self.device_id,
            port=modbus_port
        )

        self._running = False

    def start(self):
        """
        Start all subsystems.
        Models VxWorks usrRoot task spawning subsystem tasks.
        Order matches observed task priority hierarchy.
        """
        logger.info("[twin] starting subsystems...")
        self._running = True

        # Spawn IOScanning task (priority 110)
        # Models: taskSpawn("IOScanning", ...) observed in strings
        self.kernel.task_spawn(
            name        = "IOScanning",
            priority    = TASK_PRIORITY["IOScanning"],
            entry_point = self.scan.run_forever,
            stack_size  = 16384,
        )

        # Start Modbus TCP server
        # Models: modbusServer125.c task initialization
        self.modbus.start()

        # Spawn status monitor task
        self.kernel.task_spawn(
            name        = "tSysMon",
            priority    = 200,
            entry_point = self._status_monitor,
        )

        logger.info("[twin] all subsystems started")
        logger.info("[twin] Modbus TCP listening on port %d", self.modbus.port)
        logger.info("[twin] PLC scan cycle: %dms period", self.scan.cycle_ms)

    def stop(self):
        logger.info("[twin] stopping...")
        self._running = False
        self.scan.stop()
        self.modbus.stop()
        logger.info("[twin] stopped after %d scan cycles",
                    self.scan.cycle_count)

    def _status_monitor(self):
        """
        Periodic status logging — models VxWorks tSysMon task.
        Reports scan cycle stats and Modbus request counts.
        """
        while self._running:
            time.sleep(10)
            if not self._running:
                break
            diag = self.scan.diagnostics()
            stats = self.modbus.get_stats()
            logger.info(
                "[monitor] cycles=%d last=%dus max=%dus "
                "modbus_total=%d fc125=%d",
                diag["cycle_count"],
                diag["last_cycle_time_us"],
                diag["max_cycle_time_us"],
                stats["total_requests"],
                stats["fc125_requests"],
            )

    def run_forever(self):
        """Block until interrupted."""
        try:
            while self._running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


# ─────────────────────────────────────────────────────────────
#  Self-Test Suite (for paper evaluation section)
# ─────────────────────────────────────────────────────────────
def run_self_test(port: int = 5020):
    """
    Test suite validating twin behavior against
    Modbus specification and FC125 expected responses.
    """
    import socket
    import struct

    print("\n" + "=" * 55)
    print("  M340 Digital Twin Self-Test")
    print("=" * 55)

    twin = M340DigitalTwin(modbus_port=port, cycle_ms=10)
    twin.start()
    time.sleep(0.5)  # allow startup

    passed = 0
    failed = 0

    def send_modbus(sock, fc, data, unit=1):
        """Send a Modbus TCP request, return response PDU."""
        tid = 1
        pdu = bytes([fc]) + data
        mbap = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        if len(resp) < 8:
            return None
        return resp[7:]  # skip MBAP + unit_id + fc

    def test(name, condition):
        nonlocal passed, failed
        status = "PASS" if condition else "FAIL"
        print("  [{}] {}".format(status, name))
        if condition:
            passed += 1
        else:
            failed += 1

    try:
        sock = socket.socket()
        sock.connect(("127.0.0.1", port))
        sock.settimeout(3.0)

        # ── FC03: Read holding registers ──────────────────
        # Write a value first, then read it back
        pdu = bytes([0x06]) + struct.pack(">HH", 100, 0xABCD)
        mbap = struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        sock.recv(256)

        resp = send_modbus(sock, 0x03, struct.pack(">HH", 100, 1))
        # send_modbus returns resp[7:] = FC(1)+byte_count(1)+data(2)
        # resp[0]=FC=0x03, resp[1]=byte_count=2, resp[2:4]=register value
        val  = struct.unpack(">H", resp[2:4])[0] if resp and len(resp) >= 4 else None
        test("FC03 read holding register", val == 0xABCD)

        # ── FC01: Read coils ──────────────────────────────
        pdu = bytes([0x05]) + struct.pack(">HH", 5, 0xFF00)
        mbap = struct.pack(">HHHB", 2, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        sock.recv(256)

        resp = send_modbus(sock, 0x01, struct.pack(">HH", 5, 1))
        test("FC01 read coil after FC05 write", resp and resp[0] & 0x01)

        # ── FC05: Write coil exception (bad value) ────────
        pdu = bytes([0x05]) + struct.pack(">HH", 0, 0x1234)
        mbap = struct.pack(">HHHB", 3, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        test("FC05 exception on invalid value",
             len(resp) >= 8 and resp[7] & 0x80)

        # ── FC125: readHardwareId ─────────────────────────
        pdu = bytes([0x7D, 0x01])  # FC125, sub=readHardwareId
        mbap = struct.pack(">HHHB", 4, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        # Response: MBAP(7) + FC(1) + subCmd(1) + len(1) + hwid(4) + ver(2)
        test("FC125 readHardwareId response received",
             len(resp) >= 14 and resp[7] == 0x7D)

        hw_id = struct.unpack(">I", resp[10:14])[0] if len(resp) >= 14 else 0
        test("FC125 hardwareId == 0x06010301", hw_id == 0x06010301)

        # ── FC125: readCrashCode ──────────────────────────
        pdu = bytes([0x7D, 0x04])
        mbap = struct.pack(">HHHB", 5, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        test("FC125 readCrashCode response received",
             len(resp) >= 10 and resp[7] == 0x7D)

        crash = struct.unpack(">H", resp[10:12])[0] if len(resp) >= 12 else 0xFFFF
        test("FC125 crashCode == 0x0000 (no crash)", crash == 0x0000)

        # ── FC125: readSerialAndMac ───────────────────────
        pdu = bytes([0x7D, 0x02])
        mbap = struct.pack(">HHHB", 6, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        test("FC125 readSerialAndMac response received",
             len(resp) >= 10 and resp[7] == 0x7D)

        # ── FC125: unknown sub-command -> exception ────────
        pdu = bytes([0x7D, 0xFF])
        mbap = struct.pack(">HHHB", 7, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        test("FC125 unknown sub-cmd -> exception",
             len(resp) >= 8 and resp[7] == (0x7D | 0x80))

        # ── Unknown FC -> exception ────────────────────────
        pdu = bytes([0x44])  # invalid FC
        mbap = struct.pack(">HHHB", 8, 0, len(pdu) + 1, 1)
        sock.sendall(mbap + pdu)
        resp = sock.recv(256)
        test("Unknown FC -> exception",
             len(resp) >= 8 and resp[7] == (0x44 | 0x80))

        # ── Scan cycle running ────────────────────────────
        time.sleep(0.2)
        test("Scan cycle running (count > 0)",
             twin.scan.cycle_count > 0)

        # ── Scan cycle counter increments ─────────────────
        c1 = twin.scan.cycle_count
        time.sleep(0.1)
        c2 = twin.scan.cycle_count
        test("Scan cycle counter increments", c2 > c1)

        sock.close()

    except Exception as e:
        print("  [ERROR] Test failed with exception: {}".format(e))
        failed += 1

    finally:
        twin.stop()

    print()
    print("  Results: {}/{} passed".format(passed, passed + failed))
    print("=" * 55 + "\n")
    return failed == 0


# ─────────────────────────────────────────────────────────────
#  Entry Point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Modicon M340 Digital Twin"
    )
    parser.add_argument("--port",  type=int, default=502,
                        help="Modbus TCP port (default: 502)")
    parser.add_argument("--cycle", type=int, default=10,
                        help="PLC scan cycle ms (default: 10)")
    parser.add_argument("--test",  action="store_true",
                        help="Run self-test and exit")
    parser.add_argument("--debug", action="store_true",
                        help="Enable debug logging")
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.test:
        success = run_self_test(port=5020)
        sys.exit(0 if success else 1)

    twin = M340DigitalTwin(modbus_port=args.port,
                           cycle_ms=args.cycle)

    def _sighandler(sig, frame):
        logger.info("[twin] shutdown signal received")
        twin.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sighandler)
    signal.signal(signal.SIGTERM, _sighandler)

    twin.start()
    twin.run_forever()
