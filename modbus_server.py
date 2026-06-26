"""
m340_twin/modbus_server.py

Modbus TCP server modeled from M340 firmware analysis.

Evidence basis:
  - modbusServer125.c (source file string in binary)
  - ModbusFC125 class (C++ mangled symbols):
      _ZN11ModbusFC12517process125CommandEP7MBAPMSG
      _ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG
      _ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi
      _ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi
      _ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi
      _ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi
  - MBAPMSG structure inferred from parameter types
  - "Error sending modbus125 response" error string
  - SerLinkMgr::ModbusVarReset — serial link Modbus reset
  - Standard Modbus TCP: port 502
"""

import socket
import struct
import threading
import logging
import time
from dataclasses import dataclass
from typing import Optional, Dict, Tuple

logger = logging.getLogger("modbus_server")

# ─────────────────────────────────────────────────────────────
#  Modbus Constants
# ─────────────────────────────────────────────────────────────
MODBUS_PORT         = 502
MODBUS_MAX_PDU      = 253
MODBUS_MBAP_LEN     = 7   # Transaction ID(2) + Protocol(2) + Length(2) + Unit ID(1)

# Standard Function Codes
FC_READ_COILS           = 0x01
FC_READ_DISCRETE_INPUTS = 0x02
FC_READ_HOLDING_REGS    = 0x03
FC_READ_INPUT_REGS      = 0x04
FC_WRITE_SINGLE_COIL    = 0x05
FC_WRITE_SINGLE_REG     = 0x06
FC_WRITE_MULTI_COILS    = 0x0F
FC_WRITE_MULTI_REGS     = 0x10

# FC125 — Schneider proprietary (0x7D)
# Found via C++ symbol strings in firmware:
# _ZN11ModbusFC12517process125CommandEP7MBAPMSG
FC_125                  = 0x7D

# FC125 sub-commands inferred from method names
FC125_READ_HARDWARE_ID  = 0x01  # readHardwardId
FC125_READ_SERIAL_MAC   = 0x02  # readSerialAndMac
FC125_LOAD_SERIAL       = 0x03  # loadSerialNumber
FC125_READ_CRASH_CODE   = 0x04  # readCrashCode
FC125_GET_MSG_PRIORITY  = 0x05  # getMsgPriority

# Exception codes
EX_ILLEGAL_FUNCTION     = 0x01
EX_ILLEGAL_DATA_ADDRESS = 0x02
EX_ILLEGAL_DATA_VALUE   = 0x03
EX_DEVICE_FAILURE       = 0x04


# ─────────────────────────────────────────────────────────────
#  MBAP Header (Modbus Application Protocol)
#  MBAPMSG structure inferred from FC125 parameter types
# ─────────────────────────────────────────────────────────────
@dataclass
class MBAPHeader:
    transaction_id : int  # 2 bytes — echoed back
    protocol_id    : int  # 2 bytes — always 0x0000
    length         : int  # 2 bytes — remaining bytes
    unit_id        : int  # 1 byte  — slave address


# ─────────────────────────────────────────────────────────────
#  Device Identity
#  Values modeled from M340 BMXP342020 hardware
#  FC125 exposes these via readHardwardId and readSerialAndMac
# ─────────────────────────────────────────────────────────────
@dataclass
class M340DeviceIdentity:
    hardware_id    : int   = 0x06010301  # from fw.ini: HardwareId=0x06010301
    firmware_ver   : int   = 0x030A      # Version 3.10 from firmware header
    firmware_date  : str   = "2019-05-24"
    serial_number  : str   = "M340-TWIN-0001"
    mac_address    : bytes = b'\x00\x80\xF4\x01\x02\x03'  # Schneider OUI
    crash_code     : int   = 0x0000      # last crash code (0 = no crash)
    msg_priority   : int   = 0x0001      # default message priority


# ─────────────────────────────────────────────────────────────
#  Modbus TCP Server
# ─────────────────────────────────────────────────────────────
class ModbusTCPServer:
    """
    Modbus TCP server implementing standard FCs plus FC125.
    Grounded in M340 firmware analysis — FC125 handler chain
    identified via C++ symbol strings in binary.
    """

    def __init__(self, io_image,  # PLCIOImage from plc_runtime
                 device_id: M340DeviceIdentity = None,
                 host: str = "0.0.0.0",
                 port: int = MODBUS_PORT):
        self.io        = io_image
        self.device    = device_id or M340DeviceIdentity()
        self.host      = host
        self.port      = port
        self._server   = None
        self._running  = False
        self._lock     = threading.Lock()
        self._clients  : Dict[str, socket.socket] = {}

        # Request statistics (for evaluation section of paper)
        self.stats = {
            "total_requests"   : 0,
            "fc01_requests"    : 0,
            "fc02_requests"    : 0,
            "fc03_requests"    : 0,
            "fc04_requests"    : 0,
            "fc05_requests"    : 0,
            "fc06_requests"    : 0,
            "fc15_requests"    : 0,
            "fc16_requests"    : 0,
            "fc125_requests"   : 0,
            "error_responses"  : 0,
            "unknown_fc"       : 0,
        }

    def start(self):
        self._running = True
        t = threading.Thread(target=self._serve, daemon=True,
                             name="ModbusTCPServer")
        t.start()
        logger.info("[modbus] server started on %s:%d", self.host, self.port)

    def stop(self):
        self._running = False
        if self._server:
            self._server.close()
        logger.info("[modbus] server stopped")

    def _serve(self):
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.host, self.port))
        self._server.listen(5)
        self._server.settimeout(1.0)

        while self._running:
            try:
                conn, addr = self._server.accept()
                client_key = "{}:{}".format(*addr)
                logger.info("[modbus] client connected: %s", client_key)
                with self._lock:
                    self._clients[client_key] = conn
                t = threading.Thread(
                    target=self._handle_client,
                    args=(conn, addr, client_key),
                    daemon=True,
                    name="ModbusClient-{}".format(client_key)
                )
                t.start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    logger.error("[modbus] accept error: %s", e)

    def _handle_client(self, conn: socket.socket,
                        addr: tuple, client_key: str):
        conn.settimeout(30.0)
        try:
            while self._running:
                # Read MBAP header (7 bytes)
                header_data = self._recv_exact(conn, MODBUS_MBAP_LEN)
                if not header_data:
                    break

                tid, pid, length, uid = struct.unpack(">HHHB", header_data)
                header = MBAPHeader(tid, pid, length, uid)

                # Read PDU
                pdu_len = length - 1  # subtract unit_id byte
                if pdu_len <= 0 or pdu_len > MODBUS_MAX_PDU:
                    logger.warning("[modbus] invalid PDU length: %d", pdu_len)
                    break

                pdu = self._recv_exact(conn, pdu_len)
                if not pdu:
                    break

                self.stats["total_requests"] += 1
                response_pdu = self._process_pdu(header, pdu)

                # Build response MBAP
                resp_len = len(response_pdu) + 1  # +1 for unit_id
                response = struct.pack(">HHHB", tid, 0, resp_len, uid)
                response += response_pdu

                try:
                    conn.sendall(response)
                except Exception as e:
                    # Models "Error sending modbus125 response" string
                    logger.error("[modbus] send error: %s", e)
                    break

        except socket.timeout:
            logger.debug("[modbus] client timeout: %s", client_key)
        except Exception as e:
            logger.error("[modbus] client error %s: %s", client_key, e)
        finally:
            conn.close()
            with self._lock:
                self._clients.pop(client_key, None)
            logger.info("[modbus] client disconnected: %s", client_key)

    def _recv_exact(self, conn: socket.socket,
                    n: int) -> Optional[bytes]:
        data = b''
        while len(data) < n:
            try:
                chunk = conn.recv(n - len(data))
                if not chunk:
                    return None
                data += chunk
            except Exception:
                return None
        return data

    def _process_pdu(self, header: MBAPHeader, pdu: bytes) -> bytes:
        """Route PDU to appropriate function code handler."""
        if not pdu:
            return self._exception(0, EX_ILLEGAL_FUNCTION)

        fc = pdu[0]

        if fc == FC_READ_COILS:
            self.stats["fc01_requests"] += 1
            return self._fc01_read_coils(pdu[1:])
        elif fc == FC_READ_DISCRETE_INPUTS:
            self.stats["fc02_requests"] += 1
            return self._fc02_read_discrete(pdu[1:])
        elif fc == FC_READ_HOLDING_REGS:
            self.stats["fc03_requests"] += 1
            return self._fc03_read_holding(pdu[1:])
        elif fc == FC_READ_INPUT_REGS:
            self.stats["fc04_requests"] += 1
            return self._fc04_read_input(pdu[1:])
        elif fc == FC_WRITE_SINGLE_COIL:
            self.stats["fc05_requests"] += 1
            return self._fc05_write_coil(pdu[1:])
        elif fc == FC_WRITE_SINGLE_REG:
            self.stats["fc06_requests"] += 1
            return self._fc06_write_reg(pdu[1:])
        elif fc == FC_WRITE_MULTI_COILS:
            self.stats["fc15_requests"] += 1
            return self._fc15_write_coils(pdu[1:])
        elif fc == FC_WRITE_MULTI_REGS:
            self.stats["fc16_requests"] += 1
            return self._fc16_write_regs(pdu[1:])
        elif fc == FC_125:
            self.stats["fc125_requests"] += 1
            return self._fc125_process_command(pdu[1:])
        else:
            self.stats["unknown_fc"] += 1
            logger.warning("[modbus] unknown FC: 0x%02x", fc)
            return self._exception(fc, EX_ILLEGAL_FUNCTION)

    # ── Standard Function Code Handlers ──────────────────────

    def _fc01_read_coils(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_READ_COILS, EX_ILLEGAL_DATA_VALUE)
        start, count = struct.unpack(">HH", data[:4])
        if count > 2000:
            return self._exception(FC_READ_COILS, EX_ILLEGAL_DATA_VALUE)
        byte_count = (count + 7) // 8
        coil_bytes = bytearray(byte_count)
        for i in range(count):
            if self.io.get_coil(start + i):
                coil_bytes[i // 8] |= (1 << (i % 8))
        return bytes([FC_READ_COILS, byte_count]) + bytes(coil_bytes)

    def _fc02_read_discrete(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_READ_DISCRETE_INPUTS, EX_ILLEGAL_DATA_VALUE)
        start, count = struct.unpack(">HH", data[:4])
        if count > 2000:
            return self._exception(FC_READ_DISCRETE_INPUTS, EX_ILLEGAL_DATA_VALUE)
        byte_count = (count + 7) // 8
        di_bytes = bytearray(byte_count)
        for i in range(count):
            if self.io.discrete_inputs.get(start + i, False):
                di_bytes[i // 8] |= (1 << (i % 8))
        return bytes([FC_READ_DISCRETE_INPUTS, byte_count]) + bytes(di_bytes)

    def _fc03_read_holding(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_READ_HOLDING_REGS, EX_ILLEGAL_DATA_VALUE)
        start, count = struct.unpack(">HH", data[:4])
        if count > 125:
            return self._exception(FC_READ_HOLDING_REGS, EX_ILLEGAL_DATA_VALUE)
        byte_count = count * 2
        regs = bytearray()
        for i in range(count):
            val = self.io.get_register(start + i)
            regs += struct.pack(">H", val)
        return bytes([FC_READ_HOLDING_REGS, byte_count]) + bytes(regs)

    def _fc04_read_input(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_READ_INPUT_REGS, EX_ILLEGAL_DATA_VALUE)
        start, count = struct.unpack(">HH", data[:4])
        if count > 125:
            return self._exception(FC_READ_INPUT_REGS, EX_ILLEGAL_DATA_VALUE)
        byte_count = count * 2
        regs = bytearray()
        for i in range(count):
            val = self.io.input_regs.get(start + i, 0)
            regs += struct.pack(">H", val)
        return bytes([FC_READ_INPUT_REGS, byte_count]) + bytes(regs)

    def _fc05_write_coil(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_WRITE_SINGLE_COIL, EX_ILLEGAL_DATA_VALUE)
        addr, value = struct.unpack(">HH", data[:4])
        if value not in (0x0000, 0xFF00):
            return self._exception(FC_WRITE_SINGLE_COIL, EX_ILLEGAL_DATA_VALUE)
        self.io.set_coil(addr, value == 0xFF00)
        return bytes([FC_WRITE_SINGLE_COIL]) + data[:4]

    def _fc06_write_reg(self, data: bytes) -> bytes:
        if len(data) < 4:
            return self._exception(FC_WRITE_SINGLE_REG, EX_ILLEGAL_DATA_VALUE)
        addr, value = struct.unpack(">HH", data[:4])
        self.io.set_register(addr, value)
        return bytes([FC_WRITE_SINGLE_REG]) + data[:4]

    def _fc15_write_coils(self, data: bytes) -> bytes:
        if len(data) < 5:
            return self._exception(FC_WRITE_MULTI_COILS, EX_ILLEGAL_DATA_VALUE)
        start, count, byte_count = struct.unpack(">HHB", data[:5])
        coil_data = data[5:5 + byte_count]
        for i in range(count):
            bit = bool(coil_data[i // 8] & (1 << (i % 8)))
            self.io.set_coil(start + i, bit)
        return bytes([FC_WRITE_MULTI_COILS]) + struct.pack(">HH", start, count)

    def _fc16_write_regs(self, data: bytes) -> bytes:
        if len(data) < 5:
            return self._exception(FC_WRITE_MULTI_REGS, EX_ILLEGAL_DATA_VALUE)
        start, count, byte_count = struct.unpack(">HHB", data[:5])
        if count > 123:
            return self._exception(FC_WRITE_MULTI_REGS, EX_ILLEGAL_DATA_VALUE)
        for i in range(count):
            offset = 5 + i * 2
            val = struct.unpack(">H", data[offset:offset + 2])[0]
            self.io.set_register(start + i, val)
        return bytes([FC_WRITE_MULTI_REGS]) + struct.pack(">HH", start, count)

    # ── FC125: Schneider Proprietary Handler ─────────────────
    # Modeled from C++ symbol strings in M340 firmware:
    # ModbusFC125::process125Command(MBAPMSG*)
    # ModbusFC125::readHardwardId(MODBUS_MSG const*, unsigned char*, int*)
    # ModbusFC125::readSerialAndMac(MODBUS_MSG const*, unsigned char*, int*)
    # ModbusFC125::loadSerialNumber(MODBUS_MSG const*, unsigned char*, int*)
    # ModbusFC125::readCrashCode(MODBUS_MSG const*, unsigned char*, int*)
    # ModbusFC125::getMsgPriority(MBAPMSG*)

    def _fc125_process_command(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::process125Command.
        Dispatches to sub-command handlers based on first data byte.
        Sub-commands inferred from method names in firmware symbols.
        """
        if not data:
            return self._exception(FC_125, EX_ILLEGAL_DATA_VALUE)

        sub_cmd = data[0]
        logger.info("[fc125] command=0x%02x", sub_cmd)

        if sub_cmd == FC125_READ_HARDWARE_ID:
            return self._fc125_read_hardware_id(data[1:])
        elif sub_cmd == FC125_READ_SERIAL_MAC:
            return self._fc125_read_serial_mac(data[1:])
        elif sub_cmd == FC125_LOAD_SERIAL:
            return self._fc125_load_serial(data[1:])
        elif sub_cmd == FC125_READ_CRASH_CODE:
            return self._fc125_read_crash_code(data[1:])
        elif sub_cmd == FC125_GET_MSG_PRIORITY:
            return self._fc125_get_msg_priority(data[1:])
        else:
            logger.warning("[fc125] unknown sub-command: 0x%02x", sub_cmd)
            return self._exception(FC_125, EX_ILLEGAL_DATA_VALUE)

    def _fc125_read_hardware_id(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::readHardwardId.
        Returns 4-byte hardware ID (0x06010301 for BMXP342020).
        Evidence: firmware header HardwareId field + C++ symbol.
        """
        hw_id = self.device.hardware_id
        fw_ver = self.device.firmware_ver
        payload = struct.pack(">IH", hw_id, fw_ver)
        logger.info("[fc125] readHardwareId -> hwid=0x%08x ver=0x%04x",
                    hw_id, fw_ver)
        return bytes([FC_125, FC125_READ_HARDWARE_ID, len(payload)]) + payload

    def _fc125_read_serial_mac(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::readSerialAndMac.
        Returns serial number string + 6-byte MAC address.
        Evidence: C++ symbol string in firmware binary.
        """
        serial_bytes = self.device.serial_number.encode('ascii')[:16]
        serial_bytes = serial_bytes.ljust(16, b'\x00')
        mac = self.device.mac_address
        payload = serial_bytes + mac
        logger.info("[fc125] readSerialAndMac -> serial=%s mac=%s",
                    self.device.serial_number,
                    ':'.join('%02x' % b for b in mac))
        return bytes([FC_125, FC125_READ_SERIAL_MAC, len(payload)]) + payload

    def _fc125_load_serial(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::loadSerialNumber.
        Writable interface — updates serial number.
        Security note: unauthenticated write of device identity.
        """
        if len(data) >= 16:
            new_serial = data[:16].rstrip(b'\x00').decode('ascii', errors='ignore')
            logger.warning("[fc125] loadSerialNumber -> NEW SERIAL: %s", new_serial)
            self.device.serial_number = new_serial
        return bytes([FC_125, FC125_LOAD_SERIAL, 0x01, 0x00])  # ACK

    def _fc125_read_crash_code(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::readCrashCode.
        Returns last crash/fault code — information disclosure.
        Evidence: C++ symbol + "readCrashCode" method name.
        """
        crash = self.device.crash_code
        payload = struct.pack(">H", crash)
        logger.info("[fc125] readCrashCode -> 0x%04x", crash)
        return bytes([FC_125, FC125_READ_CRASH_CODE, len(payload)]) + payload

    def _fc125_get_msg_priority(self, data: bytes) -> bytes:
        """
        Models ModbusFC125::getMsgPriority.
        Returns current message priority setting.
        """
        prio = self.device.msg_priority
        payload = struct.pack(">H", prio)
        return bytes([FC_125, FC125_GET_MSG_PRIORITY, len(payload)]) + payload

    def _exception(self, fc: int, code: int) -> bytes:
        """Build Modbus exception response."""
        self.stats["error_responses"] += 1
        return bytes([fc | 0x80, code])

    def get_stats(self) -> Dict:
        return dict(self.stats)
