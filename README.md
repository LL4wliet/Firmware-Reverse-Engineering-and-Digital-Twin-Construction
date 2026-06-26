# Modicon M340 Digital Twin

Firmware-grounded behavioral model of the Schneider Electric Modicon M340 BMXP342020 PLC.
Constructed from static analysis of the VxWorks 6.4 ARM firmware binary.

## Authoritative Implementation: C++ Twin (`cpp/`)

The C++ implementation is the primary artifact. It requires a C++17 compiler and no external
dependencies beyond platform sockets (`ws2_32` on Windows, POSIX on Linux).

### Build

```bash
# Windows (MinGW)
g++ -std=c++17 -O2 -o m340_twin.exe \
    src/vxworks_compat.cpp src/plc_runtime.cpp \
    src/fc125_handler.cpp  src/modbus_server.cpp src/twin_main.cpp \
    -Iinclude -lws2_32 -lpthread

# Linux
g++ -std=c++17 -O2 -o m340_twin \
    src/vxworks_compat.cpp src/plc_runtime.cpp \
    src/fc125_handler.cpp  src/modbus_server.cpp src/twin_main.cpp \
    -Iinclude -lpthread

# With AddressSanitizer (memory error detection)
cmake -B build -DASAN=ON && cmake --build build
```

### Run

```bash
# Modbus TCP server, default port 502
./m340_twin

# Non-privileged port
./m340_twin --port 5020
```

### Self-test (44 tests: 12 internal + 32 external)

```bash
./m340_twin.exe --test     # Windows
./m340_twin --test         # Linux
```

**Result: 44/44 PASS**

All 44 tests run automatically on a loopback port (5023) — no running instance needed.

### C++ Module Overview

| File | Component | Firmware Evidence |
|------|-----------|------------------|
| `cpp/include/modbus_types.h` | `MBAPMSG`, `MODBUS_MSG` structs | Demangled FC125 parameter types |
| `cpp/include/vxworks_compat.h` | `VxMsgQueue`, `VxSemaphore`, `VxTask` | msgQ_send @ 0x004749e8; lock_mutex @ 0x004509f8 |
| `cpp/src/vxworks_compat.cpp` | VxWorks kernel abstraction | 349 msgQ_send callers; 274 lock_mutex callers |
| `cpp/include/plc_runtime.h` | `PLCState` enum, `IOImage`, `PLCScanCycle` | plc_scan_cycle @ 0x00437374 (4,760 bytes, 31 callers) |
| `cpp/src/plc_runtime.cpp` | Four-phase scan loop | FUN_00438aec scan loop controller |
| `cpp/include/fc125_handler.h` | `ModbusFC125` class — exact firmware spelling | 6 demangled C++ mangled symbols |
| `cpp/src/fc125_handler.cpp` | All 5 FC125 sub-command handlers | `modbusServer125.c` source path |
| `cpp/include/modbus_server.h` | `ModbusTCPServer` | eth_packet_handler @ 0x00457e24 |
| `cpp/src/modbus_server.cpp` | Winsock2/POSIX cross-platform server | "Error sending modbus125 response" string |
| `cpp/src/twin_main.cpp` | `M340DigitalTwin` + 44-test suite | IOScanning task (priority 110) |

### Class Names Match Firmware Demangled Symbols

```
Firmware mangled symbol                              C++ class/method
_ZN11ModbusFC12517process125CommandEP7MBAPMSG     -> ModbusFC125::process125Command(MBAPMSG*)
_ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi -> ModbusFC125::readHardwardId(...)
_ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi -> ModbusFC125::readSerialAndMac(...)
_ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi -> ModbusFC125::loadSerialNumber(...)
_ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi -> ModbusFC125::readCrashCode(...)
_ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG        -> ModbusFC125::getMsgPriority(MBAPMSG*)
```

Note: `readHardwardId` preserves the firmware's own spelling (demangled typo).

---

## Supplementary Tool: Python Conformance Client (Legacy)

`external_conformance_suite.py` is a standalone Python 3.8 conformance client with no external
dependencies. It is retained as a supplementary tool for directing the 32-test suite at a
**physical M340** device; it is not the primary artifact.

```bash
# Against a physical M340
python external_conformance_suite.py --host 192.168.1.10 --port 502 --no-twin

# Against the C++ twin running on a custom port
python external_conformance_suite.py --port 5020
```

`twin.py` is legacy Python — kept for historical reference only. Use the C++ twin instead.

---

## FC125 Sub-command Reference

FC125 (0x7D) is an undocumented vendor-defined Modbus extension identified in M340 firmware
via six C++ mangled symbol strings and the source file path `modbusServer125.c`.

| Sub-command | Byte | Method (demangled) | Description |
|-------------|------|--------------------|-------------|
| readHardwareId | 0x01 | `ModbusFC125::readHardwardId` | Returns hardware ID 0x06010301 + firmware version |
| readSerialAndMac | 0x02 | `ModbusFC125::readSerialAndMac` | Returns 16-byte serial + 6-byte MAC (OUI 00:80:F4) |
| loadSerialNumber | 0x03 | `ModbusFC125::loadSerialNumber` | **Write interface** — modifies device serial number (unauthenticated) |
| readCrashCode | 0x04 | `ModbusFC125::readCrashCode` | Returns last fault/crash code |
| getMsgPriority | 0x05 | `ModbusFC125::getMsgPriority` | Returns current message priority setting |

FC125 is absent from all public Schneider Electric Modicon M340 documentation.

---

## Firmware Analysis Summary

- **Device:** Schneider Electric Modicon M340 BMXP342020
- **RTOS:** VxWorks 6.4 (WIND kernel 2.10), ARM little-endian 32-bit
- **Firmware:** 4.25 MB `.ldx` (ZIP), header magic `UNITYM_HDR_VER1.0`
- **Load address:** `0x00300000`, entry point `0x00301037`
- **Analysis tool:** Ghidra (NSA) with base address `0x00300000`
- **Functions recovered:** 9,296
- **Strings extracted:** 21,121
- **Instructions analyzed:** 517,409
- **msgQ_send call sites:** 349 (inter-task communication events)
- **msgQ_receive call sites:** 344
- **Subsystems identified:** 14

## Key Constants (from firmware binary)

| Constant | Value | Source |
|----------|-------|--------|
| `PLCState::STOPPED` | `0x000` | plc_state_machine @ 0x005196b4 |
| `PLCState::RUNNING` | `0x002` | plc_state_machine @ 0x005196b4 |
| `PLCState::RESET` | `0x800` | plc_state_machine @ 0x005196b4 |
| `PLCState::ERROR` | `0xFFF` | plc_state_machine @ 0x005196b4 |
| `tRootTask` priority | 0 | VxWorks task name strings |
| `tNetTask` priority | 50 | VxWorks task name strings |
| `IOScanning` priority | 110 | VxWorks task name strings |
| `Messaging` priority | 120 | VxWorks task name strings |
| `tShell` priority | 250 | VxWorks task name strings |
| `HARDWARE_ID` | `0x06010301` | Firmware header + FC125 sub-cmd 0x01 |
| `FIRMWARE_VER` | `0x030A` (3.10) | FC125 sub-cmd 0x01 response |
| `MAC_OUI` | `00:80:F4` | Schneider Electric OUI; FC125 sub-cmd 0x02 |
