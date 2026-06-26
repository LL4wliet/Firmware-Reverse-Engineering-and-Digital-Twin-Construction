/*
 * fc125_handler.h
 *
 * ModbusFC125 class — models the undocumented vendor-defined Modbus extension
 * found in M340 firmware (VxWorks 6.4, ARM LE).
 *
 * Class name, all method signatures, and struct names are taken verbatim
 * from demangled C++ symbols in the firmware binary:
 *
 *   _ZN11ModbusFC12517process125CommandEP7MBAPMSG
 *     ModbusFC125::process125Command(MBAPMSG*)
 *   _ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi    <- firmware typo preserved
 *     ModbusFC125::readHardwardId(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi
 *     ModbusFC125::readSerialAndMac(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi
 *     ModbusFC125::loadSerialNumber(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi
 *     ModbusFC125::readCrashCode(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG
 *     ModbusFC125::getMsgPriority(MBAPMSG*)
 *
 * Sub-command byte values inferred from method names (0x01-0x05).
 * Hardware identity values from firmware header (UNITYM_HDR_VER1.0).
 */

#pragma once
#include "modbus_types.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>

/*
 * M340DeviceIdentity — device state accessed by FC125 sub-handlers.
 * Values derived from firmware header and C++ symbol evidence.
 */
struct M340DeviceIdentity {
    uint32_t hardware_id    = 0x06010301;          /* BMXP342020 hardware ID         */
    uint16_t firmware_ver   = 0x030A;              /* version 3.10 from header       */
    char     firmware_date[12] = "2019-05-24";
    char     serial_number[17] = "M340-TWIN-00001"; /* 16 chars + NUL                */
    uint8_t  mac_address[6]    = {0x00,0x80,0xF4,  /* Schneider Electric OUI         */
                                   0xAA,0xBB,0xCC};
    uint16_t crash_code     = 0x0000;              /* last fault code (0 = no crash) */
    uint16_t msg_priority   = 0x0001;              /* default message priority       */

    mutable std::mutex mtx;   /* protects serial_number write via loadSerialNumber */
};

/*
 * ModbusFC125 — exact class name from firmware demangling.
 *
 * Method signatures match demangled symbol parameter types exactly:
 *   - process125Command takes full MBAPMSG* (needs header for response construction)
 *   - Sub-handlers take MODBUS_MSG const* (read-only request) + (unsigned char*, int*)
 *     for output buffer / length — classic VxWorks buffer-passing pattern
 */
class ModbusFC125 {
public:
    explicit ModbusFC125(M340DeviceIdentity& device);

    /*
     * process125Command — top-level FC125 dispatcher.
     * Reads sub_cmd from msg->pdu[1], routes to sub-handler.
     * Builds response into msg->response_buf / msg->response_len.
     */
    void process125Command(MBAPMSG* msg);

    /*
     * readHardwardId — returns 4-byte hardware ID + 2-byte firmware version.
     * Note: "Hardward" is the firmware's spelling (preserved from demangled symbol).
     */
    void readHardwardId(const MODBUS_MSG* msg,
                        unsigned char*   out_buf,
                        int*             out_len);

    void readSerialAndMac(const MODBUS_MSG* msg,
                          unsigned char*    out_buf,
                          int*              out_len);

    /*
     * loadSerialNumber — unauthenticated write interface.
     * Security note: modifies device serial without any authentication.
     * Any host with network access to port 502 can issue this command.
     */
    void loadSerialNumber(const MODBUS_MSG* msg,
                          unsigned char*   out_buf,
                          int*             out_len);

    void readCrashCode(const MODBUS_MSG* msg,
                       unsigned char*    out_buf,
                       int*              out_len);

    void getMsgPriority(MBAPMSG* msg);

private:
    M340DeviceIdentity& device_;
};
