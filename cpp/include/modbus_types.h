/*
 * modbus_types.h
 *
 * Types, structs, and constants derived from M340 firmware analysis.
 *
 * MBAPMSG and MODBUS_MSG are inferred from demangled C++ symbols:
 *   _ZN11ModbusFC12517process125CommandEP7MBAPMSG
 *     -> ModbusFC125::process125Command(MBAPMSG*)
 *   _ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi
 *     -> ModbusFC125::readHardwardId(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi
 *     -> ModbusFC125::readSerialAndMac(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi
 *     -> ModbusFC125::loadSerialNumber(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi
 *     -> ModbusFC125::readCrashCode(MODBUS_MSG const*, unsigned char*, int*)
 *   _ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG
 *     -> ModbusFC125::getMsgPriority(MBAPMSG*)
 *
 * Note: firmware spells "readHardwardId" (not "readHardwareId") — preserved here.
 */

#pragma once
#include <cstdint>
#include <cstring>

/* ── MBAP Header ──────────────────────────────────────────────────────────── */
/* Modbus Application Protocol header, 7 bytes on wire */
struct MBAPHeader {
    uint16_t transaction_id; /* echoed unchanged in response          */
    uint16_t protocol_id;    /* always 0x0000 for Modbus TCP           */
    uint16_t length;         /* remaining byte count (includes unit_id)*/
    uint8_t  unit_id;        /* slave / unit identifier                */
};

/*
 * MBAPMSG — full Modbus TCP message context.
 * Inferred from:
 *   process125Command(MBAPMSG*)
 *   getMsgPriority(MBAPMSG*)
 * Both methods need full message context (header fields + PDU).
 */
struct MBAPMSG {
    MBAPHeader  header;
    uint8_t     pdu[253];        /* max Modbus PDU = 253 bytes         */
    uint16_t    pdu_len;
    uint8_t*    response_buf;    /* caller-allocated output buffer     */
    int         response_len;    /* set by handler, bytes written      */
};

/*
 * MODBUS_MSG — const request view passed to sub-handlers.
 * Inferred from:
 *   readHardwardId(MODBUS_MSG const*, unsigned char*, int*)
 *   readSerialAndMac(MODBUS_MSG const*, unsigned char*, int*)
 *   loadSerialNumber(MODBUS_MSG const*, unsigned char*, int*)
 *   readCrashCode(MODBUS_MSG const*, unsigned char*, int*)
 *
 * Sub-handlers receive a const pointer (read-only request data)
 * and write to a separate (unsigned char*, int*) output pair.
 */
struct MODBUS_MSG {
    uint8_t  fc;          /* function code (0x7D for FC125)           */
    uint8_t  sub_cmd;     /* first data byte — FC125 sub-command      */
    uint8_t  data[251];   /* remaining payload                        */
    uint16_t data_len;    /* bytes in data[]                          */
};

/* ── Standard Modbus Function Codes ──────────────────────────────────────── */
static constexpr uint8_t FC_READ_COILS           = 0x01;
static constexpr uint8_t FC_READ_DISCRETE_INPUTS = 0x02;
static constexpr uint8_t FC_READ_HOLDING_REGS    = 0x03;
static constexpr uint8_t FC_READ_INPUT_REGS      = 0x04;
static constexpr uint8_t FC_WRITE_SINGLE_COIL    = 0x05;
static constexpr uint8_t FC_WRITE_SINGLE_REG     = 0x06;
static constexpr uint8_t FC_WRITE_MULTI_COILS    = 0x0F;
static constexpr uint8_t FC_WRITE_MULTI_REGS     = 0x10;

/*
 * FC125 — undocumented vendor-defined Modbus extension.
 * Occupies user-defined range 0x41-0x7F (Modbus App. Protocol Spec v1.1b3 §5.1).
 * Absent from all public Schneider Electric M340 documentation.
 * Evidence: source path string "modbusServer125.c" in firmware binary.
 */
static constexpr uint8_t FC_125                  = 0x7D;

/* FC125 sub-commands — inferred from demangled method names */
static constexpr uint8_t FC125_READ_HARDWARE_ID  = 0x01; /* readHardwardId     */
static constexpr uint8_t FC125_READ_SERIAL_MAC   = 0x02; /* readSerialAndMac   */
static constexpr uint8_t FC125_LOAD_SERIAL       = 0x03; /* loadSerialNumber   */
static constexpr uint8_t FC125_READ_CRASH_CODE   = 0x04; /* readCrashCode      */
static constexpr uint8_t FC125_GET_MSG_PRIORITY  = 0x05; /* getMsgPriority     */

/* ── Modbus Exception Codes ──────────────────────────────────────────────── */
static constexpr uint8_t EX_ILLEGAL_FUNCTION     = 0x01;
static constexpr uint8_t EX_ILLEGAL_DATA_ADDRESS = 0x02;
static constexpr uint8_t EX_ILLEGAL_DATA_VALUE   = 0x03;
static constexpr uint8_t EX_DEVICE_FAILURE       = 0x04;

/* ── Big-endian wire helpers ─────────────────────────────────────────────── */
inline uint16_t be16_get(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
inline uint32_t be32_get(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) <<  8) |
            static_cast<uint32_t>(p[3]);
}
inline void be16_put(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
inline void be32_put(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >>  8);
    p[3] = static_cast<uint8_t>(v);
}
