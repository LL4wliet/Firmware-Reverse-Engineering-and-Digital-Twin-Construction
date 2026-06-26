/*
 * fc125_handler.cpp — ModbusFC125 implementation.
 *
 * Method names, signatures, and struct names are taken verbatim from
 * demangled C++ symbols in the M340 firmware binary. This makes the
 * translation from Ghidra output to C++ transparent and verifiable:
 *   readHardwardId  <- _ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi
 *   readSerialAndMac <- _ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi
 *   loadSerialNumber <- _ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi
 *   readCrashCode   <- _ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi
 *   getMsgPriority  <- _ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG
 *   process125Command <- _ZN11ModbusFC12517process125CommandEP7MBAPMSG
 */
#include "fc125_handler.h"
#include <cstring>
#include <cstdio>
#include <iostream>

ModbusFC125::ModbusFC125(M340DeviceIdentity& device)
    : device_(device)
{}

/*
 * process125Command — top-level dispatcher.
 * Models ModbusFC125::process125Command(MBAPMSG*).
 *
 * MBAPMSG->pdu[0] = FC (0x7D)
 * MBAPMSG->pdu[1] = sub-command byte
 * Response written into msg->response_buf, length into msg->response_len.
 */
void ModbusFC125::process125Command(MBAPMSG* msg) {
    if (!msg || msg->pdu_len < 2) {
        /* Exception: illegal data value */
        msg->response_buf[0] = FC_125 | 0x80;
        msg->response_buf[1] = EX_ILLEGAL_DATA_VALUE;
        msg->response_len    = 2;
        return;
    }

    /* Build a MODBUS_MSG view for sub-handlers */
    MODBUS_MSG req;
    req.fc       = msg->pdu[0];   /* 0x7D */
    req.sub_cmd  = msg->pdu[1];
    req.data_len = 0;
    if (msg->pdu_len > 2) {
        req.data_len = static_cast<uint16_t>(msg->pdu_len - 2);
        std::memcpy(req.data, msg->pdu + 2,
                    (req.data_len > sizeof(req.data)) ? sizeof(req.data)
                                                       : req.data_len);
    }

    std::printf("[fc125] command=0x%02x\n", req.sub_cmd);

    int    out_len = 0;
    uint8_t* out  = msg->response_buf;

    switch (req.sub_cmd) {
    case FC125_READ_HARDWARE_ID:
        readHardwardId(&req, out, &out_len);
        break;
    case FC125_READ_SERIAL_MAC:
        readSerialAndMac(&req, out, &out_len);
        break;
    case FC125_LOAD_SERIAL:
        loadSerialNumber(&req, out, &out_len);
        break;
    case FC125_READ_CRASH_CODE:
        readCrashCode(&req, out, &out_len);
        break;
    case FC125_GET_MSG_PRIORITY:
        getMsgPriority(msg);
        return; /* getMsgPriority writes directly to msg */
    default:
        std::printf("[fc125] unknown sub-command: 0x%02x\n", req.sub_cmd);
        out[0] = FC_125 | 0x80;
        out[1] = EX_ILLEGAL_DATA_VALUE;
        out_len = 2;
        break;
    }

    msg->response_len = out_len;
}

/*
 * readHardwardId — returns hardware ID and firmware version.
 * Note: "Hardward" is preserved from the firmware's demangled symbol.
 *       Firmware symbol: _ZN11ModbusFC12514readHardwardIdEPK10MODBUS_MSGPhPi
 *
 * Response: FC(1) + sub_cmd(1) + len(1) + hwid(4) + fw_ver(2) = 9 bytes
 * Hardware ID 0x06010301 from UNITYM_HDR_VER1.0 header field.
 */
void ModbusFC125::readHardwardId(const MODBUS_MSG* msg,
                                  unsigned char* out_buf, int* out_len)
{
    (void)msg;
    uint32_t hwid   = device_.hardware_id;
    uint16_t fw_ver = device_.firmware_ver;

    std::printf("[fc125] readHardwareId -> hwid=0x%08x ver=0x%04x\n",
                hwid, fw_ver);

    out_buf[0] = FC_125;
    out_buf[1] = FC125_READ_HARDWARE_ID;
    out_buf[2] = 6; /* payload length: 4-byte hwid + 2-byte ver */
    be32_put(out_buf + 3, hwid);
    be16_put(out_buf + 7, fw_ver);
    *out_len = 9;
}

/*
 * readSerialAndMac — returns 16-byte serial number + 6-byte MAC address.
 * Firmware symbol: _ZN11ModbusFC12516readSerialAndMacEPK10MODBUS_MSGPhPi
 *
 * Response: FC(1) + sub_cmd(1) + len(1) + serial(16) + mac(6) = 25 bytes
 * MAC OUI 00:80:F4 = Schneider Electric.
 */
void ModbusFC125::readSerialAndMac(const MODBUS_MSG* msg,
                                    unsigned char* out_buf, int* out_len)
{
    (void)msg;
    std::lock_guard<std::mutex> lock(device_.mtx);

    std::printf("[fc125] readSerialAndMac -> serial=%s mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                device_.serial_number,
                device_.mac_address[0], device_.mac_address[1],
                device_.mac_address[2], device_.mac_address[3],
                device_.mac_address[4], device_.mac_address[5]);

    out_buf[0] = FC_125;
    out_buf[1] = FC125_READ_SERIAL_MAC;
    out_buf[2] = 22; /* 16 serial + 6 MAC */

    /* Serial: 16 bytes, null-padded */
    std::memset(out_buf + 3, 0, 16);
    std::memcpy(out_buf + 3, device_.serial_number,
                strnlen(device_.serial_number, 16));

    /* MAC: 6 bytes */
    std::memcpy(out_buf + 19, device_.mac_address, 6);

    *out_len = 25;
}

/*
 * loadSerialNumber — unauthenticated write interface.
 * Firmware symbol: _ZN11ModbusFC12516loadSerialNumberEPK10MODBUS_MSGPhPi
 *
 * Security impact: modifies device identity without authentication.
 * Any host with TCP access to port 502 can tamper with the serial number.
 * See FC125_THREAT_ANALYSIS.md for full threat model.
 *
 * Response: FC(1) + sub_cmd(1) + status(1) + ack(1) = 4 bytes
 */
void ModbusFC125::loadSerialNumber(const MODBUS_MSG* msg,
                                    unsigned char* out_buf, int* out_len)
{
    if (msg->data_len >= 16) {
        std::lock_guard<std::mutex> lock(device_.mtx);
        std::memset(device_.serial_number, 0, sizeof(device_.serial_number));
        std::memcpy(device_.serial_number, msg->data,
                    (msg->data_len > 16) ? 16 : msg->data_len);
        std::printf("[fc125] loadSerialNumber -> NEW SERIAL: %s\n",
                    device_.serial_number);
    }

    out_buf[0] = FC_125;
    out_buf[1] = FC125_LOAD_SERIAL;
    out_buf[2] = 0x01; /* status length */
    out_buf[3] = 0x00; /* ACK */
    *out_len   = 4;
}

/*
 * readCrashCode — returns last recorded fault code.
 * Firmware symbol: _ZN11ModbusFC12513readCrashCodeEPK10MODBUS_MSGPhPi
 *
 * Security impact: discloses device fault history for operational reconnaissance.
 *
 * Response: FC(1) + sub_cmd(1) + len(1) + crash_code(2) = 5 bytes
 */
void ModbusFC125::readCrashCode(const MODBUS_MSG* msg,
                                 unsigned char* out_buf, int* out_len)
{
    (void)msg;
    uint16_t crash = device_.crash_code;
    std::printf("[fc125] readCrashCode -> 0x%04x\n", crash);

    out_buf[0] = FC_125;
    out_buf[1] = FC125_READ_CRASH_CODE;
    out_buf[2] = 2; /* payload: 2-byte crash code */
    be16_put(out_buf + 3, crash);
    *out_len = 5;
}

/*
 * getMsgPriority — returns current message priority setting.
 * Firmware symbol: _ZN11ModbusFC12514getMsgPriorityEP7MBAPMSG
 *
 * Unlike other sub-handlers, takes MBAPMSG* (not MODBUS_MSG const*)
 * indicating it may modify the message context directly.
 *
 * Response: FC(1) + sub_cmd(1) + len(1) + priority(2) = 5 bytes
 */
void ModbusFC125::getMsgPriority(MBAPMSG* msg) {
    uint16_t prio = device_.msg_priority;

    msg->response_buf[0] = FC_125;
    msg->response_buf[1] = FC125_GET_MSG_PRIORITY;
    msg->response_buf[2] = 2;
    be16_put(msg->response_buf + 3, prio);
    msg->response_len = 5;
}
