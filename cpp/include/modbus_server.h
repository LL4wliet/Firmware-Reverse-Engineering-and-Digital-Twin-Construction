/*
 * modbus_server.h
 *
 * Modbus TCP server implementing standard function codes and FC125.
 * Grounded in firmware analysis of M340 BMXP342020 (VxWorks 6.4, ARM).
 *
 * Evidence: modbusServer125.c source path string in firmware binary.
 *           SerLinkMgr::ModbusVarReset — serial link Modbus reset path.
 *           "Error sending modbus125 response" error string.
 *           eth_packet_handler @ 0x00457e24 (1,780 bytes, 79 callers).
 *
 * Cross-platform: compiles on Windows (Winsock2) and Linux (POSIX sockets).
 */

#pragma once
#include "modbus_types.h"
#include "fc125_handler.h"
#include "plc_runtime.h"
#include <cstdint>
#include <string>
#include <memory>
#include <thread>
#include <mutex>
#include <unordered_map>
#include <atomic>
#include <vector>

/* ── Platform socket abstraction ─────────────────────────────────────────── */
#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
   typedef SOCKET socket_t;
#  define INVALID_SOCKET_VAL  INVALID_SOCKET
#  define CLOSE_SOCKET(s)     closesocket(s)
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <unistd.h>
#  include <fcntl.h>
   typedef int socket_t;
#  define INVALID_SOCKET_VAL  (-1)
#  define CLOSE_SOCKET(s)     close(s)
#endif

/* ── Request statistics (for paper evaluation metrics) ───────────────────── */
struct ModbusStats {
    std::atomic<uint64_t> total_requests   {0};
    std::atomic<uint64_t> fc01_requests    {0};
    std::atomic<uint64_t> fc02_requests    {0};
    std::atomic<uint64_t> fc03_requests    {0};
    std::atomic<uint64_t> fc04_requests    {0};
    std::atomic<uint64_t> fc05_requests    {0};
    std::atomic<uint64_t> fc06_requests    {0};
    std::atomic<uint64_t> fc15_requests    {0};
    std::atomic<uint64_t> fc16_requests    {0};
    std::atomic<uint64_t> fc125_requests   {0};
    std::atomic<uint64_t> error_responses  {0};
    std::atomic<uint64_t> unknown_fc       {0};
};

/*
 * ModbusTCPServer — Modbus TCP server with multi-client support.
 *
 * Spawns one thread per client (matching VxWorks thread-per-connection model).
 * FC125 dispatch modeled from ModbusFC125::process125Command call chain.
 * Multi-client handling verified by conformance suite test 8.1.
 */
class ModbusTCPServer {
public:
    ModbusTCPServer(IOImage&            io,
                    M340DeviceIdentity& device,
                    const std::string&  host = "0.0.0.0",
                    uint16_t            port = 502);
    ~ModbusTCPServer();

    bool start();
    void stop();

    uint16_t           port()    const { return port_; }
    const ModbusStats& stats()   const { return stats_; }

private:
    void accept_loop();
    void handle_client(socket_t conn, std::string peer_addr);

    /* PDU dispatcher — routes to FC-specific handler */
    int  process_pdu(const MBAPHeader& hdr,
                     const uint8_t*    pdu, int pdu_len,
                     uint8_t*          resp_buf);

    /* Standard FC handlers */
    int fc01_read_coils         (const uint8_t* d, int len, uint8_t* out);
    int fc02_read_discrete      (const uint8_t* d, int len, uint8_t* out);
    int fc03_read_holding       (const uint8_t* d, int len, uint8_t* out);
    int fc04_read_input         (const uint8_t* d, int len, uint8_t* out);
    int fc05_write_coil         (const uint8_t* d, int len, uint8_t* out);
    int fc06_write_reg          (const uint8_t* d, int len, uint8_t* out);
    int fc15_write_coils        (const uint8_t* d, int len, uint8_t* out);
    int fc16_write_regs         (const uint8_t* d, int len, uint8_t* out);

    /* FC125 handler — delegates to ModbusFC125 class */
    int fc125_dispatch          (const MBAPHeader& hdr,
                                 const uint8_t* d, int len,
                                 uint8_t* out);

    /* Build exception response: returns 2 bytes written */
    int make_exception(uint8_t fc, uint8_t code, uint8_t* out);

    /* Socket I/O helpers */
    static bool recv_exact(socket_t s, uint8_t* buf, int n);
    static bool send_all  (socket_t s, const uint8_t* buf, int n);

    IOImage&            io_;
    M340DeviceIdentity& device_;
    ModbusFC125         fc125_;

    std::string         host_;
    uint16_t            port_;
    socket_t            listen_sock_;

    std::atomic<bool>   running_;
    std::thread         accept_thread_;

    mutable std::mutex  clients_mtx_;
    std::unordered_map<std::string, socket_t> clients_;

    ModbusStats         stats_;
};
