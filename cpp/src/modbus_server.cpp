/*
 * modbus_server.cpp — Modbus TCP server implementation.
 *
 * Multi-client: one thread per connection, matching VxWorks thread-per-client model.
 * FC125 dispatch via ModbusFC125::process125Command as in firmware.
 *
 * Evidence: "Error sending modbus125 response" error string in firmware binary.
 *           eth_packet_handler @ 0x00457e24 (1,780 bytes, 79 callers).
 */
#include "modbus_server.h"
#include <cstring>
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <algorithm>
#include <chrono>
#include <thread>

#ifdef _WIN32
static struct WinsockInit {
    WinsockInit()  { WSADATA w; WSAStartup(MAKEWORD(2,2), &w); }
    ~WinsockInit() { WSACleanup(); }
} g_winsock;
#endif

static constexpr int  MBAP_HEADER_LEN = 7;
static constexpr int  MAX_PDU_LEN     = 253;
static constexpr int  MAX_FRAME_LEN   = MBAP_HEADER_LEN + MAX_PDU_LEN;

ModbusTCPServer::ModbusTCPServer(IOImage& io, M340DeviceIdentity& device,
                                  const std::string& host, uint16_t port)
    : io_(io), device_(device), fc125_(device_),
      host_(host), port_(port),
      listen_sock_(INVALID_SOCKET_VAL), running_(false)
{}

ModbusTCPServer::~ModbusTCPServer() {
    stop();
}

bool ModbusTCPServer::start() {
    listen_sock_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock_ == INVALID_SOCKET_VAL) {
        std::cerr << "[modbus] socket() failed\n";
        return false;
    }

    int opt = 1;
#ifdef _WIN32
    ::setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    ::setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port_);
#ifdef _WIN32
    addr.sin_addr.s_addr = inet_addr(host_.c_str());
#else
    ::inet_pton(AF_INET, host_.c_str(), &addr.sin_addr);
#endif

    if (::bind(listen_sock_,
               reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::cerr << "[modbus] bind() failed on port " << port_ << "\n";
        CLOSE_SOCKET(listen_sock_);
        listen_sock_ = INVALID_SOCKET_VAL;
        return false;
    }

    ::listen(listen_sock_, 10);
    running_ = true;
    accept_thread_ = std::thread(&ModbusTCPServer::accept_loop, this);

    std::printf("[modbus] server started on %s:%u\n", host_.c_str(), port_);
    return true;
}

void ModbusTCPServer::stop() {
    if (!running_.exchange(false)) return;
    if (listen_sock_ != INVALID_SOCKET_VAL) {
        CLOSE_SOCKET(listen_sock_);
        listen_sock_ = INVALID_SOCKET_VAL;
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    std::cout << "[modbus] server stopped\n";
}

void ModbusTCPServer::accept_loop() {
    while (running_) {
        sockaddr_in client_addr{};
#ifdef _WIN32
        int addr_len = sizeof(client_addr);
#else
        socklen_t addr_len = sizeof(client_addr);
#endif
        socket_t conn = ::accept(listen_sock_,
                                  reinterpret_cast<sockaddr*>(&client_addr),
                                  &addr_len);
        if (conn == INVALID_SOCKET_VAL) {
            if (running_)
                std::cerr << "[modbus] accept() error\n";
            break;
        }

        char peer[64] = {};
#ifdef _WIN32
        snprintf(peer, sizeof(peer), "%s:%u",
                 inet_ntoa(client_addr.sin_addr),
                 ntohs(client_addr.sin_port));
#else
        char ip[INET_ADDRSTRLEN];
        ::inet_ntop(AF_INET, &client_addr.sin_addr, ip, sizeof(ip));
        snprintf(peer, sizeof(peer), "%s:%u", ip, ntohs(client_addr.sin_port));
#endif
        std::printf("[modbus] client connected: %s\n", peer);

        {
            std::lock_guard<std::mutex> lock(clients_mtx_);
            clients_[peer] = conn;
        }

        std::thread(&ModbusTCPServer::handle_client, this,
                    conn, std::string(peer)).detach();
    }
}

void ModbusTCPServer::handle_client(socket_t conn, std::string peer_addr) {
#ifdef _WIN32
    DWORD tv_ms = 30000;
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tv_ms), sizeof(tv_ms));
#else
    timeval tv{30, 0};
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    uint8_t  frame[MAX_FRAME_LEN + 256];  /* extra space for response */
    uint8_t  resp [MAX_FRAME_LEN + 256];

    while (running_) {
        /* Read 7-byte MBAP header */
        if (!recv_exact(conn, frame, MBAP_HEADER_LEN)) break;

        MBAPHeader hdr;
        hdr.transaction_id = be16_get(frame + 0);
        hdr.protocol_id    = be16_get(frame + 2);
        hdr.length         = be16_get(frame + 4);
        hdr.unit_id        = frame[6];

        int pdu_len = static_cast<int>(hdr.length) - 1;
        if (pdu_len <= 0 || pdu_len > MAX_PDU_LEN) {
            std::fprintf(stderr, "[modbus] invalid PDU length: %d\n", pdu_len);
            break;
        }

        if (!recv_exact(conn, frame + MBAP_HEADER_LEN, pdu_len)) break;

        stats_.total_requests++;

        /* Dispatch PDU, get response PDU bytes */
        int resp_pdu_len = process_pdu(hdr,
                                        frame + MBAP_HEADER_LEN, pdu_len,
                                        resp + MBAP_HEADER_LEN);
        if (resp_pdu_len <= 0) break;

        /* Build response MBAP */
        be16_put(resp + 0, hdr.transaction_id);
        be16_put(resp + 2, 0); /* protocol ID */
        be16_put(resp + 4, static_cast<uint16_t>(resp_pdu_len + 1));
        resp[6] = hdr.unit_id;

        int total_resp = MBAP_HEADER_LEN + resp_pdu_len;
        if (!send_all(conn, resp, total_resp)) {
            /* Models "Error sending modbus125 response" string in firmware */
            std::fprintf(stderr, "[modbus] send error to %s\n",
                         peer_addr.c_str());
            break;
        }
    }

    CLOSE_SOCKET(conn);
    {
        std::lock_guard<std::mutex> lock(clients_mtx_);
        clients_.erase(peer_addr);
    }
    std::printf("[modbus] client disconnected: %s\n", peer_addr.c_str());
}

int ModbusTCPServer::process_pdu(const MBAPHeader& hdr,
                                   const uint8_t* pdu, int pdu_len,
                                   uint8_t* resp_buf)
{
    if (pdu_len < 1) return make_exception(0, EX_ILLEGAL_FUNCTION, resp_buf);

    uint8_t fc = pdu[0];
    const uint8_t* data = pdu + 1;
    int data_len = pdu_len - 1;

    switch (fc) {
    case FC_READ_COILS:
        stats_.fc01_requests++;
        return fc01_read_coils(data, data_len, resp_buf);
    case FC_READ_DISCRETE_INPUTS:
        stats_.fc02_requests++;
        return fc02_read_discrete(data, data_len, resp_buf);
    case FC_READ_HOLDING_REGS:
        stats_.fc03_requests++;
        return fc03_read_holding(data, data_len, resp_buf);
    case FC_READ_INPUT_REGS:
        stats_.fc04_requests++;
        return fc04_read_input(data, data_len, resp_buf);
    case FC_WRITE_SINGLE_COIL:
        stats_.fc05_requests++;
        return fc05_write_coil(data, data_len, resp_buf);
    case FC_WRITE_SINGLE_REG:
        stats_.fc06_requests++;
        return fc06_write_reg(data, data_len, resp_buf);
    case FC_WRITE_MULTI_COILS:
        stats_.fc15_requests++;
        return fc15_write_coils(data, data_len, resp_buf);
    case FC_WRITE_MULTI_REGS:
        stats_.fc16_requests++;
        return fc16_write_regs(data, data_len, resp_buf);
    case FC_125:
        stats_.fc125_requests++;
        return fc125_dispatch(hdr, pdu, pdu_len, resp_buf);
    default:
        stats_.unknown_fc++;
        std::fprintf(stderr, "[modbus] unknown FC: 0x%02x\n", fc);
        return make_exception(fc, EX_ILLEGAL_FUNCTION, resp_buf);
    }
}

/* ── Standard FC handlers ─────────────────────────────────────────────────── */

int ModbusTCPServer::fc01_read_coils(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_READ_COILS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start = be16_get(d);
    uint16_t count = be16_get(d + 2);
    if (count == 0 || count > 2000)
        return make_exception(FC_READ_COILS, EX_ILLEGAL_DATA_VALUE, out);

    uint8_t byte_count = static_cast<uint8_t>((count + 7) / 8);
    out[0] = FC_READ_COILS;
    out[1] = byte_count;
    std::memset(out + 2, 0, byte_count);
    for (uint16_t i = 0; i < count; i++) {
        if (io_.get_coil(static_cast<uint16_t>(start + i)))
            out[2 + i / 8] |= static_cast<uint8_t>(1 << (i % 8));
    }
    return 2 + byte_count;
}

int ModbusTCPServer::fc02_read_discrete(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_READ_DISCRETE_INPUTS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start = be16_get(d);
    uint16_t count = be16_get(d + 2);
    if (count == 0 || count > 2000)
        return make_exception(FC_READ_DISCRETE_INPUTS, EX_ILLEGAL_DATA_VALUE, out);

    uint8_t byte_count = static_cast<uint8_t>((count + 7) / 8);
    out[0] = FC_READ_DISCRETE_INPUTS;
    out[1] = byte_count;
    std::memset(out + 2, 0, byte_count);
    {
        std::lock_guard<std::mutex> lock(io_.image_mtx_);
        for (uint16_t i = 0; i < count; i++) {
            auto it = io_.discrete_inputs.find(static_cast<uint16_t>(start + i));
            if (it != io_.discrete_inputs.end() && it->second)
                out[2 + i / 8] |= static_cast<uint8_t>(1 << (i % 8));
        }
    }
    return 2 + byte_count;
}

int ModbusTCPServer::fc03_read_holding(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_READ_HOLDING_REGS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start = be16_get(d);
    uint16_t count = be16_get(d + 2);
    if (count == 0 || count > 125)
        return make_exception(FC_READ_HOLDING_REGS, EX_ILLEGAL_DATA_VALUE, out);

    uint8_t byte_count = static_cast<uint8_t>(count * 2);
    out[0] = FC_READ_HOLDING_REGS;
    out[1] = byte_count;
    for (uint16_t i = 0; i < count; i++) {
        uint16_t val = io_.get_register(static_cast<uint16_t>(start + i));
        be16_put(out + 2 + i * 2, val);
    }
    return 2 + byte_count;
}

int ModbusTCPServer::fc04_read_input(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_READ_INPUT_REGS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start = be16_get(d);
    uint16_t count = be16_get(d + 2);
    if (count == 0 || count > 125)
        return make_exception(FC_READ_INPUT_REGS, EX_ILLEGAL_DATA_VALUE, out);

    uint8_t byte_count = static_cast<uint8_t>(count * 2);
    out[0] = FC_READ_INPUT_REGS;
    out[1] = byte_count;
    for (uint16_t i = 0; i < count; i++) {
        uint16_t val = io_.get_input_reg(static_cast<uint16_t>(start + i));
        be16_put(out + 2 + i * 2, val);
    }
    return 2 + byte_count;
}

int ModbusTCPServer::fc05_write_coil(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_WRITE_SINGLE_COIL, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t addr  = be16_get(d);
    uint16_t value = be16_get(d + 2);
    if (value != 0x0000 && value != 0xFF00)
        return make_exception(FC_WRITE_SINGLE_COIL, EX_ILLEGAL_DATA_VALUE, out);

    io_.set_coil(addr, value == 0xFF00);
    out[0] = FC_WRITE_SINGLE_COIL;
    std::memcpy(out + 1, d, 4);
    return 5;
}

int ModbusTCPServer::fc06_write_reg(const uint8_t* d, int len, uint8_t* out) {
    if (len < 4) return make_exception(FC_WRITE_SINGLE_REG, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t addr  = be16_get(d);
    uint16_t value = be16_get(d + 2);
    io_.set_register(addr, value);
    out[0] = FC_WRITE_SINGLE_REG;
    std::memcpy(out + 1, d, 4);
    return 5;
}

int ModbusTCPServer::fc15_write_coils(const uint8_t* d, int len, uint8_t* out) {
    if (len < 5) return make_exception(FC_WRITE_MULTI_COILS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start      = be16_get(d);
    uint16_t count      = be16_get(d + 2);
    uint8_t  byte_count = d[4];

    if (len < 5 + byte_count)
        return make_exception(FC_WRITE_MULTI_COILS, EX_ILLEGAL_DATA_VALUE, out);

    for (uint16_t i = 0; i < count; i++) {
        bool bit = (d[5 + i / 8] >> (i % 8)) & 1;
        io_.set_coil(static_cast<uint16_t>(start + i), bit);
    }
    out[0] = FC_WRITE_MULTI_COILS;
    be16_put(out + 1, start);
    be16_put(out + 3, count);
    return 5;
}

int ModbusTCPServer::fc16_write_regs(const uint8_t* d, int len, uint8_t* out) {
    if (len < 5) return make_exception(FC_WRITE_MULTI_REGS, EX_ILLEGAL_DATA_VALUE, out);
    uint16_t start      = be16_get(d);
    uint16_t count      = be16_get(d + 2);
    uint8_t  byte_count = d[4];

    if (count > 123 || len < 5 + byte_count)
        return make_exception(FC_WRITE_MULTI_REGS, EX_ILLEGAL_DATA_VALUE, out);

    for (uint16_t i = 0; i < count; i++) {
        uint16_t val = be16_get(d + 5 + i * 2);
        io_.set_register(static_cast<uint16_t>(start + i), val);
    }
    out[0] = FC_WRITE_MULTI_REGS;
    be16_put(out + 1, start);
    be16_put(out + 3, count);
    return 5;
}

int ModbusTCPServer::fc125_dispatch(const MBAPHeader& hdr,
                                     const uint8_t* pdu, int pdu_len,
                                     uint8_t* out)
{
    /* Build MBAPMSG for ModbusFC125::process125Command */
    MBAPMSG msg{};
    msg.header       = hdr;
    msg.pdu_len      = static_cast<uint16_t>(pdu_len);
    std::memcpy(msg.pdu, pdu, (pdu_len > 253) ? 253 : pdu_len);
    msg.response_buf = out;
    msg.response_len = 0;

    fc125_.process125Command(&msg);
    return msg.response_len;
}

int ModbusTCPServer::make_exception(uint8_t fc, uint8_t code, uint8_t* out) {
    stats_.error_responses++;
    out[0] = fc | 0x80;
    out[1] = code;
    return 2;
}

/* ── Socket helpers ──────────────────────────────────────────────────────── */

bool ModbusTCPServer::recv_exact(socket_t s, uint8_t* buf, int n) {
    int received = 0;
    while (received < n) {
#ifdef _WIN32
        int r = ::recv(s, reinterpret_cast<char*>(buf + received), n - received, 0);
#else
        int r = static_cast<int>(::recv(s, buf + received, n - received, 0));
#endif
        if (r <= 0) return false;
        received += r;
    }
    return true;
}

bool ModbusTCPServer::send_all(socket_t s, const uint8_t* buf, int n) {
    int sent = 0;
    while (sent < n) {
#ifdef _WIN32
        int r = ::send(s, reinterpret_cast<const char*>(buf + sent), n - sent, 0);
#else
        int r = static_cast<int>(::send(s, buf + sent, n - sent, 0));
#endif
        if (r <= 0) return false;
        sent += r;
    }
    return true;
}
