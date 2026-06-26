/*
 * plc_runtime.cpp — PLC scan cycle model.
 *
 * Models plc_scan_cycle @ 0x00437374 (4,760 bytes, 31 callers).
 * Four-phase structure derived from call-graph analysis in Ghidra.
 */
#include "plc_runtime.h"
#include <iostream>
#include <thread>
#include <chrono>
#include <stdexcept>

/* ── IOImage ─────────────────────────────────────────────────────────────── */

bool IOImage::get_coil(uint16_t addr) const {
    std::lock_guard<std::mutex> lock(image_mtx_);
    auto it = coils.find(addr);
    return it != coils.end() ? it->second : false;
}

void IOImage::set_coil(uint16_t addr, bool val) {
    std::lock_guard<std::mutex> lock(image_mtx_);
    coils[addr] = val;
}

uint16_t IOImage::get_register(uint16_t addr) const {
    std::lock_guard<std::mutex> lock(image_mtx_);
    auto it = holding_regs.find(addr);
    return it != holding_regs.end() ? it->second : 0;
}

void IOImage::set_register(uint16_t addr, uint16_t val) {
    std::lock_guard<std::mutex> lock(image_mtx_);
    holding_regs[addr] = val;
}

uint16_t IOImage::get_input_reg(uint16_t addr) const {
    std::lock_guard<std::mutex> lock(image_mtx_);
    auto it = input_regs.find(addr);
    return it != input_regs.end() ? it->second : 0;
}

void IOImage::set_input_reg(uint16_t addr, uint16_t val) {
    std::lock_guard<std::mutex> lock(image_mtx_);
    input_regs[addr] = val;
}

/* ── PLCScanCycle ────────────────────────────────────────────────────────── */

PLCScanCycle::PLCScanCycle(IOImage& io,
                            std::shared_ptr<VxMsgQueue> msg_queue,
                            uint32_t cycle_ms)
    : io_(io), msg_queue_(msg_queue), cycle_ms_(cycle_ms),
      state_(PLCState::STOPPED), running_(false),
      watchdog_limit_us_(static_cast<uint64_t>(cycle_ms) * 10 * 1000)
{}

void PLCScanCycle::register_app_logic(AppLogicFn fn) {
    app_logic_ = std::move(fn);
}

void PLCScanCycle::stop() {
    running_ = false;
    state_   = PLCState::STOPPED;
}

ScanCycleDiagnostics PLCScanCycle::diagnostics() const {
    std::lock_guard<std::mutex> lock(diag_mtx_);
    return diag_;
}

/*
 * run_forever — entry point for IOScanning task (priority 110).
 * Models FUN_00438aec scan loop controller which invokes plc_scan_cycle
 * three times for RUN, DEBUG, and STEP states.
 */
void PLCScanCycle::run_forever() {
    running_ = true;
    state_   = PLCState::RUNNING;
    std::cout << "[scan] starting scan loop (cycle=" << cycle_ms_ << "ms)\n";

    last_cycle_time_ = std::chrono::steady_clock::now();

    while (running_) {
        auto t_start = std::chrono::steady_clock::now();

        /* Four-phase scan cycle — matches plc_scan_cycle body structure */
        phase_read_inputs();
        phase_execute_logic();
        phase_write_outputs();
        phase_service_comms();
        check_watchdog();

        auto t_end = std::chrono::steady_clock::now();
        uint64_t elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
            t_end - t_start).count();

        {
            std::lock_guard<std::mutex> lock(diag_mtx_);
            diag_.cycle_count++;
            diag_.last_cycle_time_us = elapsed_us;
            if (elapsed_us > diag_.max_cycle_time_us)
                diag_.max_cycle_time_us = elapsed_us;
            if (elapsed_us < diag_.min_cycle_time_us)
                diag_.min_cycle_time_us = elapsed_us;
        }

        /* Sleep remainder of cycle period */
        uint64_t cycle_us = static_cast<uint64_t>(cycle_ms_) * 1000;
        if (elapsed_us < cycle_us) {
            std::this_thread::sleep_for(
                std::chrono::microseconds(cycle_us - elapsed_us));
        }

        last_cycle_time_ = std::chrono::steady_clock::now();
    }

    state_ = PLCState::STOPPED;
}

void PLCScanCycle::phase_read_inputs() {
    /* In hardware: copy physical I/O → IOImage %I / %IW */
    /* In twin: inputs set externally via Modbus FC02/FC04 — no-op here */
}

void PLCScanCycle::phase_execute_logic() {
    if (app_logic_) {
        uint64_t cycle;
        { std::lock_guard<std::mutex> l(diag_mtx_); cycle = diag_.cycle_count; }
        app_logic_(io_, cycle);
    }
}

void PLCScanCycle::phase_write_outputs() {
    /* In hardware: copy IOImage %Q / %MW → physical I/O */
    /* In twin: outputs already in IOImage, readable via Modbus — no-op here */
}

void PLCScanCycle::phase_service_comms() {
    /* Drain msgQ for any pending I/O events (non-blocking) */
    if (!msg_queue_) return;
    uint8_t  buf[256];
    uint32_t bytes_read = 0;
    msg_queue_->receive(buf, sizeof(buf), bytes_read, 0 /* non-blocking */);
}

void PLCScanCycle::check_watchdog() {
    /* Watchdog fires if time since last cycle exceeds 10x nominal period */
    auto now = std::chrono::steady_clock::now();
    uint64_t since_last_us = std::chrono::duration_cast<std::chrono::microseconds>(
        now - last_cycle_time_).count();

    if (since_last_us > watchdog_limit_us_ && diag_.cycle_count > 0) {
        std::cerr << "[watchdog] TIMEOUT: " << since_last_us << "us > "
                  << watchdog_limit_us_ << "us limit\n";
        state_ = PLCState::ERROR;
    }
}
