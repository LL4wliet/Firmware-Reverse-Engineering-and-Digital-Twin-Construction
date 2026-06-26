/*
 * plc_runtime.h
 *
 * PLC scan cycle model derived from M340 firmware analysis.
 *
 * plc_scan_cycle @ 0x00437374 (4,760 bytes, 31 callers)
 *   Entry point:      FUN_005e0db4
 *   Scan loop ctrl:   FUN_00438aec  (invokes plc_scan_cycle 3x for RUN/DEBUG/STEP)
 *
 * PLCState values from plc_state_machine @ 0x005196b4:
 *   STOPPED = 0x000
 *   RUNNING = 0x002
 *   RESET   = 0x800
 *   ERROR   = 0xFFF
 *
 * IOImage models M340 memory areas: %Q (coils), %I (discrete inputs),
 *   %MW (holding registers), %IW (input registers).
 */

#pragma once
#include "vxworks_compat.h"
#include <cstdint>
#include <functional>
#include <unordered_map>
#include <atomic>
#include <mutex>
#include <chrono>

/*
 * PLCState — from plc_state_machine @ 0x005196b4.
 * Values read directly from decompiled branch targets.
 */
enum class PLCState : uint32_t {
    STOPPED = 0x000,
    RUNNING = 0x002,
    RESET   = 0x800,
    ERROR   = 0xFFF
};

/*
 * IOImage — M340 process data table.
 * Models the four memory areas of the Modicon M340:
 *   %Q  coils            (bool, read-write)
 *   %I  discrete inputs  (bool, read-only from Modbus client perspective)
 *   %MW holding regs     (uint16, read-write)
 *   %IW input regs       (uint16, read-only from Modbus client perspective)
 *
 * Thread-safe: all methods lock image_mtx_.
 */
struct IOImage {
    mutable std::mutex image_mtx_;

    std::unordered_map<uint16_t, bool>     coils;          /* %Q */
    std::unordered_map<uint16_t, bool>     discrete_inputs;/* %I */
    std::unordered_map<uint16_t, uint16_t> holding_regs;   /* %MW */
    std::unordered_map<uint16_t, uint16_t> input_regs;     /* %IW */

    /* %Q coil access */
    bool     get_coil(uint16_t addr) const;
    void     set_coil(uint16_t addr, bool val);

    /* %MW holding register access */
    uint16_t get_register(uint16_t addr) const;
    void     set_register(uint16_t addr, uint16_t val);

    /* %IW input register access */
    uint16_t get_input_reg(uint16_t addr) const;
    void     set_input_reg(uint16_t addr, uint16_t val);
};

/*
 * ScanCycleDiagnostics — runtime metrics for paper evaluation table.
 * Reported via tSysMon task (priority 200).
 */
struct ScanCycleDiagnostics {
    uint64_t cycle_count        = 0;
    uint64_t last_cycle_time_us = 0;
    uint64_t max_cycle_time_us  = 0;
    uint64_t min_cycle_time_us  = UINT64_MAX;
};

/* Application logic callback — models Unity Pro compiled user program */
using AppLogicFn = std::function<void(IOImage&, uint64_t cycle)>;

/*
 * PLCScanCycle — models plc_scan_cycle @ 0x00437374.
 *
 * Four-phase loop (from call-graph analysis of plc_scan_cycle body):
 *   1. read_inputs   — copy physical I/O to IOImage
 *   2. execute_logic — run registered app-logic callback
 *   3. write_outputs — copy IOImage to physical I/O
 *   4. service_comms — drain msgQ for Modbus/comms events
 *
 * Watchdog configured at 10x nominal cycle period (from firmware string analysis).
 * Scan loop controller (FUN_00438aec) invokes scan cycle 3x: RUN, DEBUG, STEP states.
 */
class PLCScanCycle {
public:
    explicit PLCScanCycle(IOImage&                     io,
                          std::shared_ptr<VxMsgQueue>  msg_queue,
                          uint32_t                     cycle_ms = 10);

    void register_app_logic(AppLogicFn fn);

    /* Entry point for IOScanning task (priority 110) */
    void run_forever();
    void stop();

    PLCState            state() const  { return state_.load(); }
    uint64_t            cycle_count() const { return diag_.cycle_count; }
    ScanCycleDiagnostics diagnostics() const;

private:
    void phase_read_inputs();
    void phase_execute_logic();
    void phase_write_outputs();
    void phase_service_comms();
    void check_watchdog();

    IOImage&                     io_;
    std::shared_ptr<VxMsgQueue>  msg_queue_;
    uint32_t                     cycle_ms_;
    AppLogicFn                   app_logic_;

    std::atomic<PLCState>        state_;
    std::atomic<bool>            running_;

    mutable std::mutex           diag_mtx_;
    ScanCycleDiagnostics         diag_;

    /* Watchdog at 10x nominal cycle period */
    std::chrono::steady_clock::time_point last_cycle_time_;
    uint64_t                              watchdog_limit_us_;
};
