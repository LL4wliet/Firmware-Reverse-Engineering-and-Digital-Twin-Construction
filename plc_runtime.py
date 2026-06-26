"""
m340_twin/plc_runtime.py

PLC runtime modeled from M340 firmware analysis.

Evidence basis:
  - plc_scan_cycle    @ 0x00437374 (4760 bytes, 31 callers)
  - plc_io_update     @ 0x0043af84 (2544 bytes, 29 callers)
    -> first call is FUN_004749e8 (msgQ_send) — queue-driven I/O
  - plc_state_machine @ 0x005196b4 (2092 bytes, 26 callers)
    -> param_1 == 0x800 triggers special state
    -> manages memory allocation for state vectors
    -> 5 parameters: state_id, input_bits, output_bits, mask, result

PLC scan cycle structure (standard IEC 61131-3 + VxWorks specifics):
  1. Read inputs  (plc_io_update input phase)
  2. Execute logic (application code)
  3. Write outputs (plc_io_update output phase)
  4. Service comms (Modbus, I/O scanning)
  Repeat with fixed cycle time
"""

import time
import threading
import logging
from enum import IntEnum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable

logger = logging.getLogger("plc_runtime")

# ─────────────────────────────────────────────────────────────
#  PLC State Machine States
#  Observed from plc_state_machine @ 0x005196b4:
#  - param_1 == 0x800 is a special trigger state
#  - Returns -1 on error states (matches firmware 0xffffffff)
# ─────────────────────────────────────────────────────────────
class PLCState(IntEnum):
    STOPPED     = 0x000   # PLC stopped, outputs zeroed
    STARTING    = 0x001   # initializing
    RUNNING     = 0x002   # normal scan cycle
    HALTED      = 0x003   # fault halt
    DEBUG       = 0x004   # debug/step mode
    RESET       = 0x800   # special reset trigger (from firmware)
    ERROR       = 0xFFF   # error state (maps to -1 return)


# ─────────────────────────────────────────────────────────────
#  I/O Data Model
#  M340 supports:
#  - Digital inputs/outputs (coils, discrete inputs)
#  - Analog inputs/outputs (holding registers, input registers)
#  Modbus mapping: %M (internal), %I (inputs), %Q (outputs)
# ─────────────────────────────────────────────────────────────
@dataclass
class IOImage:
    """
    Process image table modeled from plc_io_update analysis.
    plc_io_update takes (param_1=output_table, param_2=input_table).
    """
    # Coils — %Q (digital outputs) — Modbus FC1/5/15
    coils           : Dict[int, bool]  = field(default_factory=dict)
    # Discrete inputs — %I (digital inputs) — Modbus FC2
    discrete_inputs : Dict[int, bool]  = field(default_factory=dict)
    # Holding registers — %MW (internal words) — Modbus FC3/6/16
    holding_regs    : Dict[int, int]   = field(default_factory=dict)
    # Input registers — %IW (analog inputs) — Modbus FC4
    input_regs      : Dict[int, int]   = field(default_factory=dict)

    def reset(self):
        """Zero all outputs — called on STOPPED state."""
        self.coils.clear()
        self.holding_regs.clear()

    def get_coil(self, addr: int) -> bool:
        return self.coils.get(addr, False)

    def set_coil(self, addr: int, val: bool):
        self.coils[addr] = val

    def get_register(self, addr: int) -> int:
        return self.holding_regs.get(addr, 0)

    def set_register(self, addr: int, val: int):
        self.holding_regs[addr] = val & 0xFFFF  # 16-bit


# ─────────────────────────────────────────────────────────────
#  PLC Scan Cycle
#  Models plc_scan_cycle @ 0x00437374
#  Observed structure from decompiled code:
#  - Large stack frame (0x18c local vars) = complex state
#  - Calls plc_io_update which calls msgQ_send first
#  - Multiple pointer dereferences suggest module array
# ─────────────────────────────────────────────────────────────
class PLCScanCycle:
    """
    PLC scan cycle modeled from plc_scan_cycle @ 0x00437374.

    The firmware function has:
    - 4760 bytes, 31 callers
    - Large stack frame with ~50 local pointer variables
      suggesting iteration over I/O module array
    - Calls plc_io_update (29 callers) for each I/O phase

    We model the four standard phases observed in VxWorks PLCs.
    """

    # Default cycle time for M340 — configurable in Unity Pro
    # Firmware strings show watchdog timing references
    DEFAULT_CYCLE_MS = 10  # 10ms default scan period

    def __init__(self, io_image: IOImage,
                 msg_queue,  # VxMsgQueue for I/O events
                 cycle_ms: int = DEFAULT_CYCLE_MS):
        self.io          = io_image
        self.msg_queue   = msg_queue
        self.cycle_ms    = cycle_ms
        self.cycle_count = 0
        self.state       = PLCState.STOPPED
        self._lock       = threading.Lock()
        self._stop_event = threading.Event()
        self._app_logic  : Optional[Callable] = None

        # Diagnostics — modeled from crash code / diagnostic strings
        self.last_cycle_time_us = 0
        self.max_cycle_time_us  = 0
        self.watchdog_timeout_ms = cycle_ms * 10  # 10x cycle = watchdog

    def register_app_logic(self, fn: Callable):
        """Register user application logic (the PLC program)."""
        self._app_logic = fn

    def _phase_read_inputs(self):
        """
        Phase 1: Read physical inputs into process image.
        Models input phase of plc_io_update @ 0x0043af84.
        Firmware: first call is msgQ_send — reads from I/O modules via queue.
        """
        msg = self.msg_queue.receive(timeout=0)
        if msg:
            if msg.get("type") == "input_update":
                addr = msg.get("address", 0)
                val  = msg.get("value", 0)
                kind = msg.get("kind", "coil")
                if kind == "coil":
                    self.io.discrete_inputs[addr] = bool(val)
                elif kind == "register":
                    self.io.input_regs[addr] = val & 0xFFFF
                logger.debug("[scan] input update: %s[%d]=%s", kind, addr, val)

    def _phase_execute_logic(self):
        """
        Phase 2: Execute application logic.
        Models the PLC program execution between I/O phases.
        plc_state_machine @ 0x005196b4 manages state vectors here.
        """
        if self._app_logic:
            try:
                self._app_logic(self.io, self.cycle_count)
            except Exception as e:
                logger.error("[scan] app logic error: %s", e)
                self.state = PLCState.HALTED

    def _phase_write_outputs(self):
        """
        Phase 3: Write process image to physical outputs.
        Models output phase of plc_io_update.
        """
        # In the twin, outputs are immediately visible via io_image
        # Physical write would happen here on real hardware
        pass

    def _phase_service_comms(self):
        """
        Phase 4: Service communications.
        Modbus requests processed here between scan cycles.
        IOScanning task also synchronized at this phase.
        """
        # Post a status message for monitoring
        if self.cycle_count % 100 == 0:
            logger.debug("[scan] cycle=%d state=%s coils=%d regs=%d",
                         self.cycle_count, self.state.name,
                         len(self.io.coils), len(self.io.holding_regs))

    def run_once(self):
        """Execute one complete scan cycle."""
        if self.state not in (PLCState.RUNNING, PLCState.DEBUG):
            return

        t_start = time.perf_counter()

        with self._lock:
            self._phase_read_inputs()
            self._phase_execute_logic()
            self._phase_write_outputs()
            self._phase_service_comms()
            self.cycle_count += 1

        elapsed_us = int((time.perf_counter() - t_start) * 1_000_000)
        self.last_cycle_time_us = elapsed_us
        if elapsed_us > self.max_cycle_time_us:
            self.max_cycle_time_us = elapsed_us

        # Watchdog check — models crash handler behavior
        if elapsed_us > self.watchdog_timeout_ms * 1000:
            logger.error("[scan] WATCHDOG TIMEOUT: cycle=%d took %d us",
                         self.cycle_count, elapsed_us)
            self.state = PLCState.HALTED

    def run_forever(self):
        """
        Continuous scan loop — models the main plc_scan_cycle loop.
        Runs in the IOScanning task thread.
        """
        logger.info("[scan] starting scan loop (cycle=%dms)", self.cycle_ms)
        self.state = PLCState.RUNNING

        while not self._stop_event.is_set():
            loop_start = time.perf_counter()
            self.run_once()

            # Sleep remainder of cycle time (VxWorks taskDelay equivalent)
            elapsed = time.perf_counter() - loop_start
            sleep_s = max(0, self.cycle_ms / 1000.0 - elapsed)
            if sleep_s > 0:
                time.sleep(sleep_s)

        logger.info("[scan] scan loop stopped after %d cycles",
                    self.cycle_count)

    def start(self):
        self.state = PLCState.RUNNING
        self._stop_event.clear()

    def stop(self):
        self._stop_event.set()
        self.state = PLCState.STOPPED
        self.io.reset()

    def reset(self):
        """Models PLCState.RESET (param_1 == 0x800 in state machine)."""
        logger.info("[scan] PLC RESET triggered")
        self.stop()
        self.cycle_count = 0
        self.last_cycle_time_us = 0
        self.max_cycle_time_us  = 0
        self.state = PLCState.STOPPED

    def diagnostics(self) -> Dict:
        return {
            "state"               : self.state.name,
            "cycle_count"         : self.cycle_count,
            "cycle_period_ms"     : self.cycle_ms,
            "last_cycle_time_us"  : self.last_cycle_time_us,
            "max_cycle_time_us"   : self.max_cycle_time_us,
            "watchdog_timeout_ms" : self.watchdog_timeout_ms,
            "io_coils"            : len(self.io.coils),
            "io_regs"             : len(self.io.holding_regs),
        }
