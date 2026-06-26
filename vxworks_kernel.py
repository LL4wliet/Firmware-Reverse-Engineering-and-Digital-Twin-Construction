"""
m340_twin/vxworks_kernel.py

VxWorks 6.4 kernel primitives modeled from M340 firmware analysis.

Evidence basis:
  - msgQ_send  @ 0x004749e8 (789 callers, 124 bytes)
  - msgQ_receive @ 0x00474a70 (783 callers, 100 bytes)
  - lock_mutex @ 0x004509f8 (423 callers, 156 bytes)
    -> spin-loop calling msgQ_send then msgQ_receive
  - unlock_mutex @ 0x00455908 (420 callers, 24 bytes)
    -> minimal stub (no-op in decompiled code)
  - semaphore_take @ 0x0036d154 (16 bytes)
  - logMsg_wrapper @ 0x0046db7c (2521 callers)
"""

import threading
import queue
import time
import logging
from dataclasses import dataclass, field
from typing import Optional, Any, Dict, List

logger = logging.getLogger("vxworks_kernel")

# ─────────────────────────────────────────────────────────────
#  VxWorks Task Priority Constants
#  Observed from firmware task strings and scheduling patterns
# ─────────────────────────────────────────────────────────────
TASK_PRIORITY = {
    "tRootTask"   : 0,    # highest - system init
    "tExcTask"    : 0,    # exception handler
    "tLogTask"    : 25,   # logging
    "tNetTask"    : 50,   # network stack
    "tHttpTask"   : 100,  # HTTP server
    "tErfTask"    : 100,  # ERF (Event Reporting Framework)
    "IOScanning"  : 110,  # I/O scan loop  
    "Messaging"   : 120,  # inter-device messaging
    "Bandwidth"   : 130,  # bandwidth monitor
    "GlobalData"  : 130,  # global data manager
    "tftpTask"    : 150,  # TFTP
    "tWdbTask"    : 200,  # Wind Debug Bridge
    "tShell"      : 250,  # shell
}

# ─────────────────────────────────────────────────────────────
#  Message Queue (modeled from msgQ_send/msgQ_receive analysis)
#  Decompiled code shows:
#  - Priority-based insertion via FUN_00475588
#  - Direct head/tail assignment when queue empty or count==0
#  - Separate DAT pointers for head, tail, count per queue
# ─────────────────────────────────────────────────────────────
class VxMsgQueue:
    """
    VxWorks message queue modeled from firmware analysis.
    msgQ_send @ 0x004749e8: inserts at tail or priority position
    msgQ_receive @ 0x00474a70: removes from head
    """
    def __init__(self, name: str, max_msgs: int = 64,
                 max_msg_len: int = 256, options: int = 0):
        self.name       = name
        self.max_msgs   = max_msgs
        self.max_msg_len = max_msg_len
        self.options    = options  # 0=FIFO, 1=PRIORITY
        self._queue     = queue.Queue(maxsize=max_msgs)
        self._lock      = threading.Lock()
        self.send_count = 0
        self.recv_count = 0

    def send(self, msg: Any, priority: int = 0,
             timeout: float = 0) -> bool:
        """
        Models msgQ_send @ 0x004749e8.
        Returns True on success, False on timeout/full.
        """
        try:
            if timeout == 0:
                self._queue.put_nowait((priority, self.send_count, msg))
            else:
                self._queue.put((priority, self.send_count, msg),
                                timeout=timeout)
            self.send_count += 1
            logger.debug("[msgQ:%s] send count=%d", self.name, self.send_count)
            return True
        except queue.Full:
            logger.warning("[msgQ:%s] queue full, send failed", self.name)
            return False

    def receive(self, timeout: Optional[float] = None) -> Optional[Any]:
        """
        Models msgQ_receive @ 0x00474a70.
        Returns message or None on timeout.
        """
        try:
            if timeout is None:
                item = self._queue.get(block=True)
            elif timeout == 0:
                item = self._queue.get_nowait()
            else:
                item = self._queue.get(timeout=timeout)
            self.recv_count += 1
            _, _, msg = item
            logger.debug("[msgQ:%s] receive count=%d", self.name, self.recv_count)
            return msg
        except queue.Empty:
            return None

    def num_msgs(self) -> int:
        return self._queue.qsize()


# ─────────────────────────────────────────────────────────────
#  VxWorks Semaphore (modeled from semaphore_take/give)
#  semaphore_take @ 0x0036d154 (16 bytes - binary semaphore)
#  lock_mutex @ 0x004509f8 spin-loops on msgQ_send/receive
# ─────────────────────────────────────────────────────────────
class VxSemaphore:
    """
    VxWorks binary/counting semaphore.
    lock_mutex decompiled code shows spin on msgQ pair —
    we model this as a standard threading event.
    """
    def __init__(self, name: str, initial: int = 1):
        self.name     = name
        self._sem     = threading.Semaphore(initial)
        self.taken_by = None

    def take(self, timeout: Optional[float] = None) -> bool:
        """semaphore_take @ 0x0036d154"""
        result = self._sem.acquire(timeout=timeout if timeout else 1e9)
        if result:
            self.taken_by = threading.current_thread().name
            logger.debug("[sem:%s] taken by %s", self.name, self.taken_by)
        return result

    def give(self) -> None:
        """semaphore_give — observed at 0x004669d4 call pattern"""
        self.taken_by = None
        self._sem.release()
        logger.debug("[sem:%s] given", self.name)


# ─────────────────────────────────────────────────────────────
#  VxWorks Task (modeled from taskSpawn strings + task name analysis)
#  Tasks observed: tHttpTask, tErfTask, IOScanning, Messaging,
#                  Bandwidth, GlobalData, tftpTask, tShell
# ─────────────────────────────────────────────────────────────
class VxTask:
    """
    VxWorks task modeled from taskSpawn call patterns.
    Each task runs in its own thread with the priority
    and scheduling behavior observed in firmware strings.
    """
    def __init__(self, name: str, priority: int,
                 entry_point, stack_size: int = 8192,
                 args: tuple = ()):
        self.name        = name
        self.priority    = priority
        self.entry_point = entry_point
        self.stack_size  = stack_size
        self.args        = args
        self.tid         = None
        self._thread     = None
        self._stop_event = threading.Event()
        self.state       = "IDLE"  # IDLE, READY, RUNNING, SUSPENDED, DELETED

    def spawn(self) -> bool:
        """Models taskSpawn VxWorks API call."""
        try:
            self._thread = threading.Thread(
                target=self._run,
                name=self.name,
                daemon=True
            )
            self._thread.start()
            self.tid   = self._thread.ident
            self.state = "READY"
            logger.info("[task] spawned: %s (priority=%d, tid=%d)",
                        self.name, self.priority, self.tid)
            return True
        except Exception as e:
            logger.error("[task] spawn failed: %s - %s", self.name, e)
            return False

    def _run(self):
        self.state = "RUNNING"
        try:
            self.entry_point(*self.args)
        except StopIteration:
            pass
        except Exception as e:
            logger.error("[task:%s] exception: %s", self.name, e)
        finally:
            self.state = "DELETED"

    def suspend(self):
        self._stop_event.set()
        self.state = "SUSPENDED"

    def is_running(self) -> bool:
        return self._thread and self._thread.is_alive()


# ─────────────────────────────────────────────────────────────
#  VxWorks Kernel — task registry and IPC coordination
# ─────────────────────────────────────────────────────────────
class VxWorksKernel:
    """
    Minimal VxWorks 6.4 kernel simulation.
    Manages tasks, message queues, and semaphores
    as observed in the M340 firmware.
    """
    def __init__(self):
        self.tasks      : Dict[str, VxTask]      = {}
        self.msg_queues : Dict[str, VxMsgQueue]  = {}
        self.semaphores : Dict[str, VxSemaphore] = {}
        self._lock      = threading.Lock()
        logger.info("[kernel] VxWorks 6.4 kernel initialized")

    def task_spawn(self, name: str, priority: int,
                   entry_point, stack_size: int = 8192,
                   args: tuple = ()) -> Optional[VxTask]:
        task = VxTask(name, priority, entry_point, stack_size, args)
        if task.spawn():
            with self._lock:
                self.tasks[name] = task
            return task
        return None

    def msgq_create(self, name: str, max_msgs: int = 64,
                    max_msg_len: int = 256) -> VxMsgQueue:
        q = VxMsgQueue(name, max_msgs, max_msg_len)
        with self._lock:
            self.msg_queues[name] = q
        logger.info("[kernel] msgQ created: %s", name)
        return q

    def sem_create(self, name: str,
                   initial: int = 1) -> VxSemaphore:
        s = VxSemaphore(name, initial)
        with self._lock:
            self.semaphores[name] = s
        logger.info("[kernel] semaphore created: %s", name)
        return s

    def log_msg(self, fmt: str, *args):
        """Models logMsg_wrapper @ 0x0046db7c (2521 callers)"""
        logger.debug("[logMsg] " + fmt, *args)

    def status(self) -> Dict:
        return {
            "tasks": {
                name: {"state": t.state, "priority": t.priority}
                for name, t in self.tasks.items()
            },
            "msg_queues": {
                name: {"pending": q.num_msgs(),
                       "sent": q.send_count,
                       "received": q.recv_count}
                for name, q in self.msg_queues.items()
            },
            "semaphores": {
                name: {"taken_by": s.taken_by}
                for name, s in self.semaphores.items()
            }
        }
