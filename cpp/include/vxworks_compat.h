/*
 * vxworks_compat.h
 *
 * VxWorks 6.4 kernel primitive abstractions for the M340 digital twin.
 * Maps VxWorks APIs to C++17 standard threading primitives.
 *
 * Firmware evidence:
 *   msgQ_send    @ 0x004749e8  (349 call sites — dominant IPC mechanism)
 *   msgQ_receive @ 0x00474a70  (344 call sites)
 *   lock_mutex   @ 0x004509f8  (274 call sites — spin-loop semaphore model)
 *   logMsg_wrapper @ 0x0046db7c (1,456 call sites)
 *
 * Task priorities from firmware strings:
 *   tRootTask  = 0    IOScanning = 110
 *   tNetTask   = 50   Messaging  = 120
 *                     tShell     = 250
 */

#pragma once
#include <cstdint>
#include <string>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <memory>
#include <unordered_map>
#include <atomic>
#include <vector>

/* ── Task priority constants (from VxWorks task name strings in firmware) ── */
struct TaskPriority {
    static constexpr int TROOT_TASK  =   0;
    static constexpr int TNET_TASK   =  50;
    static constexpr int IO_SCANNING = 110;
    static constexpr int MESSAGING   = 120;
    static constexpr int TSHELL      = 250;
};

/* ── Message item ─────────────────────────────────────────────────────────── */
struct MsgQItem {
    std::vector<uint8_t> data;
    int                  priority; /* 0 = highest */
};

struct MsgQItemCompare {
    bool operator()(const MsgQItem& a, const MsgQItem& b) const {
        return a.priority > b.priority; /* lower value = higher priority */
    }
};

/*
 * VxMsgQueue — models VxWorks msgQLib.
 *
 * Models msgQ_send @ 0x004749e8 / msgQ_receive @ 0x00474a70.
 * Supports both FIFO and priority ordering to match observed
 * VxWorks MSG_Q_FIFO / MSG_Q_PRIORITY semantics.
 *
 * 5 pure-producer functions identified in firmware (call msgQ_send
 * but never msgQ_receive) — characteristic of interrupt-driven I/O handlers.
 * Three share identical binary size (1,668 bytes) — same driver template
 * reused for 3 I/O module types.
 */
class VxMsgQueue {
public:
    explicit VxMsgQueue(const std::string& name,
                        uint32_t max_msgs  = 64,
                        uint32_t max_len   = 256,
                        bool     priority_q = false);

    /* Models msgQ_send @ 0x004749e8 */
    bool send(const void* buf, uint32_t nbytes, int priority = 0,
              int timeout_ms = -1);

    /* Models msgQ_receive @ 0x00474a70 */
    bool receive(void* buf, uint32_t max_bytes, uint32_t& bytes_read,
                 int timeout_ms = -1);

    const std::string& name() const { return name_; }
    uint32_t num_msgs() const;

private:
    std::string    name_;
    uint32_t       max_msgs_;
    uint32_t       max_len_;
    bool           priority_q_;
    mutable std::mutex mtx_;
    std::condition_variable cv_;

    std::queue<MsgQItem>                                      fifo_;
    std::priority_queue<MsgQItem, std::vector<MsgQItem>,
                        MsgQItemCompare>                       pq_;
};

/*
 * VxSemaphore — models VxWorks semaphore spin-loop.
 *
 * Derived from lock_mutex @ 0x004509f8 (156 bytes, 274 callers).
 * The function implements a spin-wait loop characteristic of
 * VxWorks semBTake/semMTake before blocking.
 * Models both binary (semBCreate) and mutex (semMCreate) semantics.
 */
class VxSemaphore {
public:
    explicit VxSemaphore(bool initially_given = true);

    /* Models semTake — blocks until available */
    bool take(int timeout_ms = -1);

    /* Models semGive — releases one waiter */
    void give();

private:
    std::mutex              mtx_;
    std::condition_variable cv_;
    bool                    available_;
};

/* ── Task state — mirrors VxWorks WIND_TCB states ──────────────────────── */
enum class VxTaskState {
    IDLE      = 0,
    READY     = 1,
    RUNNING   = 2,
    SUSPENDED = 3,
    DELETED   = 4
};

/*
 * VxTask — models VxWorks taskSpawn / task lifecycle.
 * Priority, stack size, and entry point match firmware task names
 * observed in string analysis.
 */
class VxTask {
public:
    VxTask(const std::string& name, int priority,
           std::function<void()> entry, uint32_t stack_size = 16384);
    ~VxTask();

    void        spawn();
    void        suspend();
    void        resume();
    void        delete_task();

    VxTaskState state()    const { return state_.load(); }
    int         priority() const { return priority_; }
    const std::string& name() const { return name_; }

private:
    std::string              name_;
    int                      priority_;
    uint32_t                 stack_size_;
    std::function<void()>    entry_;
    std::thread              thread_;
    std::atomic<VxTaskState> state_;
};

/*
 * VxWorksKernel — kernel context: task registry, msgQ and semaphore factory.
 * Models VxWorks usrRoot task spawning subsystem tasks in priority order.
 */
class VxWorksKernel {
public:
    VxWorksKernel();
    ~VxWorksKernel();

    std::shared_ptr<VxMsgQueue>   msgq_create(const std::string& name,
                                               uint32_t max_msgs = 64,
                                               uint32_t max_len  = 256);
    std::shared_ptr<VxSemaphore>  sem_create(bool initially_given = true);
    std::shared_ptr<VxTask>       task_spawn(const std::string& name,
                                              int priority,
                                              std::function<void()> entry,
                                              uint32_t stack_size = 16384);

private:
    std::mutex mtx_;
    std::unordered_map<std::string, std::shared_ptr<VxTask>>     tasks_;
    std::unordered_map<std::string, std::shared_ptr<VxMsgQueue>> msgqs_;
};
