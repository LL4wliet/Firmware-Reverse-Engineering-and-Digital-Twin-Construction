/*
 * vxworks_compat.cpp — VxWorks 6.4 kernel primitive implementations.
 */
#include "vxworks_compat.h"
#include <stdexcept>
#include <chrono>
#include <iostream>
#include <cstring>

/* ── VxMsgQueue ─────────────────────────────────────────────────────────── */

VxMsgQueue::VxMsgQueue(const std::string& name, uint32_t max_msgs,
                        uint32_t max_len, bool priority_q)
    : name_(name), max_msgs_(max_msgs), max_len_(max_len),
      priority_q_(priority_q)
{
    std::cout << "[kernel] msgQ created: " << name << "\n";
}

bool VxMsgQueue::send(const void* buf, uint32_t nbytes,
                       int priority, int timeout_ms)
{
    std::unique_lock<std::mutex> lock(mtx_);

    auto pred = [this]{ return (priority_q_ ? 0u : fifo_.size()) +
                                (priority_q_ ? pq_.size() : 0u) < max_msgs_; };

    if (timeout_ms < 0) {
        cv_.wait(lock, pred);
    } else if (timeout_ms == 0) {
        if (!pred()) return false;
    } else {
        if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred))
            return false;
    }

    uint32_t copy_len = (nbytes > max_len_) ? max_len_ : nbytes;
    MsgQItem item;
    item.priority = priority;
    item.data.assign(static_cast<const uint8_t*>(buf),
                     static_cast<const uint8_t*>(buf) + copy_len);

    if (priority_q_) pq_.push(std::move(item));
    else             fifo_.push(std::move(item));

    cv_.notify_one();
    return true;
}

bool VxMsgQueue::receive(void* buf, uint32_t max_bytes,
                          uint32_t& bytes_read, int timeout_ms)
{
    std::unique_lock<std::mutex> lock(mtx_);

    auto not_empty = [this]{
        return priority_q_ ? !pq_.empty() : !fifo_.empty();
    };

    if (timeout_ms < 0) {
        cv_.wait(lock, not_empty);
    } else if (timeout_ms == 0) {
        if (!not_empty()) return false;
    } else {
        if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), not_empty))
            return false;
    }

    MsgQItem item;
    if (priority_q_) {
        item = pq_.top();
        pq_.pop();
    } else {
        item = std::move(fifo_.front());
        fifo_.pop();
    }

    bytes_read = static_cast<uint32_t>(item.data.size());
    if (bytes_read > max_bytes) bytes_read = max_bytes;
    std::memcpy(buf, item.data.data(), bytes_read);

    cv_.notify_one();
    return true;
}

uint32_t VxMsgQueue::num_msgs() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return static_cast<uint32_t>(priority_q_ ? pq_.size() : fifo_.size());
}

/* ── VxSemaphore ─────────────────────────────────────────────────────────── */

VxSemaphore::VxSemaphore(bool initially_given)
    : available_(initially_given) {}

bool VxSemaphore::take(int timeout_ms) {
    std::unique_lock<std::mutex> lock(mtx_);
    auto pred = [this]{ return available_; };

    if (timeout_ms < 0) {
        cv_.wait(lock, pred);
    } else if (timeout_ms == 0) {
        if (!available_) return false;
    } else {
        if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), pred))
            return false;
    }
    available_ = false;
    return true;
}

void VxSemaphore::give() {
    std::lock_guard<std::mutex> lock(mtx_);
    available_ = true;
    cv_.notify_one();
}

/* ── VxTask ──────────────────────────────────────────────────────────────── */

VxTask::VxTask(const std::string& name, int priority,
               std::function<void()> entry, uint32_t stack_size)
    : name_(name), priority_(priority), stack_size_(stack_size),
      entry_(std::move(entry)),
      state_(VxTaskState::IDLE)
{}

VxTask::~VxTask() {
    delete_task();
    if (thread_.joinable()) thread_.join();
}

void VxTask::spawn() {
    state_ = VxTaskState::READY;
    thread_ = std::thread([this] {
        state_ = VxTaskState::RUNNING;
        entry_();
        state_ = VxTaskState::DELETED;
    });
    std::cout << "[task] spawned: " << name_
              << " (priority=" << priority_ << ")\n";
}

void VxTask::suspend() {
    state_ = VxTaskState::SUSPENDED;
}

void VxTask::resume() {
    if (state_ == VxTaskState::SUSPENDED)
        state_ = VxTaskState::RUNNING;
}

void VxTask::delete_task() {
    state_ = VxTaskState::DELETED;
}

/* ── VxWorksKernel ───────────────────────────────────────────────────────── */

VxWorksKernel::VxWorksKernel() {
    std::cout << "[kernel] VxWorks 6.4 kernel initialized\n";
}

VxWorksKernel::~VxWorksKernel() {
    std::lock_guard<std::mutex> lock(mtx_);
    for (auto& [name, task] : tasks_) task->delete_task();
}

std::shared_ptr<VxMsgQueue>
VxWorksKernel::msgq_create(const std::string& name,
                             uint32_t max_msgs, uint32_t max_len)
{
    auto q = std::make_shared<VxMsgQueue>(name, max_msgs, max_len);
    std::lock_guard<std::mutex> lock(mtx_);
    msgqs_[name] = q;
    return q;
}

std::shared_ptr<VxSemaphore>
VxWorksKernel::sem_create(bool initially_given)
{
    return std::make_shared<VxSemaphore>(initially_given);
}

std::shared_ptr<VxTask>
VxWorksKernel::task_spawn(const std::string& name, int priority,
                           std::function<void()> entry, uint32_t stack_size)
{
    auto task = std::make_shared<VxTask>(name, priority,
                                          std::move(entry), stack_size);
    task->spawn();
    std::lock_guard<std::mutex> lock(mtx_);
    tasks_[name] = task;
    return task;
}
