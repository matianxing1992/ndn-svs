/* -*- Mode: C++; c-file-style: "gnu"; indent-tabs-mode:nil -*- */
/*
 * Copyright (c) 2012-2025 University of California, Los Angeles
 * This file is part of ndn-svs, synchronization library for distributed realtime
 * applications for NDN.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef NDN_SVS_WORKER_HPP
#define NDN_SVS_WORKER_HPP

#include <boost/asio/io_context.hpp>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>

namespace ndn::svs::detail {

/** Private serial executor shared by the components of a single SVS instance. */
class Worker
{
public:
  explicit Worker(boost::asio::io_context& face);
  Worker(boost::asio::io_context& face, boost::asio::io_context& application);
  ~Worker();

  Worker(const Worker&) = delete;
  Worker& operator=(const Worker&) = delete;

  using Task = std::function<void()>;

  /** Own the capacity for an asynchronous operation until its last continuation retires. */
  using Ticket = std::shared_ptr<const void>;

  /** Reason a reservation was rejected; limit reasons are temporary. */
  enum class ReservationStatus
  {
    SUCCESS,
    CLOSED,
    PUBLICATION_LIMIT,
    OPERATION_LIMIT,
    BYTE_LIMIT,
    OVERSIZED,
  };

  Ticket reserve(size_t bytes = 0);
  Ticket reserveIncoming();
  Ticket reservePublication(size_t bytes, ReservationStatus* status = nullptr);
  Ticket require(size_t bytes = 0);
  /** Release publication credit on this Worker, keeping operation and byte credits. */
  void releasePublication(const Ticket& ticket) noexcept;
  bool post(Task task, Ticket ticket);
  void onFace(Task task, Ticket ticket = {});
  void onApplication(Task task, Ticket ticket = {});

  bool isCurrent() const;
  void close();

  /** The result is independent of Face progress, including when called from Face. */
  template<typename F>
  auto call(F&& task) -> std::invoke_result_t<F>
  {
    if (isCurrent())
      return std::forward<F>(task)();

    using Result = std::invoke_result_t<F>;
    auto request = std::make_shared<std::packaged_task<Result()>>(std::forward<F>(task));
    auto result = request->get_future();
    if (!enqueue([request] { (*request)(); }, {}, true))
      throw std::runtime_error("SVS worker cannot accept a synchronous command");
    request.reset();
    return result.get();
  }

private:
  struct Admission
  {
    std::atomic_bool closed{false};
    std::atomic_size_t outstanding{0};
    std::atomic_size_t publications{0};
    std::atomic_size_t bytes{0};
  };

  struct TicketDeleter
  {
    std::shared_ptr<Admission> admission;
    size_t bytes;
    bool ownsPublication;

    void operator()(const void*) const noexcept;
    void releasePublication() noexcept;
  };

  struct Command
  {
    Task task;
    Ticket ticket;
    bool isControl;
  };

  Ticket reserve(size_t bytes, bool isPublication, size_t operationLimit,
                 ReservationStatus* status = nullptr);
  bool enqueue(Task task, Ticket ticket, bool control);
  void postOn(boost::asio::io_context& io, Task task, Ticket ticket);
  void run();

  boost::asio::io_context& m_face;
  boost::asio::io_context& m_application;
  const std::shared_ptr<Admission> m_admission = std::make_shared<Admission>();
  std::mutex m_mutex;
  std::condition_variable m_ready;
  std::deque<Command> m_commands;
  size_t m_controlCount = 0;
  std::thread m_thread;
};

} // namespace ndn::svs::detail

#endif // NDN_SVS_WORKER_HPP
