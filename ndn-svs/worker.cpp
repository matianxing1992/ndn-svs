/* -*- Mode: C++; c-file-style: "gnu"; indent-tabs-mode:nil -*- */
/*
 * Copyright (c) 2012-2025 University of California, Los Angeles
 * This file is part of ndn-svs, synchronization library for distributed realtime
 * applications for NDN.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "worker.hpp"

#include <boost/asio/post.hpp>

namespace ndn::svs::detail {
namespace {

constexpr size_t MAX_OPERATIONS = 64;
// Keep capacity for incoming Sync and fetch work even if a caller keeps publishing.
constexpr size_t MAX_PUBLICATIONS = MAX_OPERATIONS / 2;
constexpr size_t MAX_CONTROL_COMMANDS = 16;
constexpr size_t MAX_PENDING_BYTES = 8 * 1024 * 1024;
thread_local const Worker* currentWorker = nullptr;

bool
reserveSlot(std::atomic_size_t& count, size_t limit)
{
  auto value = count.load();
  while (value < limit) {
    if (count.compare_exchange_weak(value, value + 1))
      return true;
  }
  return false;
}

} // namespace

Worker::Worker(boost::asio::io_context& face)
  : m_face(face)
  , m_thread([this] { run(); })
{
}

Worker::~Worker()
{
  close();
}

Worker::Ticket
Worker::reserve(size_t bytes)
{
  return reserve(bytes, false);
}

Worker::Ticket
Worker::reservePublication(size_t bytes)
{
  return reserve(bytes, true);
}

Worker::Ticket
Worker::reserve(size_t bytes, bool isPublication)
{
  auto admission = m_admission;
  if (admission->closed || bytes > MAX_PENDING_BYTES)
    return {};
  if (isPublication && !reserveSlot(admission->publications, MAX_PUBLICATIONS))
    return {};
  if (!reserveSlot(admission->outstanding, MAX_OPERATIONS)) {
    if (isPublication)
      --admission->publications;
    return {};
  }

  auto retained = admission->bytes.load();
  do {
    if (retained > MAX_PENDING_BYTES - bytes) {
      --admission->outstanding;
      if (isPublication)
        --admission->publications;
      return {};
    }
  } while (!admission->bytes.compare_exchange_weak(retained, retained + bytes));

  return Ticket(admission.get(), [admission, bytes, isPublication] (const void*) {
    admission->bytes -= bytes;
    --admission->outstanding;
    if (isPublication)
      --admission->publications;
  });
}

Worker::Ticket
Worker::require(size_t bytes)
{
  auto ticket = reserve(bytes);
  if (!ticket)
    throw std::runtime_error("SVS worker is closed or its pending work limit was reached");
  return ticket;
}

bool
Worker::post(Task task, Ticket ticket)
{
  return ticket && enqueue(std::move(task), std::move(ticket), false);
}

bool
Worker::enqueue(Task task, Ticket ticket, bool control)
{
  {
    std::lock_guard lock(m_mutex);
    if (m_admission->closed || (control && m_controlCount >= MAX_CONTROL_COMMANDS))
      return false;
    m_commands.push_back({std::move(task), std::move(ticket), control});
    if (control)
      ++m_controlCount;
  }
  m_ready.notify_one();
  return true;
}

void
Worker::onFace(Task task, Ticket ticket)
{
  boost::asio::post(m_face, [admission = m_admission, task = std::move(task),
                            ticket = std::move(ticket)] {
    if (!admission->closed)
      task();
  });
}

bool
Worker::isCurrent() const
{
  return currentWorker == this;
}

void
Worker::close()
{
  std::deque<Command> discarded;
  {
    std::lock_guard lock(m_mutex);
    m_admission->closed = true;
    discarded.swap(m_commands);
    m_controlCount = 0;
  }
  discarded.clear();
  m_ready.notify_one();
  if (m_thread.joinable())
    m_thread.join();
}

void
Worker::run()
{
  currentWorker = this;
  for (;;) {
    Command command;
    {
      std::unique_lock lock(m_mutex);
      m_ready.wait(lock, [this] {
        return m_admission->closed || !m_commands.empty();
      });
      if (m_admission->closed)
        break;
      command = std::move(m_commands.front());
      m_commands.pop_front();
      if (command.isControl)
        --m_controlCount;
    }
    try {
      command.task();
    }
    catch (...) {
      onFace([error = std::current_exception()] { std::rethrow_exception(error); },
             std::move(command.ticket));
    }
  }
  currentWorker = nullptr;
}

} // namespace ndn::svs::detail
