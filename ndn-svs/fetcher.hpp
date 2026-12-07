/* -*- Mode: C++; c-file-style: "gnu"; indent-tabs-mode:nil -*- */
/*
 * Copyright (c) 2012-2025 University of California, Los Angeles
 *
 * This file is part of ndn-svs, synchronization library for distributed realtime
 * applications for NDN.
 *
 * ndn-svs library is free software: you can redistribute it and/or modify it under the
 * terms of the GNU Lesser General Public License as published by the Free Software
 * Foundation, in version 2.1 of the License.
 *
 * ndn-svs library is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
 * PARTICULAR PURPOSE. See the GNU Lesser General Public License for more details.
 */

#ifndef NDN_SVS_FETCHER_HPP
#define NDN_SVS_FETCHER_HPP

#include "common.hpp"
#include "security-options.hpp"

#include <ndn-cxx/util/scheduler.hpp>

#include <deque>

namespace ndn::svs {

namespace detail {
class Worker;
}

class Fetcher
{
public:
  Fetcher(Face& face, const SecurityOptions& securityOptions);
  ~Fetcher();

  void expressInterest(const ndn::Interest& interest,
                       const ndn::DataCallback& afterSatisfied,
                       const ndn::NackCallback& afterNacked,
                       const ndn::TimeoutCallback& afterTimeout,
                       int nRetries = 0,
                       const ndn::security::DataValidationFailureCallback& afterValidationFailed = nullptr);

private:
  friend class MappingProvider;
  friend class SVSyncBase;
  friend class SVSPubSub;

  Fetcher(Face& face, const SecurityOptions& securityOptions,
          const std::shared_ptr<detail::Worker>& worker);

  using Ticket = std::shared_ptr<const void>;
  using Scope = uint64_t;
  struct QueuedInterest;
  using Attempt = std::shared_ptr<const QueuedInterest>;

  void submit(const Interest& interest, const DataCallback& afterSatisfied,
              const NackCallback& afterNacked, const TimeoutCallback& afterTimeout,
              int nRetries, const ndn::security::DataValidationFailureCallback& afterValidationFailed,
              bool onWorker, Ticket ticket = {}, Scope scope = 0,
              std::shared_ptr<const Data> inlineData = {});
  void cancel(Scope scope);
  void push(QueuedInterest request);
  void processQueue();
  void expressOnFace(const Attempt& attempt);
  void validateOnFace(const Attempt& attempt, const Interest& interest, const Data& data);
  void retry(QueuedInterest request);
  bool retirePending(uint64_t id);
  void dispatch(const Attempt& attempt, std::function<void()> callback);

private:
  const std::shared_ptr<detail::Worker> m_worker;
  const bool m_ownsWorker;
  Face& m_face;
  ndn::Scheduler m_scheduler;
  const SecurityOptions m_securityOptions;

  uint64_t m_interestIdCounter = 0;
  static constexpr size_t WINDOW_SIZE = 10;
  size_t m_windowSize = WINDOW_SIZE;

  struct QueuedInterest
  {
    uint64_t id;
    Interest interest;
    DataCallback afterSatisfied;
    NackCallback afterNacked;
    TimeoutCallback afterTimeout;
    int nRetries;
    int nRetriesOnValidationFail;
    ndn::security::DataValidationFailureCallback afterValidationFailed;
    bool onWorker;
    Ticket ticket;
    Scope scope;
    std::shared_ptr<const Data> inlineData;
  };

  // Worker-owned attempts and window accounting.
  std::deque<Attempt> m_interestQueue;
  std::map<uint64_t, Attempt> m_pendingAttempts;
  std::map<uint64_t, Attempt> m_validatingAttempts;

  // Face owns transport handles and retry timers.
  std::map<uint64_t, ScopedPendingInterestHandle> m_pendingInterests;
  std::map<uint64_t, scheduler::ScopedEventId> m_retryEvents;
  std::shared_ptr<int> m_lifetime = std::make_shared<int>(0);
};

} // namespace ndn::svs

#endif // NDN_SVS_FETCHER_HPP
