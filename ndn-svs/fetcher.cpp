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

#include "fetcher.hpp"
#include "worker.hpp"
#include "security-options.hpp"

#include <algorithm>

namespace ndn::svs {

Fetcher::Fetcher(Face& face, const SecurityOptions& securityOptions)
  : Fetcher(face, securityOptions, nullptr)
{
}

Fetcher::Fetcher(Face& face, const SecurityOptions& securityOptions,
                 const std::shared_ptr<detail::Worker>& worker)
  : m_worker(worker ? worker : std::make_shared<detail::Worker>(face.getIoContext()))
  , m_ownsWorker(!worker)
  , m_face(face)
  , m_scheduler(face.getIoContext())
  , m_securityOptions(securityOptions)
{
}

Fetcher::~Fetcher()
{
  if (m_ownsWorker)
    m_worker->close();
  m_lifetime.reset();
}

void
Fetcher::expressInterest(const Interest& interest, const DataCallback& afterSatisfied,
                         const NackCallback& afterNacked, const TimeoutCallback& afterTimeout,
                         int nRetries,
                         const ndn::security::DataValidationFailureCallback& afterValidationFailed)
{
  submit(interest, afterSatisfied, afterNacked, afterTimeout, nRetries, afterValidationFailed, false);
}

void
Fetcher::submit(const Interest& interest, const DataCallback& afterSatisfied,
                const NackCallback& afterNacked, const TimeoutCallback& afterTimeout, int nRetries,
                const ndn::security::DataValidationFailureCallback& afterValidationFailed,
                bool onWorker, Ticket ticket, Scope scope, std::shared_ptr<const Data> inlineData)
{
  if (!ticket)
    ticket = m_worker->require();
  QueuedInterest request{0, interest, afterSatisfied, afterNacked, afterTimeout, nRetries,
                         m_securityOptions.nRetriesOnValidationFail, afterValidationFailed,
                         onWorker, ticket, scope, std::move(inlineData)};
  if (m_worker->isCurrent()) {
    push(std::move(request));
  }
  else if (!m_worker->post([this, request = std::move(request)]() mutable {
    push(std::move(request));
  }, ticket)) {
    NDN_THROW(std::runtime_error("SVS worker closed before admitting a fetch"));
  }
}

void
Fetcher::push(QueuedInterest request)
{
  request.id = ++m_interestIdCounter;
  m_interestQueue.push_back(std::make_shared<const QueuedInterest>(std::move(request)));
  processQueue();
}

void
Fetcher::retry(QueuedInterest request)
{
  request.inlineData.reset();
  request.interest.refreshNonce();
  push(std::move(request));
}

void
Fetcher::processQueue()
{
  while (!m_interestQueue.empty() && m_pendingAttempts.size() < m_windowSize) {
    auto attempt = std::move(m_interestQueue.front());
    m_interestQueue.pop_front();
    m_pendingAttempts.emplace(attempt->id, attempt);
    m_worker->onFace([this, pending = std::weak_ptr(attempt)] {
      if (auto attempt = pending.lock())
        expressOnFace(attempt);
    }, attempt->ticket);
  }
}

void
Fetcher::cancel(Scope scope)
{
  m_interestQueue.erase(std::remove_if(m_interestQueue.begin(), m_interestQueue.end(),
    [&] (const auto& attempt) { return attempt->scope == scope; }), m_interestQueue.end());
  std::vector<uint64_t> canceled;
  Ticket ticket;
  auto remove = [&] (auto& attempts) {
    for (auto it = attempts.begin(); it != attempts.end();) {
      if (it->second->scope == scope) {
        ticket = it->second->ticket;
        canceled.push_back(it->first);
        it = attempts.erase(it);
      }
      else {
        ++it;
      }
    }
  };
  remove(m_pendingAttempts);
  remove(m_validatingAttempts);
  if (!canceled.empty()) {
    m_worker->onFace([this, canceled = std::move(canceled)] {
      for (auto id : canceled) {
        m_pendingInterests.erase(id);
        m_retryEvents.erase(id);
      }
    }, std::move(ticket));
  }
  processQueue();
}

bool
Fetcher::retirePending(uint64_t id)
{
  if (m_pendingAttempts.erase(id) == 0)
    return false;
  processQueue();
  return true;
}

void
Fetcher::dispatch(const Attempt& attempt, std::function<void()> callback)
{
  if (attempt->onWorker)
    callback();
  else
    m_worker->onFace(std::move(callback), attempt->ticket);
}

void
Fetcher::expressOnFace(const Attempt& attempt)
try
{
  if (attempt->inlineData) {
    validateOnFace(attempt, attempt->interest, *attempt->inlineData);
    return;
  }
  const std::weak_ptr<int> lifetime = m_lifetime;
  const std::weak_ptr pendingAttempt = attempt;
  auto pending = m_face.expressInterest(
    attempt->interest,
    [this, lifetime, pendingAttempt] (const Interest& interest, const Data& data) {
      auto attempt = pendingAttempt.lock();
      if (attempt && !lifetime.expired() && m_pendingInterests.erase(attempt->id) != 0)
        validateOnFace(attempt, interest, data);
    },
    [this, lifetime, pendingAttempt] (const Interest& interest, const lp::Nack& nack) {
      auto attempt = pendingAttempt.lock();
      if (!attempt || lifetime.expired() || m_pendingInterests.erase(attempt->id) == 0)
        return;
      m_worker->post([this, attempt, interest, nack] {
        if (retirePending(attempt->id))
          dispatch(attempt, [attempt, interest, nack] { attempt->afterNacked(interest, nack); });
      }, attempt->ticket);
    },
    [this, lifetime, pendingAttempt] (const Interest& interest) {
      auto attempt = pendingAttempt.lock();
      if (!attempt || lifetime.expired() || m_pendingInterests.erase(attempt->id) == 0)
        return;
      m_worker->post([this, attempt, interest] {
        if (!retirePending(attempt->id))
          return;
        if (attempt->nRetries == 0) {
          dispatch(attempt, [attempt, interest] { attempt->afterTimeout(interest); });
          return;
        }
        QueuedInterest next = *attempt;
        if (next.nRetries > 0) {
          --next.nRetries;
        }
        else {
          next.interest.setInterestLifetime(
            std::min(next.interest.getInterestLifetime() * 2, time::milliseconds(30_s)));
        }
        retry(std::move(next));
      }, attempt->ticket);
    });
  m_pendingInterests.emplace(attempt->id, std::move(pending));
}
catch (...) {
  m_worker->post([this, attempt] {
    if (retirePending(attempt->id))
      dispatch(attempt, [attempt] { attempt->afterTimeout(attempt->interest); });
  }, attempt->ticket);
}

void
Fetcher::validateOnFace(const Attempt& attempt, const Interest& interest, const Data& data)
try
{
  if (!m_securityOptions.validator) {
    m_worker->post([this, attempt, interest, data] {
      if (retirePending(attempt->id))
        dispatch(attempt, [attempt, interest, data] { attempt->afterSatisfied(interest, data); });
    }, attempt->ticket);
    return;
  }

  m_worker->post([this, attempt] {
    if (retirePending(attempt->id))
      m_validatingAttempts.emplace(attempt->id, attempt);
  }, attempt->ticket);

  const std::weak_ptr worker = m_worker;
  const std::weak_ptr validatingAttempt = attempt;
  auto validator = m_securityOptions.validator;
  validator->validate(
    data,
    [this, worker, validatingAttempt] (const Data& validated) {
      auto owner = worker.lock();
      auto attempt = validatingAttempt.lock();
      if (owner && attempt) {
        owner->post([this, attempt, validated] {
          if (m_validatingAttempts.erase(attempt->id) != 0) {
            dispatch(attempt, [attempt, validated] {
              attempt->afterSatisfied(attempt->interest, validated);
            });
          }
        }, attempt->ticket);
      }
    },
    [this, worker, validatingAttempt] (const Data& rejected, const ValidationError& error) {
      auto owner = worker.lock();
      auto attempt = validatingAttempt.lock();
      if (owner && attempt) {
        owner->post([this, attempt, rejected, error] {
          if (m_validatingAttempts.count(attempt->id) == 0)
            return;
          if (attempt->inlineData) {
            m_validatingAttempts.erase(attempt->id);
            retry(*attempt);
            return;
          }
          if (attempt->nRetriesOnValidationFail <= 0) {
            m_validatingAttempts.erase(attempt->id);
            if (attempt->afterValidationFailed) {
              dispatch(attempt, [attempt, rejected, error] {
                attempt->afterValidationFailed(rejected, error);
              });
            }
            return;
          }
          auto delay = time::milliseconds(m_securityOptions.millisBeforeRetryOnValidationFail);
          m_worker->onFace([this, delay, id = attempt->id,
                            validatingAttempt = std::weak_ptr(attempt)] {
            if (validatingAttempt.expired())
              return;
            auto event = m_scheduler.schedule(delay, [this, id, validatingAttempt] {
              m_retryEvents.erase(id);
              if (auto attempt = validatingAttempt.lock()) {
                m_worker->post([this, attempt] {
                  if (m_validatingAttempts.erase(attempt->id) != 0) {
                    QueuedInterest next = *attempt;
                    --next.nRetriesOnValidationFail;
                    retry(std::move(next));
                  }
                }, attempt->ticket);
              }
            });
            m_retryEvents.insert_or_assign(id, std::move(event));
          }, attempt->ticket);
        }, attempt->ticket);
      }
    });
}
catch (const std::exception& error) {
  ValidationError failure(security::ValidationError::POLICY_ERROR, error.what());
  m_worker->post([this, attempt, data, failure] {
    if (m_validatingAttempts.erase(attempt->id) == 0)
      return;
    if (attempt->inlineData) {
      retry(*attempt);
    }
    else if (attempt->afterValidationFailed) {
      dispatch(attempt, [attempt, data, failure] {
        attempt->afterValidationFailed(data, failure);
      });
    }
  }, attempt->ticket);
}

} // namespace ndn::svs
