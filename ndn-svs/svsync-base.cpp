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

#include "svsync-base.hpp"
#include "worker.hpp"
#include "store-memory.hpp"

#include <ndn-cxx/security/signing-helpers.hpp>

#include <algorithm>
#include <limits>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

namespace ndn::svs {

SVSyncBase::SVSyncBase(const Name& syncPrefix,
                       const Name& dataPrefix,
                       const NodeID& id,
                       ndn::Face& face,
                       const UpdateCallback& updateCallback,
                       const SecurityOptions& securityOptions,
                       std::shared_ptr<DataStore> dataStore,
                       std::optional<BootstrapTime> bootstrapTime)
  : SVSyncBase(syncPrefix, dataPrefix, id, face, updateCallback, securityOptions,
               std::move(dataStore),
               SyncProtocolOptions{SvsProtocolVersion::V3, bootstrapTime, {}, {}, {}}, nullptr)
{
}

SVSyncBase::SVSyncBase(const Name& syncPrefix, const Name& dataPrefix, const NodeID& id,
                       ndn::Face& face, const UpdateCallback& updateCallback,
                       const SecurityOptions& securityOptions, std::shared_ptr<DataStore> dataStore,
                       const SyncProtocolOptions& protocolOptions,
                       const std::shared_ptr<detail::Worker>& worker)
  : m_syncPrefix(syncPrefix)
  , m_dataPrefix(dataPrefix)
  , m_securityOptions(securityOptions)
  , m_id(id)
  , m_worker(worker ? worker : std::make_shared<detail::Worker>(face.getIoContext()))
  , m_ownsWorker(!worker)
  , m_face(face)
  , m_fetcher(face, securityOptions, m_worker)
  , m_onUpdate(updateCallback)
  , m_dataStore(std::move(dataStore))
  , m_core(m_face, m_syncPrefix, m_onUpdate, securityOptions, m_id, protocolOptions, m_worker)
{
  // Register new data store
  if (m_dataStore == DEFAULT_DATASTORE)
    m_dataStore = std::make_shared<MemoryDataStore>();

  // Register data prefix
  const std::weak_ptr<int> lifetime = m_lifetime;
  auto registration = std::make_shared<ndn::RegisteredPrefixHandle>();
  *registration = m_face.setInterestFilter(
    m_dataPrefix,
    [this, lifetime] (const auto&, const Interest& interest) {
      if (!lifetime.expired())
        onDataInterest(interest);
    },
    [lifetime, registration] (auto&&...) {
      if (lifetime.expired())
        registration->unregister();
    },
    [] (auto&&...) {},
    m_securityOptions.interestSigner->signingInfo);
  m_registeredDataPrefix = *registration;
}

SVSyncBase::~SVSyncBase()
{
  if (m_ownsWorker)
    m_worker->close();
  m_lifetime.reset();
}

SeqNo
SVSyncBase::publishData(const uint8_t* buf,
                        size_t len,
                        const ndn::time::milliseconds& freshness,
                        const NodeID& nid)
{
  return publishData(ndn::encoding::makeBinaryBlock(ndn::tlv::Content, { buf, len }), freshness, nid);
}

SeqNo
SVSyncBase::publishData(const Block& content,
                        const ndn::time::milliseconds& freshness,
                        const NodeID& id,
                        uint32_t contentType)
{
  std::lock_guard lock(m_publicationMutex);
  const auto ticket = m_worker->require();
  const NodeID pubId = id != EMPTY_NODE_ID ? id : m_id;
  const auto bootstrap = m_core.getBootstrapTime();
  for (;;) {
    const SeqNo previous = m_core.getSeqNo(pubId);
    if (previous == std::numeric_limits<SeqNo>::max())
      NDN_THROW(std::overflow_error("publication sequence number is exhausted"));
    const SeqNo newSeq = previous + 1;
    const Name dataName = getDataName(pubId, bootstrap, newSeq);
    const Name firstName = getDataName(pubId, bootstrap, 1);
    const bool committed = m_worker->call([&] {
      if (m_core.getSeqNo(pubId) != previous)
        return false;
      auto data = prepareDataPacket(content, freshness, dataName,
                                    std::nullopt, std::nullopt, contentType);
      if (!data)
        NDN_THROW(std::length_error("Data exceeds the packet size limit"));
      registerDataPrefix(pubId, firstName, ticket);
      m_dataStore->insert(*data);
      m_core.updateSeqNo(newSeq, pubId);
      m_worker->onFace([this, data] { m_face.put(*data); }, ticket);
      return true;
    });
    if (committed)
      return newSeq;
  }
}

void
SVSyncBase::insertDataSegment(const Block& content,
                              const ndn::time::milliseconds& freshness,
                              const NodeID& nid,
                              const SeqNo seq,
                              const size_t segNo,
                              const Name::Component& finalBlock,
                              uint32_t contentType)
{
  const auto ticket = m_worker->require();
  const auto bootstrap = m_core.getBootstrapTime();
  const Name dataName = getDataName(nid, bootstrap, seq);
  const Name firstName = getDataName(nid, bootstrap, 1);
  m_worker->call([&] {
    auto data = prepareDataPacket(content, freshness, dataName, segNo, finalBlock, contentType);
    if (!data)
      NDN_THROW(std::length_error("Data exceeds the packet size limit"));
    registerDataPrefix(nid, firstName, ticket);
    m_dataStore->insert(*data);
  });
}

std::shared_ptr<const Data>
SVSyncBase::prepareDataPacket(const Block& content,
                              time::milliseconds freshness,
                              Name dataName,
                              std::optional<size_t> segNo,
                              std::optional<Name::Component> finalBlock,
                              uint32_t contentType,
                              size_t maxPacketSize)
{
  if (segNo.has_value() != finalBlock.has_value())
    NDN_THROW(std::invalid_argument("segment number and FinalBlockId must be specified together"));
  if (segNo)
    dataName.appendVersion(0).appendSegment(*segNo);
  auto data = std::make_shared<Data>(dataName);
  data->setContent(content);
  data->setFreshnessPeriod(freshness);
  data->setContentType(contentType);
  data->setFinalBlock(finalBlock);
  m_securityOptions.dataSigner->sign(*data);
  if (data->wireEncode().size() > std::min(maxPacketSize, ndn::MAX_NDN_PACKET_SIZE))
    return nullptr;
  return data;
}

void
SVSyncBase::registerDataPrefix(const NodeID& nid, const Name& firstDataName,
                               const std::shared_ptr<const void>& ticket)
{
  const auto isV2 = m_core.getProtocolOptions().version == SvsProtocolVersion::V2;
  const auto prefix = firstDataName.getPrefix(isV2 ? -1 : -2);
  if (m_dataPrefix.isPrefixOf(prefix) || !m_localAliases.insert(nid).second)
    return;

  m_worker->onFace([this, nid, prefix] {
    const std::weak_ptr<int> lifetime = m_lifetime;
    auto registration = std::make_shared<ndn::RegisteredPrefixHandle>();
    *registration = m_face.setInterestFilter(
      prefix,
      [this, lifetime] (const auto&, const Interest& interest) {
        if (!lifetime.expired())
          onDataInterest(interest);
      },
      [lifetime, registration] (auto&&...) {
        if (lifetime.expired())
          registration->unregister();
      },
      [] (auto&&...) {});
    m_registeredAliases.emplace(nid, *registration);
  }, ticket);
}

void
SVSyncBase::onDataInterest(const Interest& interest)
{
  auto ticket = m_worker->reserveIncoming();
  if (ticket) {
    m_worker->post([this, interest, ticket] {
      if (auto data = m_dataStore->find(interest))
        m_worker->onFace([this, data] { m_face.put(*data); }, ticket);
    }, ticket);
  }
}

void
SVSyncBase::configurePublicationFetch(size_t window, time::milliseconds lifetime)
{
  m_fetcher.m_windowSize = window;
  m_fetchInterestLifetime = lifetime;
}

void
SVSyncBase::fetchData(const NodeID& nid,
                      const BootstrapTime& bootstrapTime,
                      const SeqNo& seqNo,
                      const DataValidatedCallback& onValidated,
                      int nRetries)
{
  DataValidationErrorCallback onValidationFailed =
    std::bind(&SVSyncBase::onDataValidationFailed, this, _1, _2);
  TimeoutCallback onTimeout = [](auto&&...) {};
  fetchData(nid, bootstrapTime, seqNo, onValidated, onValidationFailed, onTimeout, nRetries);
}

void
SVSyncBase::fetchData(const NodeID& nid,
                      const BootstrapTime& bootstrapTime,
                      const SeqNo& seqNo,
                      const DataValidatedCallback& onValidated,
                      const DataValidationErrorCallback& onValidationFailed,
                      const TimeoutCallback& onTimeout,
                      int nRetries)
{
  fetchData(nid, bootstrapTime, seqNo, onValidated, onValidationFailed, onTimeout,
            nRetries, m_worker->require());
}

void
SVSyncBase::fetchData(const NodeID& nid, BootstrapTime bootstrapTime, SeqNo seqNo,
                     const DataValidatedCallback& onValidated,
                     const DataValidationErrorCallback& onValidationFailed,
                     const TimeoutCallback& onTimeout, int nRetries,
                     const std::shared_ptr<const void>& ticket, Fetcher::Scope scope,
                     std::shared_ptr<const Data> inlineData)
{
  Name interestName = getDataName(nid, bootstrapTime, seqNo);
  Interest interest(interestName);
  interest.setCanBePrefix(true);
  interest.setInterestLifetime(m_fetchInterestLifetime);

  m_fetcher.submit(interest,
                   [this, onValidated, ticket] (const Interest&, const Data& data) {
                     onDataValidated(data, onValidated, ticket);
                   },
                   std::bind(onTimeout, _1), // Nack
                   onTimeout, nRetries, onValidationFailed,
                   m_worker->isCurrent() && !m_ownsWorker, ticket, scope, std::move(inlineData));
}

void
SVSyncBase::onDataValidated(const Data& data, const DataValidatedCallback& dataCallback,
                           const std::shared_ptr<const void>& ticket)
{
  if (!shouldCache(data)) {
    dataCallback(data);
    return;
  }

  if (m_worker->isCurrent()) {
    m_dataStore->insert(data);
    dataCallback(data);
    return;
  }

  m_worker->post([this, data, dataCallback, ticket] {
    m_dataStore->insert(data);
    m_worker->onFace([data, dataCallback] { dataCallback(data); }, ticket);
  }, ticket);
}

void
SVSyncBase::onDataValidationFailed(const Data& data, const ValidationError& error)
{
}

} // namespace ndn::svs
