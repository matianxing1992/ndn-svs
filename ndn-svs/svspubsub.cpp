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

#include "svspubsub.hpp"
#include "tlv.hpp"
#include "worker.hpp"

#include <ndn-cxx/security/certificate-fetcher-offline.hpp>
#include <ndn-cxx/util/segment-fetcher.hpp>

#include <algorithm>
#include <limits>
#include <string_view>

namespace ndn::svs {

namespace {

// Apply the configured outer and inner validators to fetched segments.
class PublicationPolicy : public security::ValidationPolicy
{
public:
  PublicationPolicy(std::shared_ptr<detail::Worker> worker, const SecurityOptions& options,
                    const Name& name)
    : m_worker(std::move(worker))
    , m_outer(options.validator)
    , m_inner(options.encapsulatedDataValidator)
    , m_name(name)
  {
  }

  void
  checkPolicy(const Data& data,
              const std::shared_ptr<security::ValidationState>& state,
              const ValidationContinuation& next) override
  {
    auto ticket = m_worker->reserveIncoming();
    if (!ticket) {
      state->fail({security::ValidationError::POLICY_ERROR, "SVS worker capacity exhausted"});
      return;
    }

    const std::weak_ptr<int> lifetime = m_lifetime;
    auto fail =
      [worker = m_worker, state, lifetime, ticket] (const Data&, const ValidationError& error) {
        worker->onFace([state, lifetime, error] {
          if (!lifetime.expired())
            state->fail(error);
        }, ticket);
      };
    auto acceptOuter =
      [worker = m_worker, inner = m_inner, name = m_name, state, next, lifetime, ticket, fail]
      (const Data& outer) {
        worker->post([worker, inner, name, state, next, lifetime, ticket, fail, outer] {
          try {
            auto packet = decodeSegment(outer, name);
            worker->onFace([worker, inner, state, next, lifetime, ticket, fail,
                            packet = std::move(packet)] {
              if (lifetime.expired())
                return;
              if (!inner) {
                next(nullptr, state);
                return;
              }
              inner->validate(packet, [worker, state, next, lifetime, ticket] (const Data&) {
                worker->onFace([state, next, lifetime] {
                  if (!lifetime.expired())
                    next(nullptr, state);
                }, ticket);
              }, fail);
            }, ticket);
          }
          catch (const std::exception& error) {
            fail(outer, {security::ValidationError::POLICY_ERROR, error.what()});
          }
        }, ticket);
      };
    auto outer = m_outer;
    if (outer)
      outer->validate(data, acceptOuter, fail);
    else
      acceptOuter(data);
  }

  void
  checkPolicy(const Interest&,
              const std::shared_ptr<security::ValidationState>& state,
              const ValidationContinuation&) override
  {
    state->fail({security::ValidationError::POLICY_ERROR, "expected publication Data"});
  }

private:
  static Data
  decodeSegment(const Data& outer, const Name& name)
  {
    if (outer.getContentType() != ndn::tlv::Data)
      NDN_THROW(std::invalid_argument("publication is not encapsulated Data"));
    Data packet(outer.getContent().blockFromValue());
    const bool hasMatchingFinalBlock =
      outer.getFinalBlock() && outer.getFinalBlock() == packet.getFinalBlock();
    const bool hasSegmentNames = hasMatchingFinalBlock && outer.getName().size() >= 2 &&
                                 packet.getName().size() >= 2 && outer.getName()[-1].isSegment();
    if (!hasSegmentNames)
      NDN_THROW(std::invalid_argument("inconsistent encapsulated segment"));
    const bool hasExpectedName = packet.getName().getPrefix(-2) == name;
    const bool hasMatchingSegment = outer.getName()[-1] == packet.getName()[-1];
    const bool hasMatchingVersion = outer.getName()[-2] == name::Component::fromVersion(0) &&
                                    packet.getName()[-2] == name::Component::fromVersion(0);
    if (!hasExpectedName || !hasMatchingSegment || !hasMatchingVersion)
      NDN_THROW(std::invalid_argument("inconsistent encapsulated segment"));
    return packet;
  }

  const std::shared_ptr<detail::Worker> m_worker;
  const std::shared_ptr<BaseValidator> m_outer;
  const std::shared_ptr<BaseValidator> m_inner;
  const Name m_name;
  std::shared_ptr<int> m_lifetime = std::make_shared<int>(0);
};

bool
isTemporaryPublicationCapacity(detail::Worker::ReservationStatus status)
{
  using Status = detail::Worker::ReservationStatus;
  return status == Status::PUBLICATION_LIMIT || status == Status::OPERATION_LIMIT ||
         status == Status::BYTE_LIMIT;
}

// Recognize only ^(<>*)<literal>...(<>*)$. An empty result keeps the regex matcher.
Name
getLiteralInfix(std::string_view expr)
{
  constexpr std::string_view prefix = "^(<>*)";
  constexpr std::string_view suffix = "(<>*)$";
  constexpr std::string_view allowed =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
  if (expr.size() <= prefix.size() + suffix.size() ||
      expr.substr(0, prefix.size()) != prefix || expr.substr(expr.size() - suffix.size()) != suffix)
    return {};

  expr.remove_prefix(prefix.size());
  expr.remove_suffix(suffix.size());
  Name infix;
  while (!expr.empty()) {
    const auto close = expr.find('>');
    if (expr.front() != '<' || close == std::string_view::npos)
      return {};
    const auto literal = expr.substr(1, close - 1);
    const auto value = literal.substr(literal.substr(0, 2) == "8=" ? 2 : 0);
    if (value.empty() || value.find_first_not_of(allowed) != std::string_view::npos)
      return {};
    // ndn-cxx matches the component URI in the active canonical or alternate format.
    const name::Component component(value);
    if (component.toUri() != literal)
      return {};
    infix.append(component);
    expr.remove_prefix(close + 1);
  }
  return infix;
}

} // namespace

bool
SVSPubSub::Subscription::matches(const Name& name) const
{
  if (!regex)
    return prefix.isPrefixOf(name);
  if (prefix.empty())
    return regex->match(name);
  return std::search(name.begin(), name.end(), prefix.begin(), prefix.end()) != name.end();
}

PublicationCapacityError::PublicationCapacityError()
  : std::runtime_error("SVS worker is closed or its publication limit was reached")
{
}

SVSPubSub::SVSPubSub(const Name& syncPrefix,
                     const Name& nodePrefix,
                     ndn::Face& face,
                     UpdateCallback updateCallback,
                     const SVSPubSubOptions& options,
                     const SecurityOptions& securityOptions)
  : SVSPubSub(syncPrefix, nodePrefix, face, std::move(updateCallback), options,
              securityOptions, face.getIoContext())
{
}

SVSPubSub::SVSPubSub(const Name& syncPrefix,
                     const Name& nodePrefix,
                     ndn::Face& face,
                     UpdateCallback updateCallback,
                     const SVSPubSubOptions& options,
                     const SecurityOptions& securityOptions,
                     boost::asio::io_context& applicationIo)
  : m_face(face)
  , m_syncPrefix(syncPrefix)
  , m_dataPrefix(nodePrefix)
  , m_onUpdate(std::make_shared<UpdateCallback>(std::move(updateCallback)))
  , m_opts(options)
  , m_securityOptions(securityOptions)
  , m_worker(std::make_shared<detail::Worker>(face.getIoContext(), applicationIo))
  , m_svsync(syncPrefix,
             nodePrefix,
             face,
             *m_onUpdate,
             securityOptions,
             options.dataStore,
             [&] {
               auto protocol = options.syncProtocol;
               if (!protocol.bootstrapTime)
                 protocol.bootstrapTime = options.bootstrapTime;
               return protocol;
             }(),
             m_worker)
  , m_scheduler(m_face.getIoContext())
  , m_mappingProvider(syncPrefix, nodePrefix, face, securityOptions, m_worker,
                      options.syncProtocol.version)
  , m_notificationMappingList(EMPTY_NAME, options.syncProtocol.version)
{
  if (m_opts.publicationFetchInterestLifetime <= 0_ms ||
      m_opts.publicationFetchFailureBackoff < 0_ms ||
      m_opts.publicationFetchMaxBackoff < m_opts.publicationFetchFailureBackoff) {
    NDN_THROW(std::invalid_argument("invalid SVS publication fetch timing"));
  }
  m_svsync.configurePublicationFetch(std::max<size_t>(1, m_opts.publicationFetchWindow),
                                     m_opts.publicationFetchInterestLifetime);
  auto& core = m_svsync.getCore();
  core.m_admitUpdate = [this] { return m_updates.size() < Fetcher::WINDOW_SIZE; };
  core.m_onWorkerUpdate = [this] (std::vector<MissingDataInfo> info, Ticket ticket) {
    updateCallbackInternal(std::move(info), std::move(ticket));
  };
  if (m_opts.useMappingPiggyback) {
    core.m_getExtraBlock = std::make_shared<SVSyncCore::GetExtraBlockCallback>(
      std::bind(&SVSPubSub::onGetExtraData, this, _1));
    core.m_getExtraOnWorker = true;
  }
  core.m_recvExtraBlock = std::bind(&SVSPubSub::onRecvExtraData, this, _1, _2);
  core.m_receiveExtraOnWorker = true;
}

SVSPubSub::~SVSPubSub()
{
  m_worker->close();
  m_publicationsCancelled += m_publicationsOutstanding.exchange(0);
  m_lifetime.reset();
  for (const auto& entry : m_segmentFetchers)
    entry.second->stop();
}

SVSPubSub::PublicationPreparationStats
SVSPubSub::getPublicationPreparationStats() const noexcept
{
  const auto outstanding = m_publicationsOutstanding.load();
  return {m_publicationsFailed.load(), m_publicationsCancelled.load(), outstanding};
}

SeqNo
SVSPubSub::publish(const Name& name,
                   span<const uint8_t> value,
                   const Name& nodePrefix,
                   time::milliseconds freshnessPeriod,
                   std::vector<Block> mappingBlocks)
{
  const auto& nid = nodePrefix == EMPTY_NAME ? m_dataPrefix : nodePrefix;
  return publishAndWait(nid, [&] (const Ticket& ticket) {
    return prepareAndPublish(name, value, nid, freshnessPeriod,
                             std::move(mappingBlocks), ticket);
  });
}

SeqNo
SVSPubSub::publishAndWait(const NodeID& node, PreparePublication prepare)
{
  if (m_worker->isCurrent())
    NDN_THROW(std::logic_error("synchronous publication cannot wait on its own worker"));
  auto completion = std::make_shared<std::promise<SeqNo>>();
  auto result = completion->get_future();
  submitPublication(node, std::move(prepare),
    [completion = std::move(completion)] (SeqNo seq, std::exception_ptr error) {
      if (error)
        completion->set_exception(error);
      else
        completion->set_value(seq);
    }, m_worker->require(), PublicationMode::SYNCHRONOUS);
  return result.get();
}

void
SVSPubSub::publishAsync(const Name& name, Buffer value, PublishCallback complete,
                        const Name& nodePrefix, time::milliseconds freshnessPeriod,
                        std::vector<Block> mappingBlocks)
{
  if (!complete)
    NDN_THROW(std::invalid_argument("publishAsync requires a completion callback"));
  submitOwnedPublication(name, std::move(value), std::move(complete), nodePrefix, freshnessPeriod,
                         std::move(mappingBlocks), PublicationMode::ASYNC_CALLBACK);
}

void
SVSPubSub::publishAsync(const Name& name, Buffer value, PublishCallback complete,
                        const Name& nodePrefix, time::milliseconds freshnessPeriod,
                        std::vector<Block> mappingBlocks, std::function<bool()> canCommit)
{
  if (!complete)
    NDN_THROW(std::invalid_argument("publishAsync requires a completion callback"));
  if (!canCommit)
    NDN_THROW(std::invalid_argument("publishAsync requires a commit predicate"));
  submitOwnedPublication(name, std::move(value), std::move(complete), nodePrefix, freshnessPeriod,
                         std::move(mappingBlocks), PublicationMode::ASYNC_CALLBACK,
                         std::move(canCommit));
}

SeqNo
SVSPubSub::publishAsync(const Name& name, span<const uint8_t> value,
                        const Name& nodePrefix, time::milliseconds freshnessPeriod,
                        std::vector<Block> mappingBlocks)
{
  return submitOwnedPublication(name, Buffer(value.begin(), value.end()), {},
                                 nodePrefix, freshnessPeriod, std::move(mappingBlocks),
                                 PublicationMode::ASYNC_RESERVED);
}

SeqNo
SVSPubSub::submitOwnedPublication(const Name& name, Buffer value, PublishCallback complete,
                                  const Name& nodePrefix, time::milliseconds freshnessPeriod,
                                  std::vector<Block> mappingBlocks, PublicationMode mode,
                                  std::function<bool()> canCommit)
{
  size_t bytes = value.capacity();
  auto countBytes = [&] (size_t size) {
    if (size > std::numeric_limits<size_t>::max() - bytes)
      NDN_THROW(std::length_error("SVS publication size overflow"));
    bytes += size;
  };
  encoding::EncodingEstimator estimator;
  countBytes(name.wireEncode(estimator));
  countBytes(nodePrefix.wireEncode(estimator));
  countBytes(mappingBlocks.capacity() * sizeof(Block));
  auto countBlock = [&] (const auto& self, const Block& block) -> void {
    if (auto buffer = block.getBuffer())
      countBytes(buffer->size());
    else {
      countBytes(block.elements().capacity() * sizeof(Block));
      for (const auto& child : block.elements())
        self(self, child);
    }
  };
  for (const auto& block : mappingBlocks)
    countBlock(countBlock, block);
  detail::Worker::ReservationStatus status = detail::Worker::ReservationStatus::SUCCESS;
  const auto ticket = m_worker->reservePublication(bytes, &status);
  if (!ticket) {
    if (isTemporaryPublicationCapacity(status))
      NDN_THROW(PublicationCapacityError());
    NDN_THROW(std::runtime_error("SVS worker is closed or its publication limit was reached"));
  }
  const auto& nid = nodePrefix == EMPTY_NAME ? m_dataPrefix : nodePrefix;
  return submitPublication(nid,
    [this, name, value = std::move(value), nid, freshnessPeriod,
     mappingBlocks = std::move(mappingBlocks), canCommit = std::move(canCommit)]
    (const Ticket& work) mutable {
      return prepareAndPublish(name, make_span(value.data(), value.size()), nid,
                               freshnessPeriod, std::move(mappingBlocks), work, canCommit);
    }, std::move(complete), ticket, mode);
}

SeqNo
SVSPubSub::submitPublication(const NodeID& node, PreparePublication prepare,
                             PublishCallback complete, Ticket ticket, PublicationMode mode)
{
  const bool async = mode != PublicationMode::SYNCHRONOUS;
  auto publish = [this, node, prepare = std::move(prepare), complete = std::move(complete),
                  ticket, async, mode]() mutable {
    SeqNo previous;
    bool stopped;
    {
      std::lock_guard lock(m_publicationMutex);
      const auto& sequence = m_publicationSequences.at(node);
      previous = sequence.committed;
      stopped = sequence.stopped;
    }
    SeqNo seqNo = 0;
    std::exception_ptr error;
    try {
      if (stopped)
        NDN_THROW(std::runtime_error("SVS producer stopped after a reserved publication failed"));
      if (m_svsync.getCore().getSeqNo(node) != previous)
        NDN_THROW(std::runtime_error("SVS publication sequence changed outside the publication queue"));
      seqNo = prepare(ticket);
    }
    catch (...) {
      error = std::current_exception();
    }
    {
      std::lock_guard lock(m_publicationMutex);
      auto it = m_publicationSequences.find(node);
      auto& sequence = it->second;
      if (!error)
        sequence.committed = seqNo;
      // Renumbering this gap would change a sequence already returned to a caller.
      else if (sequence.lastExposed > sequence.committed)
        sequence.stopped = true;
      if (--sequence.outstanding == 0 && !sequence.stopped)
        m_publicationSequences.erase(it);
    }
    if (async) {
      if (stopped)
        ++m_publicationsCancelled;
      else if (error)
        ++m_publicationsFailed;
      --m_publicationsOutstanding;
      // Retain operation and byte credits for queued completion and Face work.
      m_worker->releasePublication(ticket);
    }
    if (mode == PublicationMode::ASYNC_CALLBACK) {
      m_worker->onApplication(
        [complete = std::move(complete), seqNo, error] { complete(seqNo, error); }, ticket);
    }
    else if (mode == PublicationMode::SYNCHRONOUS) {
      complete(seqNo, error);
    }
  };

  // Assign sequence positions in the same order as Worker admission.
  std::lock_guard lock(m_publicationMutex);
  auto it = m_publicationSequences.find(node);
  if (it == m_publicationSequences.end()) {
    it = m_publicationSequences.emplace(node,
      PublicationSequence{m_svsync.getCore().getSeqNo(node)}).first;
  }
  auto& sequence = it->second;
  if (sequence.stopped)
    NDN_THROW(std::runtime_error("SVS producer stopped after a reserved publication failed"));
  if (sequence.outstanding >= std::numeric_limits<SeqNo>::max() - sequence.committed) {
    if (sequence.outstanding == 0)
      m_publicationSequences.erase(it);
    NDN_THROW(std::overflow_error("publication sequence number is exhausted"));
  }
  const auto reservation = sequence.committed + sequence.outstanding + 1;
  if (async)
    ++m_publicationsOutstanding;
  try {
    if (!m_worker->post(std::move(publish), ticket))
      NDN_THROW(std::runtime_error("SVS worker closed before admitting publication"));
  }
  catch (...) {
    if (async)
      --m_publicationsOutstanding;
    if (sequence.outstanding == 0)
      m_publicationSequences.erase(it);
    throw;
  }
  ++sequence.outstanding;
  if (mode == PublicationMode::ASYNC_RESERVED)
    sequence.lastExposed = reservation;
  return reservation;
}

SeqNo
SVSPubSub::prepareAndPublish(const Name& name, span<const uint8_t> value, const Name& nodePrefix,
                              time::milliseconds freshnessPeriod, std::vector<Block> mappingBlocks,
                              const std::shared_ptr<const void>& ticket,
                              const std::function<bool()>& canCommit)
{
  const NodeID nid = nodePrefix == EMPTY_NAME ? m_dataPrefix : nodePrefix;
  const auto bootstrapTime = m_svsync.getCore().getBootstrapTime();
  const SeqNo previous = m_svsync.getCore().getSeqNo(nid);
  if (previous == std::numeric_limits<SeqNo>::max())
    NDN_THROW(std::overflow_error("publication sequence number is exhausted"));
  const SeqNo seqNo = previous + 1;
  const auto limit = std::min(std::min(m_opts.maxPacketSize, ndn::MAX_NDN_PACKET_SIZE),
                              MAX_SIGNED_PUBLICATION_SIZE);
  const auto outerName = m_svsync.getDataName(nid, bootstrapTime, seqNo);
  std::shared_ptr<const Data> outer;
  std::vector<std::shared_ptr<const Data>> packets;
  if (value.size() <= limit) {
    Data packet(name);
    packet.setContent(value);
    packet.setFreshnessPeriod(freshnessPeriod);
    m_securityOptions.pubSigner->sign(packet);
    outer = m_svsync.prepareDataPacket(packet.wireEncode(),
                                       std::max(freshnessPeriod, 1_ms),
                                       outerName,
                                       std::nullopt,
                                       std::nullopt,
                                       ndn::tlv::Data,
                                       limit);
  }

  if (!outer) {
    size_t chunkSize = std::min(MAX_DATA_SIZE, limit);
    while (true) {
      packets.clear();
      if (chunkSize == 0 || value.empty())
        NDN_THROW(std::length_error("publication headers exceed the packet size limit"));
      const size_t count = value.size() / chunkSize + (value.size() % chunkSize != 0);
      const auto finalBlock = name::Component::fromSegment(count - 1);
      bool doesFit = true;
      for (size_t i = 0; i < count; ++i) {
        Data packet(Name(name).appendVersion(0).appendSegment(i));
        packet.setFreshnessPeriod(freshnessPeriod);
        packet.setFinalBlock(finalBlock);
        packet.setContent(
          value.subspan(i * chunkSize, std::min(chunkSize, value.size() - i * chunkSize)));
        m_securityOptions.pubSigner->sign(packet);
        auto segment = m_svsync.prepareDataPacket(packet.wireEncode(),
                                                  std::max(freshnessPeriod, 1_ms),
                                                  outerName,
                                                  i,
                                                  finalBlock,
                                                  ndn::tlv::Data,
                                                  limit);
        if (!segment) {
          doesFit = false;
          break;
        }
        packets.push_back(std::move(segment));
      }
      if (doesFit)
        break;
      chunkSize /= 2;
    }
  }
  else {
    packets.push_back(outer);
  }

  if (canCommit && !canCommit())
    NDN_THROW(std::runtime_error("SVS publication rejected by its commit predicate"));
  commitPublication(nid, seqNo, name, std::move(mappingBlocks), packets, outer, ticket);
  return seqNo;
}

SeqNo
SVSPubSub::publishPacket(const Data& data, const Name& nodePrefix, std::vector<Block> mappingBlocks)
{
  const auto& nid = nodePrefix == EMPTY_NAME ? m_dataPrefix : nodePrefix;
  return publishAndWait(nid, [&] (const Ticket& ticket) {
    if (data.getFinalBlock())
      NDN_THROW(std::invalid_argument(
        "publishPacket requires unsegmented Data; use publish for segmented blobs"));
    const SeqNo previous = m_svsync.getCore().getSeqNo(nid);
    if (previous == std::numeric_limits<SeqNo>::max())
      NDN_THROW(std::overflow_error("publication sequence number is exhausted"));
    const SeqNo seqNo = previous + 1;
    const auto bootstrap = m_svsync.getCore().getBootstrapTime();
    auto outer = m_svsync.prepareDataPacket(data.wireEncode(),
                                           std::max(data.getFreshnessPeriod(), 1_ms),
                                           m_svsync.getDataName(nid, bootstrap, seqNo),
                                           std::nullopt, std::nullopt, ndn::tlv::Data,
                                           std::min(m_opts.maxPacketSize,
                                                    MAX_SIGNED_PUBLICATION_SIZE));
    if (!outer)
      NDN_THROW(std::length_error("publication exceeds the packet size limit"));
    commitPublication(nid, seqNo, data.getName(), std::move(mappingBlocks),
                      make_span(&outer, 1), outer, ticket);
    return seqNo;
  });
}

void
SVSPubSub::commitPublication(const NodeID& nid, SeqNo seqNo, const Name& name,
                             std::vector<Block> mappingBlocks,
                             span<const std::shared_ptr<const Data>> packets,
                             const std::shared_ptr<const Data>& unsolicited,
                             const std::shared_ptr<const void>& ticket)
{
  const auto bootstrap = m_svsync.getCore().getBootstrapTime();
  insertMapping(nid, bootstrap, seqNo, name, std::move(mappingBlocks),
                packets.size() == 1 ? packets.front() : nullptr, ticket);
  m_svsync.registerDataPrefix(nid, m_svsync.getDataName(nid, bootstrap, 1), ticket);
  for (const auto& packet : packets)
    m_svsync.getDataStore().insert(*packet);
  m_svsync.getCore().updateSeqNo(seqNo, nid);
  if (unsolicited && !m_opts.suppressUnsolicitedData)
    m_worker->onFace([this, unsolicited] { m_face.put(*unsolicited); }, ticket);
}

void
SVSPubSub::insertMapping(const NodeID& nid,
                         BootstrapTime bootstrapTime,
                         SeqNo seqNo,
                         const Name& name,
                         std::vector<Block> additional,
                         const std::shared_ptr<const Data>& outer,
                         const std::shared_ptr<const void>& ticket)
{
  // This block belongs to the Sync transport and is never ordinary mapping metadata.
  additional.erase(std::remove_if(additional.begin(), additional.end(), [](const Block& block) {
    return block.type() == tlv::InlinePublication;
  }), additional.end());

  // add timestamp block
  if (m_opts.useTimestamp) {
    auto timestamp = Name::Component::fromTimestamp(time::system_clock::now());
    additional.push_back(timestamp);
  }

  // create mapping entry
  MappingEntryPair entry = { name, additional };
  m_mappingProvider.addLocalNode(nid, ticket);
  m_mappingProvider.insertMapping(nid, bootstrapTime, seqNo, entry);

  // notify subscribers in next sync interest
  if (m_opts.useMappingPiggyback && (m_notificationMappingList.nodeId == EMPTY_NAME ||
                                     m_notificationMappingList.nodeId == nid)) {
    m_notificationMappingList.nodeId = nid;
    if (outer && !outer->getFinalBlock() &&
        m_notificationMappingList.pairs.size() < MAX_INLINE_PUBLICATIONS &&
        outer->wireEncode().size() <= MAX_INLINE_PUBLICATION_BYTES) {
      Block inlinePublication(tlv::InlinePublication);
      inlinePublication.push_back(outer->wireEncode());
      inlinePublication.encode();
      entry.second.push_back(std::move(inlinePublication));
    }
    m_notificationMappingList.pairs.push_back({seqNo, std::move(entry)});
  }
}

uint32_t
SVSPubSub::subscribe(const Name& prefix, const SubscriptionCallback& callback, bool packets)
{
  return m_worker->call([&] {
    uint32_t handle = ++m_subscriptionCount;
    m_prefixSubscriptions.push_back({handle, prefix, callback, packets, false, nullptr});
    return handle;
  });
}

uint32_t
SVSPubSub::subscribeWithRegex(const Regex& regex,
                              const SubscriptionCallback& callback,
                              bool packets)
{
  return subscribeWithRegex(regex, callback, true, packets);
}

uint32_t
SVSPubSub::subscribeWithRegex(const Regex& regex, const SubscriptionCallback& callback,
                              bool autofetch, bool packets)
{
  return m_worker->call([&] {
    auto matcher = std::make_shared<Regex>(regex.getExpr());
    auto infix = getLiteralInfix(regex.getExpr());
    uint32_t handle = ++m_subscriptionCount;
    Subscription sub{handle, std::move(infix), callback, packets, false,
                    std::move(matcher)};
    sub.autofetch = autofetch;
    m_prefixSubscriptions.push_back(std::move(sub));
    return handle;
  });
}

uint32_t
SVSPubSub::subscribeToProducer(const Name& nodePrefix,
                               const SubscriptionCallback& callback,
                               bool prefetch,
                               bool packets)
{
  return m_worker->call([&] {
    uint32_t handle = ++m_subscriptionCount;
    m_producerSubscriptions.push_back({handle, nodePrefix, callback, packets, prefetch, nullptr});
    return handle;
  });
}

uint32_t
SVSPubSub::subscribeToProducerWithCatchUp(const Name& nodePrefix,
                                          const SubscriptionCallback& callback,
                                          size_t maxKnownPublications,
                                          time::milliseconds catchUpAge,
                                          bool prefetch, bool packets)
{
  if (maxKnownPublications == 0 || catchUpAge <= 0_ms)
    return subscribeToProducer(nodePrefix, callback, prefetch, packets);

  return m_worker->call([&] {
    const auto limit = std::min(maxKnownPublications, MAX_RECENT_PRODUCER_UPDATES);
    const auto now = time::steady_clock::now();
    std::set<PublicationKey> selected;
    std::vector<PendingRange> ranges;
    for (auto it = m_recentProducerUpdates.rbegin(); it != m_recentProducerUpdates.rend(); ++it) {
      if (now - it->observedAt > catchUpAge || ranges.size() == limit)
        break;
      const auto& info = it->range;
      if (!nodePrefix.isPrefixOf(info.nodeId))
        continue;
      for (auto seq = info.high;; --seq) {
        if (selected.emplace(info.nodeId, info.bootstrapTime, seq).second)
          ranges.emplace_back(MissingDataInfo{info.nodeId, seq, seq, info.incomingFace,
                                               info.bootstrapTime});
        if (seq == info.low || ranges.size() == limit)
          break;
      }
    }
    Ticket ticket;
    if (!ranges.empty()) {
      if (m_updates.size() >= Fetcher::WINDOW_SIZE)
        NDN_THROW(std::runtime_error("SVS producer catch-up queue is full"));
      ticket = m_worker->require();
    }
    const auto handle = ++m_subscriptionCount;
    Subscription sub{handle, nodePrefix, callback, packets, prefetch, nullptr};
    sub.catchUp = true;
    m_producerSubscriptions.push_back(std::move(sub));
    if (ticket) {
      const auto count = ranges.size();
      m_updates.push_back({std::move(ticket), std::move(ranges), count, 0, handle});
      scheduleUpdates();
    }
    return handle;
  });
}

void
SVSPubSub::unsubscribe(uint32_t handle)
{
  m_worker->call([&] {
    const bool hadSubscriptions = !m_producerSubscriptions.empty() || !m_prefixSubscriptions.empty();
    auto remove = [handle] (std::vector<Subscription>& subscriptions) {
      auto sub = std::find_if(subscriptions.begin(), subscriptions.end(), [handle] (const auto& s) {
        return s.id == handle;
      });
      if (sub != subscriptions.end()) {
        *sub->active = false;
        subscriptions.erase(sub);
      }
    };
    remove(m_producerSubscriptions);
    remove(m_prefixSubscriptions);
    size_t erasedQueries = 0;
    for (const auto& update : m_updates) {
      if (update.catchUpSubscriber != 0 && update.catchUpSubscriber == handle) {
        for (const auto& range : update.ranges) {
          if (range.pendingMappings > 0)
            ++erasedQueries;
        }
      }
    }
    m_updates.erase(std::remove_if(m_updates.begin(), m_updates.end(), [handle] (const auto& update) {
      return update.catchUpSubscriber != 0 && update.catchUpSubscriber == handle;
    }), m_updates.end());
    // A mapping query whose pending update was cancelled will never reach its completion
    // callback, so release its slot here or mapping queries would eventually stall.
    m_mappingQueries -= std::min(m_mappingQueries, erasedQueries);
    if (hadSubscriptions && m_producerSubscriptions.empty() && m_prefixSubscriptions.empty()) {
      m_mappingProvider.m_fetcher.cancel(m_subscriptionScope);
      m_svsync.m_fetcher.cancel(m_subscriptionScope);
      ++m_subscriptionScope;
      m_updates.clear();
      m_mappingQueries = 0;
      while (!m_fetches.empty()) {
        auto publication = m_fetches.begin()->first;
        cleanUpFetch(publication);
      }
    }
  });
}

void
SVSPubSub::updateCallbackInternal(std::vector<MissingDataInfo> info, Ticket ticket)
{
  const auto now = time::steady_clock::now();
  for (const auto& range : info) {
    m_recentProducerUpdates.push_back({range, now});
    if (m_recentProducerUpdates.size() > MAX_RECENT_PRODUCER_UPDATES)
      m_recentProducerUpdates.pop_front();
  }
  if (!m_producerSubscriptions.empty() || !m_prefixSubscriptions.empty()) {
    PendingUpdate update{ticket, {}, info.size(), m_subscriptionCount};
    update.ranges.reserve(info.size());
    for (const auto& range : info)
      update.ranges.emplace_back(range);
    m_updates.push_back(std::move(update));
    scheduleUpdates();
  }
  if (*m_onUpdate) {
    m_worker->onApplication([callback = m_onUpdate, info = std::move(info)] { (*callback)(info); },
                            ticket);
  }
}

void
SVSPubSub::scheduleUpdates()
{
  if (m_updates.empty() || std::exchange(m_updateScheduled, true))
    return;
  m_worker->post([this] {
    m_updateScheduled = false;
    drainUpdates();
  }, m_updates.front().ticket);
}

void
SVSPubSub::drainUpdates()
{
  size_t remaining = Fetcher::WINDOW_SIZE;
  for (auto it = m_updates.begin(); it != m_updates.end() && remaining != 0;) {
    auto& update = *it;
    for (size_t i = 0; i < update.ranges.size() && remaining != 0; ++i) {
      auto& range = update.ranges[i];
      while (!range.done && range.pendingMappings == 0 && !range.waitingForFilter &&
             remaining != 0) {
        if (m_fetches.size() >= std::max<size_t>(1, m_opts.publicationFetchWindow))
          return;
        --remaining;
        if (!processNext(update, i))
          break;
      }
    }
    if (update.remaining == 0)
      it = m_updates.erase(it);
    else
      ++it;
  }
  if (remaining == 0)
    scheduleUpdates();
}

bool
SVSPubSub::processNext(PendingUpdate& update, size_t index)
{
  auto& pending = update.ranges[index];
  const auto& range = pending.info;
  const bool isCatchUp = update.catchUpSubscriber != 0;
  auto matchesProducer = [&] (const auto& sub) {
    return sub.prefix.isPrefixOf(range.nodeId) &&
      (isCatchUp ? sub.id == update.catchUpSubscriber :
                   (!sub.catchUp || sub.id <= update.lastLiveSubscriber));
  };
  if (pending.next == 0) {
    pending.next = range.low;
    const bool prefetch = std::any_of(m_producerSubscriptions.begin(), m_producerSubscriptions.end(),
                                     [&] (const auto& sub) {
      return !isCatchUp && sub.prefetch && matchesProducer(sub);
    });
    if (prefetch && range.high != std::numeric_limits<SeqNo>::max()) {
      if (auto ticket = m_worker->reserveIncoming()) {
        m_svsync.fetchData(range.nodeId, range.bootstrapTime, range.high + 1,
                           [] (const Data&) {}, [] (auto&&...) {}, [] (auto&&...) {},
                           0, ticket, m_subscriptionScope);
      }
    }
  }

  const PublicationKey publication(range.nodeId, range.bootstrapTime, pending.next);
  std::vector<Subscription> subscriptions;
  std::optional<std::pair<Name, uint32_t>> matchedTopic;
  for (const auto& sub : m_producerSubscriptions) {
    if (matchesProducer(sub))
      subscriptions.push_back(sub);
  }

  if (!isCatchUp && !m_prefixSubscriptions.empty() &&
      (subscriptions.empty() || m_opts.mappingFilter || m_opts.maxPubAge > 0_ms ||
       std::any_of(m_prefixSubscriptions.begin(), m_prefixSubscriptions.end(),
                   [] (const auto& sub) { return !sub.autofetch; })) &&
      pending.missingMappings.count(pending.next) == 0) {
    std::optional<MappingEntryPair> mapping;
    try {
      mapping = m_mappingProvider.getMapping(range.nodeId, range.bootstrapTime, pending.next);
    }
    catch (const std::out_of_range&) {
      if (m_mappingQueries < Fetcher::WINDOW_SIZE)
        queryMappings(pending, update.ticket, index);
      return false;
    }

    if (!filterMapping(pending, *mapping, update.ticket, index))
      return false;
    const bool accepted = !pending.filterResult || pending.filterResult->second;

    bool isRecent = true;
    if (m_opts.maxPubAge > 0_ms) {
      for (const auto& block : mapping->second) {
        if (block.type() == ndn::tlv::TimestampNameComponent) {
          try {
            const auto pubTime = Name::Component(block).toTimestamp();
            isRecent = time::system_clock::now() - pubTime <= m_opts.maxPubAge;
          }
          catch (const std::exception&) {
            isRecent = false;
          }
          break;
        }
      }
    }
    if (accepted && isRecent) {
      const auto subscriptionCount = m_subscriptionCount;
      for (const auto& sub : m_prefixSubscriptions) {
        if (sub.matches(mapping->first)) {
          if (sub.autofetch)
            subscriptions.push_back(sub);
          else
            deliver(publication, mapping->first, {}, std::nullopt, {sub}, update.ticket);
        }
      }
      if (m_producerSubscriptions.empty() && !m_opts.mappingFilter &&
          m_opts.maxPubAge == 0_ms) {
        matchedTopic.emplace(std::move(mapping->first), subscriptionCount);
      }
    }
  }

  if (!subscriptions.empty()) {
    auto existing = m_fetches.find(publication);
    if (existing == m_fetches.end()) {
      auto& fetch = m_fetches.emplace(
        publication, Fetch{std::move(subscriptions), update.ticket, 0, {}}).first->second;
      fetch.matchedTopic = std::move(matchedTopic);
      fetch.catchUpOnly = isCatchUp;
      const SVSPubSubOptions defaults;
      // Callers that only set the legacy dataRetries option keep its old semantics.
      const bool legacyRetries = m_opts.dataRetries != defaults.dataRetries &&
        m_opts.publicationFetchRetries == defaults.publicationFetchRetries &&
        m_opts.publicationFetchInnerRetries == defaults.publicationFetchInnerRetries;
      fetch.retriesRemaining = legacyRetries ? 0 : m_opts.publicationFetchRetries;
      fetch.nextBackoff = m_opts.publicationFetchFailureBackoff;
      const auto innerRetries = legacyRetries ? m_opts.dataRetries :
                                               m_opts.publicationFetchInnerRetries;
      fetchPublication(publication, innerRetries, m_securityOptions.nRetriesOnValidationFail);
    }
    else if (isCatchUp || existing->second.catchUpOnly) {
      auto& fetch = existing->second;
      if (fetch.hasFaceWork && std::any_of(subscriptions.begin(), subscriptions.end(),
                                          [] (const auto& sub) { return sub.isPacketSubscription; })) {
        return false;
      }
      // A merge invalidates the exact topic-only selection.
      fetch.matchedTopic.reset();
      for (auto& sub : subscriptions) {
        if (std::none_of(fetch.subscriptions.begin(), fetch.subscriptions.end(),
                         [&] (const auto& other) { return other.id == sub.id; }))
          fetch.subscriptions.push_back(std::move(sub));
      }
      fetch.catchUpOnly = fetch.catchUpOnly && isCatchUp;
    }
  }

  pending.filterResult.reset();
  pending.missingMappings.erase(pending.next);
  if (pending.next == range.high) {
    pending.done = true;
    --update.remaining;
  }
  else {
    ++pending.next;
  }
  return true;
}

void
SVSPubSub::queryMappings(PendingRange& range, const Ticket& ticket, size_t index)
{
  auto query = range.info;
  query.low = range.next;
  query.high = query.low + std::min<SeqNo>(query.high - query.low, 10);
  range.pendingMappings = query.high - query.low + 1;
  ++m_mappingQueries;

  auto complete = [this] (PendingRange& range, size_t count) {
    if ((range.pendingMappings -= count) == 0) {
      --m_mappingQueries;
      scheduleUpdates();
    }
  };
  m_mappingProvider.fetchMappings(query, [this, ticket, index, complete] (const MappingList& list) {
    if (auto* range = findRange(ticket, index))
      complete(*range, list.pairs.size());
  }, [this, ticket, index, complete] (const Interest& interest) {
    auto* range = findRange(ticket, index);
    if (!range)
      return;
    auto failed = m_mappingProvider.parseMappingQueryDataName(interest.getName());
    for (SeqNo seq = failed.low;; ++seq) {
      range->missingMappings.insert(seq);
      if (seq == failed.high)
        break;
    }
    reportFetchError(interest.getName(), ticket);
    complete(*range, failed.high - failed.low + 1);
  }, m_opts.mappingRetries, true, ticket, m_subscriptionScope);
}

SVSPubSub::PendingRange*
SVSPubSub::findRange(const Ticket& ticket, size_t index)
{
  // Tickets alias the same admission state but own distinct credits.
  auto update = std::find_if(m_updates.begin(), m_updates.end(), [&] (const auto& update) {
    return !ticket.owner_before(update.ticket) && !update.ticket.owner_before(ticket);
  });
  return update == m_updates.end() ? nullptr : &update->ranges[index];
}

bool
SVSPubSub::filterMapping(PendingRange& range, const MappingEntryPair& mapping,
                        const Ticket& ticket, size_t index)
{
  if (!m_opts.mappingFilter || (range.filterResult && range.filterResult->first == mapping))
    return true;

  range.waitingForFilter = true;
  m_worker->onApplication(
    [this, worker = m_worker, filter = m_opts.mappingFilter, mapping, ticket, index] {
      bool accepted = false;
      std::exception_ptr error;
      try {
        accepted = filter(mapping.first, mapping.second);
      }
      catch (...) {
        error = std::current_exception();
      }
      worker->post([this, ticket, index, mapping, accepted] {
        if (auto* range = findRange(ticket, index)) {
          range->waitingForFilter = false;
          range->filterResult.emplace(mapping, accepted);
          scheduleUpdates();
        }
      }, ticket);
      if (error)
        std::rethrow_exception(error);
    }, ticket);
  return false;
}

std::vector<SVSPubSub::Subscription>
SVSPubSub::getSubscriptions(const PublicationKey& publication, const Name& name)
{
  std::vector<Subscription> subscriptions;
  bool hasMatchingMapping = false;
  try {
    const auto& [node, epoch, seq] = publication;
    hasMatchingMapping = m_mappingProvider.getMapping(node, epoch, seq).first == name;
  }
  catch (const std::out_of_range&) {
  }
  const auto& fetch = m_fetches.at(publication);
  if (const auto& matched = fetch.matchedTopic;
      matched && hasMatchingMapping && matched->first == name &&
      matched->second == m_subscriptionCount && !fetch.catchUpOnly &&
      m_producerSubscriptions.empty() &&
      std::all_of(fetch.subscriptions.begin(), fetch.subscriptions.end(),
                  [] (const auto& sub) { return sub.active && *sub.active; })) {
    return fetch.subscriptions;
  }
  for (const auto& queued : fetch.subscriptions) {
    const bool isProducer = std::any_of(m_producerSubscriptions.begin(),
                                        m_producerSubscriptions.end(),
                                        [&] (const auto& sub) { return sub.id == queued.id; });
    const bool isTopic = std::any_of(
      m_prefixSubscriptions.begin(), m_prefixSubscriptions.end(), [&] (const auto& sub) {
        return sub.id == queued.id && sub.matches(name) && hasMatchingMapping;
      });
    if (isProducer || isTopic)
      subscriptions.push_back(queued);
  }
  // Producer fetches reveal the application name; topic delivery still needs mappings
  // when a mapping filter or publication-age limit is configured.
  if (!fetch.catchUpOnly && !m_opts.mappingFilter && m_opts.maxPubAge == 0_ms) {
    for (const auto& sub : m_prefixSubscriptions) {
      if (sub.autofetch && sub.matches(name) &&
          std::none_of(subscriptions.begin(), subscriptions.end(), [&] (const auto& queued) {
            return queued.id == sub.id;
          }))
        subscriptions.push_back(sub);
    }
  }
  return subscriptions;
}

void
SVSPubSub::fetchPublication(const PublicationKey& publication, int retries, int validationRetries,
                            bool allowInline)
{
  auto& fetch = m_fetches.at(publication);
  const auto generation = fetch.generation = ++m_fetchGeneration;
  const auto& [node, epoch, seq] = publication;
  auto onValidationFailure = [this, publication, generation] (auto&&...) {
    if (isCurrent(publication, generation))
      failFetch(publication);
  };
  auto onTimeout = [this, publication, generation, retries, validationRetries] (const Interest&) {
    retryPublicationFetch(publication, generation, retries, validationRetries);
  };
  auto inlinePublication = m_inlinePublications.extract(publication);
  auto hint = allowInline && !inlinePublication.empty() ?
                std::move(inlinePublication.mapped()) : nullptr;
  if (hint && m_opts.parallelInlineValidation &&
      m_opts.syncProtocol.version == SvsProtocolVersion::V3 &&
      m_securityOptions.validator && m_securityOptions.encapsulatedDataValidator) {
    validateInline(publication, generation, hint, retries, validationRetries);
    return;
  }
  const bool usedInline = hint != nullptr;
  m_svsync.fetchData(node, epoch, seq,
    [this, publication, generation, retries, validationRetries, usedInline] (const Data& data) {
      onSyncData(data, publication, generation, retries, validationRetries, usedInline);
    }, onValidationFailure, onTimeout, retries, fetch.ticket, m_subscriptionScope,
    std::move(hint));
}

void
SVSPubSub::validateInline(const PublicationKey& publication, uint64_t generation,
                          const std::shared_ptr<const Data>& outer, int retries,
                          int validationRetries)
{
  // recvExtraBlock checked both names, content type and absence of segmentation.
  // The publication owns its window slot until both checks finish or we retry.
  const auto ticket = m_fetches.at(publication).ticket;
  auto inner = std::make_shared<const Data>(outer->getContent().blockFromValue());
  struct Approvals
  {
    bool outer = false;
    bool inner = false;
  };
  auto complete = [this, worker = std::weak_ptr(m_worker), publication, generation, retries,
                   validationRetries, ticket, inner, approvals = std::make_shared<Approvals>()]
                  (bool isOuter, bool valid) {
    if (auto owner = worker.lock()) {
      owner->post([this, publication, generation, retries, validationRetries, ticket, inner,
                   approvals, isOuter, valid] {
        if (!isCurrent(publication, generation))
          return;
        auto& approved = isOuter ? approvals->outer : approvals->inner;
        if (approved)
          return;
        if (!valid) {
          fetchPublication(publication, retries, validationRetries, false);
          return;
        }
        approved = true;
        if (approvals->outer && approvals->inner)
          deliverUnsegmented(publication, *inner, ticket);
      }, ticket);
    }
  };
  m_worker->onFace([outerValidator = m_securityOptions.validator,
                    innerValidator = m_securityOptions.encapsulatedDataValidator,
                    outer, inner, complete] {
    auto check = [complete] (const auto& validator, const auto& packet, bool isOuter) {
      try {
        validator->validate(*packet, [complete, packet, isOuter] (const Data& validated) {
          bool matches = false;
          try {
            matches = validated.wireEncode() == packet->wireEncode();
          }
          catch (const std::exception&) {
          }
          complete(isOuter, matches);
        }, [complete, isOuter] (const Data&, const auto&) { complete(isOuter, false); });
      }
      catch (const std::exception&) {
        complete(isOuter, false);
      }
    };
    check(outerValidator, outer, true);
    check(innerValidator, inner, false);
  }, ticket);
}

void
SVSPubSub::retryPublicationFetch(const PublicationKey& publication, uint64_t generation,
                                 int innerRetries, int validationRetries)
{
  if (!isCurrent(publication, generation))
    return;
  auto& fetch = m_fetches.at(publication);
  if (fetch.retriesRemaining == 0) {
    failFetch(publication);
    return;
  }
  if (fetch.retriesRemaining > 0)
    --fetch.retriesRemaining;
  const auto delay = fetch.nextBackoff;
  fetch.nextBackoff += std::min(delay, m_opts.publicationFetchMaxBackoff - delay);
  const auto next = fetch.generation = ++m_fetchGeneration;
  retryLater(publication, fetch.ticket, delay, [this, publication, next, innerRetries,
                                               validationRetries] {
    if (isCurrent(publication, next))
      fetchPublication(publication, innerRetries, validationRetries);
  });
}

bool
SVSPubSub::isCurrent(const PublicationKey& publication, uint64_t generation) const
{
  auto found = m_fetches.find(publication);
  return found != m_fetches.end() && found->second.generation == generation;
}

void
SVSPubSub::onSyncData(const Data& firstData, const PublicationKey& publication, uint64_t generation,
                      int retries, int validationRetries, bool usedInline)
{
  if (!isCurrent(publication, generation))
    return;

  const auto ticket = m_fetches.at(publication).ticket;
  try {
    if (firstData.getContentType() != ndn::tlv::Data)
      NDN_THROW(std::invalid_argument("publication is not encapsulated Data"));
    Data innerData(firstData.getContent().blockFromValue());
    const auto& [node, epoch, seq] = publication;
    const auto expected = m_svsync.getDataName(node, epoch, seq);

    if (firstData.getFinalBlock()) {
      if (firstData.getName().size() != expected.size() + 2 ||
          firstData.getName().getPrefix(-2) != expected || innerData.getName().size() < 2 ||
          !firstData.getName()[-1].isSegment() ||
          firstData.getName()[-2] != name::Component::fromVersion(0))
        NDN_THROW(std::invalid_argument("invalid segmented publication name"));
      auto innerName = innerData.getName().getPrefix(-2);
      m_fetches.at(publication).hasFaceWork = true;
      m_worker->onFace([this, publication, generation, firstData, innerName,
                       retries, validationRetries, ticket] {
        startSegments(publication, generation, firstData, innerName, retries, validationRetries,
                      ticket);
      }, ticket);
      return;
    }

    if (firstData.getName() != expected || innerData.getFinalBlock())
      NDN_THROW(std::invalid_argument("unsegmented outer Data has segmented content"));

    auto accept = [this, publication, generation, ticket, innerData] (const Data& validated) {
      if (!isCurrent(publication, generation))
        return;
      if (validated.wireEncode() != innerData.wireEncode()) {
        failFetch(publication);
        return;
      }
      deliverUnsegmented(publication, innerData, ticket);
    };
    if (!m_securityOptions.encapsulatedDataValidator) {
      accept(innerData);
      return;
    }

    m_worker->onFace([this, worker = m_worker, validator = m_securityOptions.encapsulatedDataValidator,
                     innerData, accept, publication, generation, retries, validationRetries, usedInline, ticket] {
      auto reject = [this, worker, publication, generation, retries, validationRetries,
                     usedInline, ticket] {
        worker->post([this, publication, generation, retries, validationRetries, usedInline, ticket] {
          if (!isCurrent(publication, generation))
            return;
          if (usedInline) {
            fetchPublication(publication, retries, validationRetries, false);
            return;
          }
          if (validationRetries <= 0) {
            failFetch(publication);
            return;
          }
          const auto next = m_fetches.at(publication).generation = ++m_fetchGeneration;
          const auto delay = time::milliseconds(m_securityOptions.millisBeforeRetryOnValidationFail);
          retryLater(publication, ticket, delay, [this, publication, next, retries, validationRetries] {
            if (isCurrent(publication, next))
              fetchPublication(publication, retries, validationRetries - 1);
          });
        }, ticket);
      };
      try {
        validator->validate(innerData, [worker, accept, ticket] (const Data& data) {
          worker->post([accept, data] { accept(data); }, ticket);
        }, [reject] (const Data&, const auto&) { reject(); });
      }
      catch (const std::exception&) {
        reject();
      }
    }, ticket);
  }
  catch (const std::exception&) {
    failFetch(publication);
  }
}

void
SVSPubSub::deliverUnsegmented(const PublicationKey& publication, const Data& inner,
                              const Ticket& ticket)
{
  auto name = inner.getName();
  auto subscriptions = getSubscriptions(publication, name);
  cleanUpFetch(publication);
  deliver(publication, std::move(name), {}, inner, std::move(subscriptions), ticket);
}

void
SVSPubSub::startSegments(const PublicationKey& publication, uint64_t generation,
                         const Data& firstData, const Name& innerName,
                         int retries, int validationRetries, const Ticket& ticket)
{
  Interest interest(firstData.getName().getPrefix(-1));
  auto validator = std::make_shared<security::Validator>(
    std::make_unique<PublicationPolicy>(m_worker, m_securityOptions, innerName),
    std::make_unique<security::CertificateFetcherOffline>());
  ndn::SegmentFetcher::Options segmentOptions;
  segmentOptions.interestLifetime = m_opts.publicationFetchInterestLifetime;
  auto fetcher = ndn::SegmentFetcher::start(m_face, interest, *validator, segmentOptions);
  m_segmentFetchers[publication] = fetcher;

  // Signal handlers are serialized by Face. A terminal signal ends this transport attempt.
  auto ended = std::make_shared<bool>(false);
  fetcher->afterSegmentValidated.connect(
    [this, publication, generation, ended, ticket] (const Data& outer) {
      if (*ended)
        return;
      if (auto packetTicket = m_worker->reserveIncoming()) {
        m_worker->post([this, publication, generation, outer, packetTicket] {
          onSegment(publication, generation, outer, packetTicket);
        }, packetTicket);
      }
      else {
        *ended = true;
        m_worker->post([this, publication, generation] {
          if (isCurrent(publication, generation))
            failFetch(publication);
        }, ticket);
      }
    });
  fetcher->onComplete.connectSingleShot(
    [this, publication, generation, ended, validator, ticket] (const ConstBufferPtr& bytes) {
      if (std::exchange(*ended, true))
        return;
      m_worker->post([this, publication, generation, bytes] {
        onSegmentsComplete(publication, generation, bytes);
      }, ticket);
    });
  fetcher->onError.connectSingleShot(
    [this, publication, generation, ended, firstData, retries, validationRetries, validator,
     ticket] (uint32_t code, const std::string&) {
      if (std::exchange(*ended, true))
        return;
      m_worker->post([this, publication, generation, firstData, retries, validationRetries,
                      ticket, code] {
        if (!isCurrent(publication, generation))
          return;
        if (code == ndn::SegmentFetcher::INTEREST_TIMEOUT) {
          stopSegments(publication, ticket);
          retryPublicationFetch(publication, generation, retries, validationRetries);
        }
        else if (code == ndn::SegmentFetcher::SEGMENT_VALIDATION_FAIL && validationRetries > 0) {
          auto& fetch = m_fetches.at(publication);
          if (!fetch.delivered.empty()) {
            const auto& [node, epoch, seq] = publication;
            reportFetchError(m_svsync.getDataName(node, epoch, seq), ticket);
          }
          const auto next = fetch.generation = ++m_fetchGeneration;
          stopSegments(publication, ticket);
          const auto delay = time::milliseconds(m_securityOptions.millisBeforeRetryOnValidationFail);
          retryLater(publication, ticket, delay, [this, publication, next, firstData, retries,
                                                  validationRetries] {
            onSyncData(firstData, publication, next, retries, validationRetries - 1);
          });
        }
        else {
          failFetch(publication);
        }
      }, ticket);
    });
}

void
SVSPubSub::onSegment(const PublicationKey& publication, uint64_t generation, const Data& outer,
                     const Ticket& ticket)
{
  if (!isCurrent(publication, generation))
    return;
  Data packet(outer.getContent().blockFromValue());
  const auto name = packet.getName();
  auto subscriptions = getSubscriptions(publication, name.getPrefix(-2));
  auto& delivered = m_fetches.at(publication).delivered;
  subscriptions.erase(std::remove_if(subscriptions.begin(), subscriptions.end(), [&] (const auto& s) {
    return !s.isPacketSubscription || !delivered.emplace(s.id, name[-1].toSegment()).second;
  }), subscriptions.end());
  deliver(publication, name, {}, std::move(packet), std::move(subscriptions), ticket);
}

void
SVSPubSub::onSegmentsComplete(const PublicationKey& publication, uint64_t generation,
                              const ConstBufferPtr& bytes)
{
  if (!isCurrent(publication, generation))
    return;
  try {
    Block block(ndn::tlv::Content, bytes);
    block.parse();
    if (block.elements_size() == 0)
      return failFetch(publication);

    Data firstPacket(block.elements().front());
    Name name = firstPacket.getName().getPrefix(-2);
    Buffer value;
    size_t segment = 0;
    for (const auto& element : block.elements()) {
      Data packet(element);
      const Name expected = Name(name).appendVersion(0).appendSegment(segment++);
      if (packet.getName() != expected ||
          packet.getFinalBlock() != name::Component::fromSegment(block.elements_size() - 1))
        NDN_THROW(std::invalid_argument("inconsistent publication segments"));
      const auto content = packet.getContent().value_bytes();
      value.insert(value.end(), content.begin(), content.end());
    }
    auto subscriptions = getSubscriptions(publication, name);
    subscriptions.erase(std::remove_if(subscriptions.begin(), subscriptions.end(), [] (const auto& s) {
      return s.isPacketSubscription;
    }), subscriptions.end());
    const auto ticket = m_fetches.at(publication).ticket;
    cleanUpFetch(publication);
    deliver(publication, std::move(name), std::move(value), std::move(firstPacket),
            std::move(subscriptions), ticket);
  }
  catch (const std::exception&) {
    failFetch(publication);
  }
}

void
SVSPubSub::deliver(const PublicationKey& publication, Name name, Buffer value,
                   std::optional<Data> packet, std::vector<Subscription> subscriptions,
                   const Ticket& ticket)
{
  if (subscriptions.empty())
    return;
  m_worker->onApplication(
    [this, publication, name = std::move(name), value = std::move(value),
     packet = std::move(packet), subscriptions = std::move(subscriptions)] {
      const std::weak_ptr<int> lifetime = m_lifetime;
      // For a reassembled publication the first packet supplies signer metadata only.
      const auto content = packet && value.empty() ? packet->getContent().value_bytes() :
                                                     make_span(value.data(), value.size());
      const SubscriptionData result{name, content, std::get<0>(publication),
                                    std::get<2>(publication), packet};
      for (const auto& sub : subscriptions) {
        if (*sub.active)
          sub.callback(result);
        if (lifetime.expired())
          return;
      }
    }, ticket);
}

void
SVSPubSub::retryLater(const PublicationKey& publication, const Ticket& ticket,
                      time::milliseconds delay, std::function<void()> retry)
{
  m_fetches.at(publication).hasFaceWork = true;
  m_worker->onFace([this, publication, ticket, delay, retry = std::move(retry)] {
    auto event = m_scheduler.schedule(delay, [this, publication, ticket, retry] {
      m_fetchRetryEvents.erase(publication);
      m_worker->post(retry, ticket);
    });
    m_fetchRetryEvents.insert_or_assign(publication, std::move(event));
  }, ticket);
}

void
SVSPubSub::stopSegments(const PublicationKey& publication, const Ticket& ticket)
{
  m_worker->onFace([this, publication] {
    m_fetchRetryEvents.erase(publication);
    auto fetcher = m_segmentFetchers.find(publication);
    if (fetcher != m_segmentFetchers.end()) {
      fetcher->second->stop();
      m_segmentFetchers.erase(fetcher);
    }
  }, ticket);
}

void
SVSPubSub::reportFetchError(const Name& name, const Ticket& ticket)
{
  if (m_opts.onFetchError) {
    m_worker->onApplication([callback = m_opts.onFetchError, name] { callback(name); }, ticket);
  }
}

void
SVSPubSub::failFetch(const PublicationKey& publication)
{
  auto found = m_fetches.find(publication);
  if (found == m_fetches.end())
    return;
  const auto& [node, epoch, seq] = publication;
  reportFetchError(m_svsync.getDataName(node, epoch, seq), found->second.ticket);
  cleanUpFetch(publication);
}

void
SVSPubSub::cleanUpFetch(const PublicationKey& publication)
{
  auto found = m_fetches.find(publication);
  if (found == m_fetches.end())
    return;
  if (found->second.hasFaceWork)
    stopSegments(publication, found->second.ticket);
  m_fetches.erase(found);
  scheduleUpdates();
}

Block
SVSPubSub::onGetExtraData(const VersionVector& vv)
{
  if (m_notificationMappingList.pairs.empty())
    return {};
  const auto node = std::find_if(vv.begin(), vv.end(), [&] (const auto& entry) {
    return entry.first == m_notificationMappingList.nodeId;
  });
  if (node == vv.end())
    return {};
  const auto epoch = node->second.find(m_svsync.getCore().getBootstrapTime());
  if (epoch == node->second.end())
    return {};
  MappingList copy(m_notificationMappingList.nodeId, m_opts.syncProtocol.version);
  auto& pending = m_notificationMappingList.pairs;
  for (auto it = pending.begin(); it != pending.end();) {
    if (it->first <= epoch->second) {
      copy.pairs.push_back(*it);
      it = pending.erase(it);
    }
    else {
      ++it;
    }
  }
  if (copy.pairs.empty())
    return {};
  if (pending.empty())
    m_notificationMappingList.nodeId = EMPTY_NAME;
  const auto budget = m_opts.maxApplicationParametersSize;
  if (auto block = copy.encode(); block.size() <= budget)
    return block;

  std::vector<Block> inlinePackets;
  inlinePackets.reserve(copy.pairs.size());
  for (auto& [seq, mapping] : copy.pairs) {
    auto& metadata = mapping.second;
    auto packet = std::find_if(metadata.begin(), metadata.end(), [](const Block& item) {
      return item.type() == tlv::InlinePublication;
    });
    if (packet == metadata.end()) {
      inlinePackets.emplace_back();
    }
    else {
      inlinePackets.push_back(std::move(*packet));
      metadata.erase(packet);
    }
  }

  auto mappings = copy.encode();
  if (mappings.size() > budget)
    return {};

  mappings.parse();
  size_t payloadSize = mappings.value_size();
  bool includedInline = false;
  auto tryInclude = [&] (size_t index) {
    auto& packet = inlinePackets[index];
    // MappingList prepends entries, so its wire order reverses the publication order.
    const auto& wireEntry = *(mappings.elements().rbegin() + index);
    const size_t entrySize = wireEntry.value_size();
    const size_t extendedEntrySize = entrySize + packet.size();
    const size_t extendedPayloadSize = payloadSize + packet.size() +
      ndn::tlv::sizeOfVarNumber(extendedEntrySize) - ndn::tlv::sizeOfVarNumber(entrySize);
    const size_t encodedSize = ndn::tlv::sizeOfVarNumber(tlv::MappingData) +
      ndn::tlv::sizeOfVarNumber(extendedPayloadSize) + extendedPayloadSize;
    if (encodedSize > budget)
      return false;
    copy.pairs[index].second.second.push_back(std::move(packet));
    payloadSize = extendedPayloadSize;
    return true;
  };

  // Offer the former small packets first, then larger eligible packets with only the
  // remaining budget. Both passes preserve publication order.
  for (bool large : {false, true}) {
    for (size_t i = 0; i < inlinePackets.size(); ++i) {
      const auto& packet = inlinePackets[i];
      if (packet.isValid() && packet.value_size() <= MAX_INLINE_PUBLICATION_BYTES &&
          (packet.value_size() > PREFERRED_INLINE_PUBLICATION_BYTES) == large &&
          tryInclude(i)) {
        includedInline = true;
      }
    }
  }
  return includedInline ? copy.encode() : mappings;
}

void
SVSPubSub::onRecvExtraData(const Block& block, const VersionVector& vv)
{
  try {
    MappingList list(block, m_opts.syncProtocol.version);
    const auto node = std::find_if(
      vv.begin(), vv.end(), [&] (const auto& entry) { return entry.first == list.nodeId; });
    // MappingData does not include bootstrap time.
    // Ignore it unless the state vector identifies exactly one session for this node.
    if (node == vv.end() || node->second.size() != 1)
      return;
    const auto& [bootstrapTime, high] = *node->second.begin();
    // Reflected local mappings are already available from the producer store.
    if (bootstrapTime == m_svsync.getCore().getBootstrapTime() &&
        m_mappingProvider.m_localNodes.count(list.nodeId) != 0)
      return;

    for (auto& [seq, mapping] : list.pairs) {
      if (seq == 0 || seq > high)
        continue;
      auto& metadata = mapping.second;
      for (const auto& item : metadata) {
        if (item.type() != tlv::InlinePublication || !m_securityOptions.validator ||
            item.value_size() > MAX_INLINE_PUBLICATION_BYTES)
          continue;
        try {
          auto outer = std::make_shared<Data>(item.blockFromValue());
          if (outer->getName() != m_svsync.getDataName(list.nodeId, bootstrapTime, seq) ||
              outer->getFinalBlock() || outer->getContentType() != ndn::tlv::Data)
            continue;
          const Data inner(outer->getContent().blockFromValue());
          if (inner.getName() != mapping.first || inner.getFinalBlock())
            continue;
          PublicationKey publication(list.nodeId, bootstrapTime, seq);
          if (m_inlinePublications.size() >= MAX_INLINE_PUBLICATIONS &&
              m_inlinePublications.count(publication) == 0)
            m_inlinePublications.erase(m_inlinePublications.begin());
          m_inlinePublications.insert_or_assign(std::move(publication), std::move(outer));
          break;
        }
        catch (const std::exception&) {
          // The ordinary named fetch remains available.
        }
      }
      metadata.erase(std::remove_if(metadata.begin(), metadata.end(), [](const Block& item) {
        return item.type() == tlv::InlinePublication;
      }), metadata.end());
      m_mappingProvider.insertMapping(list.nodeId, bootstrapTime, seq, mapping);
    }
  } catch (const std::exception&) {
  }
}

} // namespace ndn::svs
