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

#include "mapping-provider.hpp"
#include "worker.hpp"
#include "tlv.hpp"

#include <algorithm>
#include <set>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

namespace ndn::svs {

static inline Name
makeMappingKey(const NodeID& nodeId, BootstrapTime bootstrapTime, SeqNo seqNo)
{
  return Name(nodeId)
    .append(name::Component::fromNumber(bootstrapTime, ndn::tlv::TimestampNameComponent))
    .appendSequenceNumber(seqNo);
}

MappingList::MappingList(const NodeID& nid, SvsProtocolVersion version)
  : nodeId(nid)
  , m_version(version)
{
}

MappingList::MappingList(const Block& block, SvsProtocolVersion version)
  : m_version(version)
{
  if (block.type() != tlv::MappingData)
    NDN_THROW(ndn::tlv::Error("expected MappingData"));
  block.parse();
  const bool hasNodeName =
    !block.elements().empty() && block.elements().front().type() == ndn::tlv::Name;
  if (!hasNodeName)
    NDN_THROW(ndn::tlv::Error("MappingData must begin with Name"));
  nodeId = NodeID(block.elements().front());

  for (auto it = block.elements_begin() + 1; it != block.elements_end(); it++) {
    if (it->type() == tlv::MappingEntry) {
      it->parse();

      const auto& elements = it->elements();
      const auto seqType = m_version == SvsProtocolVersion::V2 ? tlv::SeqNo : tlv::MappingSeqNo;
      const bool hasValidEntry = elements.size() >= 2 &&
                                 elements.at(0).type() == seqType &&
                                 elements.at(1).type() == ndn::tlv::Name;
      if (!hasValidEntry) {
        NDN_THROW(ndn::tlv::Error("MappingEntry must begin with SeqNo and Name"));
      }
      SeqNo seqNo = ndn::encoding::readNonNegativeInteger(it->elements().at(0));
      if (seqNo == 0)
        NDN_THROW(ndn::tlv::Error("MappingEntry sequence number must be positive"));
      Name name(it->elements().at(1));

      // Additional blocks
      std::vector<Block> blocks;
      for (auto it2 = it->elements().begin() + 2; it2 != it->elements().end(); it2++)
        blocks.push_back(*it2);

      pairs.push_back({ seqNo, std::make_pair(name, blocks) });
      continue;
    }
    NDN_THROW(ndn::tlv::Error("unexpected MappingData element"));
  }
}

Block
MappingList::encode() const
{
  ndn::encoding::EncodingBuffer enc;
  size_t totalLength = 0;

  for (const auto& [seq, mapping] : pairs) {
    size_t entryLength = 0;

    // Additional blocks
    for (auto it = mapping.second.rbegin(); it != mapping.second.rend(); ++it)
      entryLength += ndn::encoding::prependBlock(enc, *it);

    // Name
    entryLength += ndn::encoding::prependBlock(enc, mapping.first.wireEncode());

    // SeqNo
    const auto seqType = m_version == SvsProtocolVersion::V2 ? tlv::SeqNo : tlv::MappingSeqNo;
    entryLength += ndn::encoding::prependNonNegativeIntegerBlock(enc, seqType, seq);

    totalLength += enc.prependVarNumber(entryLength);
    totalLength += enc.prependVarNumber(tlv::MappingEntry);
    totalLength += entryLength;
  }

  totalLength += ndn::encoding::prependBlock(enc, nodeId.wireEncode());

  enc.prependVarNumber(totalLength);
  enc.prependVarNumber(tlv::MappingData);
  return enc.block();
}

MappingProvider::MappingProvider(const Name& syncPrefix,
                                 const NodeID& id,
                                 ndn::Face& face,
                                 const SecurityOptions& securityOptions,
                                 SvsProtocolVersion version)
  : MappingProvider(syncPrefix, id, face, securityOptions, nullptr, version)
{
}

MappingProvider::MappingProvider(const Name& syncPrefix, const NodeID& id, ndn::Face& face,
                                 const SecurityOptions& securityOptions,
                                 const std::shared_ptr<detail::Worker>& worker,
                                 SvsProtocolVersion version)
  : m_worker(worker ? worker : std::make_shared<detail::Worker>(face.getIoContext()))
  , m_ownsWorker(!worker)
  , m_syncPrefix(syncPrefix)
  , m_version(version)
  , m_face(face)
  , m_fetcher(face,
              [&] {
                auto options = securityOptions;
                if (options.mappingValidator)
                  options.validator = options.mappingValidator;
                return options;
              }(), m_worker)
  , m_securityOptions(securityOptions)
{
  addLocalNode(id);
}

MappingProvider::~MappingProvider()
{
  if (m_ownsWorker)
    m_worker->close();
  m_lifetime.reset();
}

void
MappingProvider::addLocalNode(const NodeID& id)
{
  const auto ticket = m_worker->require();
  m_worker->call([&] { addLocalNode(id, ticket); });
}

void
MappingProvider::addLocalNode(const NodeID& id, const std::shared_ptr<const void>& ticket)
{
  if (!m_localNodes.insert(id).second)
    return;
  m_worker->onFace([this, id] {
    const std::weak_ptr<int> lifetime = m_lifetime;
    auto registration = std::make_shared<ndn::RegisteredPrefixHandle>();
    *registration = m_face.setInterestFilter(
      Name(id).append(m_syncPrefix),
      [this, lifetime] (const auto&, const Interest& interest) {
        if (!lifetime.expired())
          onMappingQuery(interest);
      },
      [lifetime, registration] (auto&&...) {
        if (lifetime.expired())
          registration->unregister();
      },
      [] (auto&&...) {});
    m_interestFilters.emplace(id, *registration);
  }, ticket);
}

void
MappingProvider::insertMapping(const NodeID& nodeId,
                               BootstrapTime bootstrapTime,
                               const SeqNo& seqNo,
                               const MappingEntryPair& entry)
{
  if (!m_worker->isCurrent()) {
    m_worker->call([&] { insertMapping(nodeId, bootstrapTime, seqNo, entry); });
    return;
  }
  const auto key = makeMappingKey(nodeId, bootstrapTime, seqNo);
  auto packet = m_localMappingPackets.find(key);
  if (packet != m_localMappingPackets.end() &&
      MappingList(packet->second->getContent().blockFromValue(), m_version).pairs.front().second !=
        entry) {
    m_localMappingPackets.erase(packet);
    packet = m_localMappingPackets.end();
  }
  if (packet == m_localMappingPackets.end() && m_localNodes.count(nodeId) != 0)
    validateMappingSize(nodeId, bootstrapTime, seqNo, entry);
  m_map[key] = entry;
}

MappingEntryPair
MappingProvider::getMapping(const NodeID& nodeId, BootstrapTime bootstrapTime, const SeqNo& seqNo)
{
  return m_worker->call([&] { return m_map.at(makeMappingKey(nodeId, bootstrapTime, seqNo)); });
}

void
MappingProvider::validateMappingSize(const NodeID& id,
                                     BootstrapTime bootstrapTime,
                                     SeqNo seq,
                                     const MappingEntryPair& entry)
{
  if (seq == 0)
    NDN_THROW(std::invalid_argument("mapping sequence number must be positive"));
  MappingList list(id, m_version);
  list.pairs.emplace_back(seq, entry);
  Data data(getMappingQueryDataName({id, seq, seq, 0, bootstrapTime}));
  data.setContent(list.encode());
  data.setFreshnessPeriod(1_s);
  const auto& signer = m_securityOptions.mappingSigner ? m_securityOptions.mappingSigner
                                                       : m_securityOptions.dataSigner;
  signer->sign(data);
  if (data.wireEncode().size() > ndn::MAX_NDN_PACKET_SIZE)
    NDN_THROW(std::length_error("publication mapping exceeds the packet size limit"));
  m_localMappingPackets[makeMappingKey(id, bootstrapTime, seq)] =
    std::make_shared<Data>(std::move(data));
}

void
MappingProvider::onMappingQuery(const Interest& interest)
{
  auto ticket = m_worker->reserveIncoming();
  if (ticket) {
    m_worker->post([this, interest, ticket] { replyToMappingQuery(interest, ticket); }, ticket);
  }
}

void
MappingProvider::replyToMappingQuery(const Interest& interest,
                                     const std::shared_ptr<const void>& ticket)
{
  MissingDataInfo query;
  try {
    query = parseMappingQueryDataName(interest.getName());
  }
  catch (const std::exception&) {
    return;
  }

  if (m_localNodes.count(query.nodeId) == 0)
    return;

  MappingList queryResponse(query.nodeId, m_version);

  for (SeqNo i = query.low;; ++i) {
    try {
      auto mapping = getMapping(query.nodeId, query.bootstrapTime, i);
      queryResponse.pairs.emplace_back(i, mapping);
    } catch (const std::exception&) {
      return;
    }
    if (i == query.high)
      break;
  }

  // Don't reply if we have nothing
  if (queryResponse.pairs.empty())
    return;

  if (query.low == query.high) {
    const auto packet =
      m_localMappingPackets.find(makeMappingKey(query.nodeId, query.bootstrapTime, query.low));
    if (packet != m_localMappingPackets.end()) {
      m_worker->onFace([this, data = packet->second] { m_face.put(*data); }, ticket);
      return;
    }
  }

  Data data(interest.getName());
  data.setContent(queryResponse.encode());
  data.setFreshnessPeriod(1_s);
  const auto& signer = m_securityOptions.mappingSigner ? m_securityOptions.mappingSigner
                                                       : m_securityOptions.dataSigner;
  signer->sign(data);
  if (data.wireEncode().size() > ndn::MAX_NDN_PACKET_SIZE)
    return;
  m_worker->onFace([this, data = std::move(data)] { m_face.put(data); }, ticket);
}

void
MappingProvider::fetchNameMapping(const MissingDataInfo& info,
                                  const MappingListCallback& onValidated,
                                  int nRetries)
{
  TimeoutCallback onTimeout = [](auto&&...) {};
  return fetchNameMapping(info, onValidated, onTimeout, nRetries);
}

void
MappingProvider::fetchNameMapping(const MissingDataInfo& info,
                                  const MappingListCallback& onValidated,
                                  const TimeoutCallback& onTimeout,
                                  int nRetries)
{
  if (info.low == 0 || info.high < info.low)
    NDN_THROW(std::invalid_argument("mapping query must have a positive closed sequence range"));
  const auto ticket = m_worker->require();
  if (!m_worker->post([this, info, onValidated, onTimeout, nRetries, ticket] {
    fetchMappings(info, onValidated, onTimeout, nRetries, false, ticket);
  }, ticket)) {
    NDN_THROW(std::runtime_error("SVS worker closed before admitting mapping query"));
  }
}

void
MappingProvider::fetchMappings(const MissingDataInfo& info, const MappingListCallback& onValidated,
                               const TimeoutCallback& onTimeout, int nRetries, bool onWorker,
                               const std::shared_ptr<const void>& ticket,
                               Fetcher::Scope scope)
{
  Interest interest(getMappingQueryDataName(info));
  interest.setCanBePrefix(false);
  interest.setMustBeFresh(false);
  interest.setInterestLifetime(2_s);
  auto notifyFailure = [this, onTimeout, onWorker, ticket] (const Interest& request) {
    if (onWorker)
      onTimeout(request);
    else
      m_worker->onFace([onTimeout, request] { onTimeout(request); }, ticket);
  };
  auto onFailure = [this, onValidated, onTimeout, notifyFailure, interest, info, nRetries,
                    onWorker, ticket, scope] (const Interest&) {
    if (info.low == info.high) {
      notifyFailure(interest);
      return;
    }
    // Retry an unanswered or incomplete range as smaller exact queries.
    auto left = info;
    auto right = info;
    left.high = info.low + (info.high - info.low) / 2;
    right.low = left.high + 1;
    fetchMappings(left, onValidated, onTimeout, nRetries, onWorker, ticket, scope);
    if (auto rightTicket = m_worker->reserveIncoming()) {
      fetchMappings(right, onValidated, onTimeout, nRetries, onWorker, rightTicket, scope);
    }
    else {
      notifyFailure(Interest(getMappingQueryDataName(right)));
    }
  };

  auto onDataValidated = [this, onValidated, onFailure, interest, info, onWorker,
                          ticket] (const Data& data) {
    MappingList list;
    try {
      if (data.getName() != interest.getName())
        NDN_THROW(ndn::tlv::Error("MappingData does not match the requested name"));
      Block block = data.getContent().blockFromValue();
      list = MappingList(block, m_version);
      std::set<SeqNo> sequences;
      if (list.nodeId != info.nodeId)
        NDN_THROW(ndn::tlv::Error("MappingData does not match the requested node and range"));
      const bool hasInvalidEntries =
        std::any_of(list.pairs.begin(), list.pairs.end(), [&] (const auto& entry) {
          const bool isOutOfRange = entry.first < info.low || entry.first > info.high;
          return isOutOfRange || !sequences.insert(entry.first).second;
        });
      const bool hasCompleteRange =
        !hasInvalidEntries && !sequences.empty() && info.high - info.low == sequences.size() - 1;
      if (!hasCompleteRange)
        NDN_THROW(ndn::tlv::Error("MappingData does not match the requested node and range"));

      // Add all mappings to self
      for (const auto& [seq, mapping] : list.pairs) {
        try {
          getMapping(info.nodeId, info.bootstrapTime, seq);
        }
        catch (const std::exception&) {
          insertMapping(info.nodeId, info.bootstrapTime, seq, mapping);
        }
      }
    }
    catch (const ndn::tlv::Error&) {
      onFailure(interest);
      return;
    }
    if (onWorker)
      onValidated(list);
    else
      m_worker->onFace([onValidated, list = std::move(list)] { onValidated(list); }, ticket);
  };

  m_fetcher.submit(interest, std::bind(onDataValidated, _2), std::bind(onFailure, _1),
                   onFailure, info.low == info.high ? nRetries : 0,
                   [notifyFailure, interest] (auto&&...) { notifyFailure(interest); },
                   true, ticket, scope);
}

Name
MappingProvider::getMappingQueryDataName(const MissingDataInfo& info)
{
  Name name = Name(info.nodeId).append(m_syncPrefix);
  if (m_version == SvsProtocolVersion::V2)
    return name.append("MAPPING").appendNumber(info.low).appendNumber(info.high);
  return name
    .append(ndn::name::Component::fromNumber(info.bootstrapTime, ndn::tlv::TimestampNameComponent))
    .append("MAPPING")
    .appendSequenceNumber(info.low)
    .appendSequenceNumber(info.high);
}

MissingDataInfo
MappingProvider::parseMappingQueryDataName(const Name& name)
{
  MissingDataInfo info;
  const bool isV2 = m_version == SvsProtocolVersion::V2;
  const size_t suffixLength = isV2 ? 3 : 4;
  if (name.size() < m_syncPrefix.size() + suffixLength)
    NDN_THROW(std::invalid_argument("invalid SVS-PS Mapping query name"));
  const NodeID node = name.getPrefix(-static_cast<ssize_t>(suffixLength + m_syncPrefix.size()));
  const Name expectedPrefix = Name(node).append(m_syncPrefix);
  const bool hasValidPrefix = name.getPrefix(expectedPrefix.size()) == expectedPrefix;
  const bool hasValidNumbers = isV2 ?
    name.get(-2).type() == ndn::tlv::GenericNameComponent && name.get(-2).isNumber() &&
      name.get(-1).type() == ndn::tlv::GenericNameComponent && name.get(-1).isNumber() :
    name.get(-4).isTimestamp() && name.get(-2).isSequenceNumber() &&
      name.get(-1).isSequenceNumber();
  const bool hasValidSuffix = name.get(-3) == Name::Component("MAPPING") && hasValidNumbers;
  if (!hasValidPrefix || !hasValidSuffix) {
    NDN_THROW(std::invalid_argument("invalid SVS-PS Mapping query name"));
  }
  info.bootstrapTime = isV2 ? 0 : name.get(-4).toNumber();
  info.low = name.get(-2).toNumber();
  info.high = name.get(-1).toNumber();
  if (info.low == 0 || info.high < info.low)
    NDN_THROW(std::invalid_argument("invalid SVS-PS Mapping query range"));
  info.nodeId = node;
  return info;
}

} // namespace ndn::svs
