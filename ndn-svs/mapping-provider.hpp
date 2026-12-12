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

#ifndef NDN_SVS_MAPPING_PROVIDER_HPP
#define NDN_SVS_MAPPING_PROVIDER_HPP

#include "core.hpp"
#include "fetcher.hpp"

#include <map>
#include <mutex>
#include <tuple>

namespace ndn::svs {

using MappingEntryPair = std::pair<Name, std::vector<Block>>;

/**
 * @brief TLV type for mapping list
 */
class MappingList
{
public:
  MappingList() = default;

  explicit MappingList(const NodeID& nid, SvsProtocolVersion version = SvsProtocolVersion::V3);

  /// @brief Decode from Block
  explicit MappingList(const Block& block, SvsProtocolVersion version = SvsProtocolVersion::V3);

  /// @brief Encode to Block
  Block encode() const;

public:
  NodeID nodeId;
  std::vector<std::pair<SeqNo, MappingEntryPair>> pairs;

private:
  SvsProtocolVersion m_version = SvsProtocolVersion::V3;
};

/**
 * @brief Provider for application name mapping
 */
class MappingProvider : noncopyable
{
public:
  MappingProvider(const Name& syncPrefix,
                  const NodeID& id,
                  ndn::Face& face,
                  const SecurityOptions& securityOptions,
                  SvsProtocolVersion version = SvsProtocolVersion::V3);

  virtual ~MappingProvider();

  /** @brief Register the mapping prefix for a local producer. */
  void addLocalNode(const NodeID& id);

  using MappingListCallback = std::function<void(const MappingList&)>;

  /**
   * @brief Insert a mapping entry into the store
   */
  void insertMapping(const NodeID& nodeId,
                     BootstrapTime bootstrapTime,
                     const SeqNo& seqNo,
                     const MappingEntryPair& entry);

  /**
   * @brief Get a mapping and throw if not found
   *
   * @returns Corresponding application name
   */
  MappingEntryPair getMapping(const NodeID& nodeId,
                              BootstrapTime bootstrapTime,
                              const SeqNo& seqNo);

  /**
   * @brief Retrieve the data mappings for encapsulated data packets
   *
   * @param info Query info
   * @param onValidated Callback when mapping is fetched and validated
   * A failed query may be split into smaller ranges. This callback is called once
   * for each successfully fetched and validated range.
   */
  void fetchNameMapping(const MissingDataInfo& info,
                        const MappingListCallback& onValidated,
                        int nRetries = 0);

  /**
   * @brief Retrieve the data mappings for encapsulated data packets
   *
   * @param info Query info
   * @param onValidated Callback when mapping is fetched and validated
   * @param onTimeout Callback when mapping is not retrieved
   */
  void fetchNameMapping(const MissingDataInfo& info,
                        const MappingListCallback& onValidated,
                        const TimeoutCallback& onTimeout,
                        int nRetries = 0);

NDN_SVS_PUBLIC_WITH_TESTS_ELSE_PRIVATE:
  /**
   * @brief Return data name for mapping query
   */
  Name getMappingQueryDataName(const MissingDataInfo& info);

  /**
   * @brief Return the query from mapping data name
   */
  MissingDataInfo parseMappingQueryDataName(const Name& name);

  void onMappingQuery(const Interest& interest);

private:
  friend class SVSPubSub;

  MappingProvider(const Name& syncPrefix, const NodeID& id, ndn::Face& face,
                  const SecurityOptions& securityOptions,
                  const std::shared_ptr<detail::Worker>& worker,
                  SvsProtocolVersion version = SvsProtocolVersion::V3);

  void addLocalNode(const NodeID& id, const std::shared_ptr<const void>& ticket);
  void replyToMappingQuery(const Interest& interest, const std::shared_ptr<const void>& ticket);
  void fetchMappings(const MissingDataInfo& info, const MappingListCallback& onValidated,
                     const TimeoutCallback& onTimeout, int nRetries, bool onWorker,
                     const std::shared_ptr<const void>& ticket, Fetcher::Scope scope = 0);

  /** @brief Build and sign a one-entry mapping response, check its encoded size, and return it. */
  std::shared_ptr<const Data> validateMappingSize(const NodeID& id,
                                                  BootstrapTime bootstrapTime,
                                                  SeqNo seq,
                                                  const MappingEntryPair& entry);

  const std::shared_ptr<detail::Worker> m_worker;
  const bool m_ownsWorker;
  const Name m_syncPrefix;
  const SvsProtocolVersion m_version;
  Face& m_face;
  Fetcher m_fetcher;
  const SecurityOptions m_securityOptions;

  std::map<NodeID, ndn::ScopedRegisteredPrefixHandle> m_interestFilters;
  std::set<NodeID> m_localNodes;

  struct MappingValue
  {
    MappingEntryPair entry;
    std::shared_ptr<const Data> localReply;
  };

  // Numeric fields first so NodeID comparisons occur only on exact seq/epoch ties.
  using MappingKey = std::tuple<SeqNo, BootstrapTime, NodeID>;

  std::map<MappingKey, MappingValue> m_map;
  std::shared_ptr<int> m_lifetime = std::make_shared<int>(0);
};

} // namespace ndn::svs

#endif // NDN_SVS_MAPPING_PROVIDER_HPP
