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

#ifndef NDN_SVS_SVSYNC_BASE_HPP
#define NDN_SVS_SVSYNC_BASE_HPP

#include "core.hpp"
#include "fetcher.hpp"
#include "security-options.hpp"
#include "store.hpp"

#include <mutex>

namespace ndn::svs {

/**
 * @brief A simple interface to interact with SVS
 *
 * This interface simplify data publishing.  Client can simply dump raw data
 * into this interface without handling the SVS specific details, such
 * as sequence number and session id.
 *
 * This interface also simplifies data fetching.  Client only needs to provide a
 * data fetching strategy (through a updateCallback).
 * publishData() may be called from another thread. Other methods, callbacks, and
 * destruction belong on the Face thread or while its loop is stopped.
 * Custom signers and stores must support concurrent access.
 *
 * @param syncPrefix The prefix of the sync group
 * @param dataPrefix The prefix to listen for data on
 * @param id ID for the node
 * @param face The face used to communication
 * @param updateCallback The callback function to handle state updates
 * @param securityOptions Signing and validation options for interests and data
 * @param dataStore Interface to store data packets
 */
class SVSyncBase : noncopyable
{
public:
  SVSyncBase(const Name& syncPrefix,
             const Name& dataPrefix,
             const NodeID& id,
             ndn::Face& face,
             const UpdateCallback& updateCallback,
             const SecurityOptions& securityOptions = SecurityOptions::DEFAULT,
             std::shared_ptr<DataStore> dataStore = DEFAULT_DATASTORE,
             std::optional<BootstrapTime> bootstrapTime = std::nullopt);

  virtual ~SVSyncBase();

  /**
   * @brief Publish a data packet in the session and trigger synchronization
   * updates
   *
   * This method will create a data packet with the supplied content.
   * The packet name is the local session + seqNo.
   * The seqNo is set by the application.
   *
   * @param buf Pointer to the bytes in content
   * @param len size of the bytes in content
   * @param freshness FreshnessPeriod of the data packet.
   * @param id NodeID to publish the data under
   *
   * @returns Sequence number of the published data packet
   */
  SeqNo publishData(const uint8_t* buf,
                    size_t len,
                    const ndn::time::milliseconds& freshness,
                    const NodeID& id = EMPTY_NODE_ID);

  /**
   * @brief Publish a data packet in the session and trigger synchronization
   * updates
   *
   * This method will create a data packet with the supplied content.
   * The packet name is the local session + seqNo.
   * The seqNo is set by the application.
   *
   * @param content Block that will be set as the content of the data packet.
   * @param freshness FreshnessPeriod of the data packet.
   * @param nid NodeID to publish the data under
   *
   * @returns Sequence number of the published data packet
   */
  SeqNo publishData(const Block& content,
                    const ndn::time::milliseconds& freshness,
                    const NodeID& nid = EMPTY_NODE_ID,
                    uint32_t contentType = ndn::tlv::Content);

  /**
   * Insert segment into the store without changing the sequence number.
   * Intended for inserting segments of a large publication.
   *
   * @param content Block that will be set as the content of the data packet.
   * @param nid NodeID to publish the data under
   * @param seq Sequence number of the data packet (defaults to )
   * @param segNo Segment number of the data packet
   * @param finalBlock FinalBlockId of the data packet
   * @param contentType Content type of the data packet
   */
  void insertDataSegment(const Block& content,
                         const ndn::time::milliseconds& freshness,
                         const NodeID& nid,
                         const SeqNo seq,
                         const size_t segNo,
                         const Name::Component& finalBlock,
                         uint32_t contentType = ndn::tlv::Content);

  /**
   * @brief Retrive a data packet with a particular seqNo from a session
   *
   * @param nid The name of the target node
   * @param bootstrapTime Session timestamp from the update callback
   * @param seq The seqNo of the data packet.
   * @param onValidated The callback when the retrieved packet has been
   * validated.
   * @param nRetries The number of retries.
   */
  void fetchData(const NodeID& nid,
                 const BootstrapTime& bootstrapTime,
                 const SeqNo& seq,
                 const DataValidatedCallback& onValidated,
                 int nRetries = 0);

  /**
   * @brief Retrive a data packet with a particular seqNo from a session
   *
   * @param nid The name of the target node
   * @param bootstrapTime Session timestamp from the update callback
   * @param seq The seqNo of the data packet.
   * @param onValidated The callback when the retrieved packet has been
   * validated.
   * @param onValidationFailed The callback when the retrieved packet failed
   * validation.
   * @param onTimeout The callback when data is not retrieved.
   * @param nRetries The number of retries.
   */
  void fetchData(const NodeID& nid,
                 const BootstrapTime& bootstrapTime,
                 const SeqNo& seq,
                 const DataValidatedCallback& onValidated,
                 const DataValidationErrorCallback& onValidationFailed,
                 const TimeoutCallback& onTimeout,
                 int nRetries = 0);

  /** @brief Get the underlying data store */
  DataStore& getDataStore()
  {
    return *m_dataStore;
  }

  /** @brief Get the underlying SVS core */
  SVSyncCore& getCore()
  {
    return m_core;
  }

protected:
  /**
   * @brief Return data name for a given packet
   *
   * The derived SVSync class must provide implementation. Note that
   * the data name for the own node MUST be under the registered
   * data prefix for proper functionality, or the application must
   * independently produce data under the prefix.
   */
  virtual Name getDataName(const NodeID& nid,
                           const BootstrapTime& bootstrapTime,
                           const SeqNo& seqNo) = 0;

  /** @brief Get a Data name using this instance's current bootstrap epoch. */
  Name getDataName(const NodeID& nid, const SeqNo& seqNo)
  {
    return getDataName(nid, m_core.getBootstrapTime(), seqNo);
  }

public:
  static inline const NodeID EMPTY_NODE_ID;
  static inline const std::shared_ptr<DataStore> DEFAULT_DATASTORE;

private:
  friend class SVSPubSub;
  friend class SVSync;

  SVSyncBase(const Name& syncPrefix, const Name& dataPrefix, const NodeID& id,
             ndn::Face& face, const UpdateCallback& updateCallback,
             const SecurityOptions& securityOptions, std::shared_ptr<DataStore> dataStore,
             const SyncProtocolOptions& protocolOptions,
             const std::shared_ptr<detail::Worker>& worker);

  void registerDataPrefix(const NodeID& nid, const Name& firstDataName,
                          const std::shared_ptr<const void>& ticket);

  /**
   * Build and sign Data without storing it or advancing the publication sequence number.
   * Omit both segment fields for an unsegmented packet. Returns nullptr if its
   * encoded size exceeds maxPacketSize or MAX_NDN_PACKET_SIZE.
   */
  std::shared_ptr<const Data> prepareDataPacket(const Block& content,
                                                time::milliseconds freshness,
                                                Name dataName,
                                                std::optional<size_t> segNo,
                                                std::optional<Name::Component> finalBlock,
                                                uint32_t contentType,
                                                size_t maxPacketSize = ndn::MAX_NDN_PACKET_SIZE);

  void onDataInterest(const Interest& interest);
  void configurePublicationFetch(size_t window, time::milliseconds lifetime);
  void fetchData(const NodeID& nid, BootstrapTime bootstrapTime, SeqNo seqNo,
                 const DataValidatedCallback& onValidated,
                 const DataValidationErrorCallback& onValidationFailed,
                 const TimeoutCallback& onTimeout, int nRetries,
                 const std::shared_ptr<const void>& ticket, Fetcher::Scope scope = 0,
                 std::shared_ptr<const Data> inlineData = {});

  void onDataValidated(const Data& data, const DataValidatedCallback& dataCallback,
                       const std::shared_ptr<const void>& ticket);

  void onDataValidationFailed(const Data& data, const ValidationError& error);

  /**
   * Determines whether a particular data packet is to be cached
   * Can be used to cache data packets from other nodes when
   * using multicast data interests.
   */
  virtual bool shouldCache(const Data& data) const
  {
    return false;
  }

protected:
  const Name m_syncPrefix;
  const Name m_dataPrefix;
  const SecurityOptions m_securityOptions;
  const NodeID m_id;

private:
  friend class SVSPubSub;
  const std::shared_ptr<detail::Worker> m_worker;
  const bool m_ownsWorker;
  Face& m_face;
  ndn::ScopedRegisteredPrefixHandle m_registeredDataPrefix;
  std::map<NodeID, ndn::ScopedRegisteredPrefixHandle> m_registeredAliases;
  std::set<NodeID> m_localAliases;
  std::mutex m_publicationMutex;
  Fetcher m_fetcher;
  time::milliseconds m_fetchInterestLifetime = 2_s;

  const UpdateCallback m_onUpdate;

  std::shared_ptr<DataStore> m_dataStore;
  SVSyncCore m_core;
  std::shared_ptr<int> m_lifetime = std::make_shared<int>(0);
};

} // namespace ndn::svs

#endif // NDN_SVS_SVSYNC_BASE_HPP
