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

#ifndef NDN_SVS_SVSYNC_HPP
#define NDN_SVS_SVSYNC_HPP

#include "svsync-base.hpp"

namespace ndn::svs {

/**
 * @brief SVSync using arbitrary prefix for data delivery
 *
 * The data prefix acts as the node ID in the version vector
 * Sync Interests use <sync-prefix>/v=3/<parameters-digest>
 * Data is produced as <data-prefix>/<sync-prefix>/t=<timestamp>/seq=<seq>
 * The timestamp component encodes the bootstrap time in Unix seconds.
 */
class SVSync : public SVSyncBase
{
public:
  SVSync(const Name& syncPrefix,
         const Name& nodePrefix,
         ndn::Face& face,
         const UpdateCallback& updateCallback,
         const SecurityOptions& securityOptions = SecurityOptions::DEFAULT,
         std::shared_ptr<DataStore> dataStore = DEFAULT_DATASTORE,
         std::optional<BootstrapTime> bootstrapTime = std::nullopt)
    : SVSync(syncPrefix, nodePrefix, face, updateCallback, securityOptions,
             std::move(dataStore), bootstrapTime, nullptr)
  {
  }

  SVSync(const Name& syncPrefix, const Name& nodePrefix, ndn::Face& face,
         const UpdateCallback& updateCallback, const SecurityOptions& securityOptions,
         std::shared_ptr<DataStore> dataStore, const SyncProtocolOptions& protocolOptions)
    : SVSync(syncPrefix, nodePrefix, face, updateCallback, securityOptions,
             std::move(dataStore), protocolOptions, nullptr)
  {
  }

private:
  friend class SVSPubSub;

  SVSync(const Name& syncPrefix, const Name& nodePrefix, ndn::Face& face,
         const UpdateCallback& updateCallback, const SecurityOptions& securityOptions,
         std::shared_ptr<DataStore> dataStore, std::optional<BootstrapTime> bootstrapTime,
         const std::shared_ptr<detail::Worker>& worker)
    : SVSync(syncPrefix, nodePrefix, face, updateCallback, securityOptions, std::move(dataStore),
             SyncProtocolOptions{SvsProtocolVersion::V3, bootstrapTime, {}, {}, {}}, worker)
  {
  }

  SVSync(const Name& syncPrefix, const Name& nodePrefix, ndn::Face& face,
         const UpdateCallback& updateCallback, const SecurityOptions& securityOptions,
         std::shared_ptr<DataStore> dataStore, const SyncProtocolOptions& protocolOptions,
         const std::shared_ptr<detail::Worker>& worker)
    : SVSyncBase(syncPrefix,
                 Name(nodePrefix).append(syncPrefix),
                 nodePrefix,
                 face,
                 updateCallback,
                 securityOptions,
                 std::move(dataStore),
                 protocolOptions,
                 worker)
  {
  }

public:
  using SVSyncBase::getDataName;

  Name
  getDataName(const NodeID& nid, const BootstrapTime& bootstrapTime, const SeqNo& seqNo) override
  {
    auto name = Name(nid).append(m_syncPrefix);
    if (getCore().getProtocolOptions().version == SvsProtocolVersion::V2) {
      // Legacy V2 encodes the sequence number as a generic component.
      return name.appendNumber(seqNo);
    }
    name.append(name::Component::fromNumber(bootstrapTime, ndn::tlv::TimestampNameComponent));
    return name.appendSequenceNumber(seqNo);
  }
};

} // namespace ndn::svs

#endif // NDN_SVS_SVSYNC_HPP
