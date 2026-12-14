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
#ifndef NDN_SVS_SYNC_PROTOCOL_HPP
#define NDN_SVS_SYNC_PROTOCOL_HPP

#include "security-options.hpp"
#include "version-vector.hpp"

#include <optional>
#include <vector>

namespace ndn::svs {

enum class SvsProtocolVersion : uint8_t
{
  V2 = 2,
  V3 = 3,
};

struct ResolvedSyncProtocolOptions
{
  SvsProtocolVersion version = SvsProtocolVersion::V3;
  std::optional<BootstrapTime> bootstrapTime;
  time::milliseconds syncInterestLifetime = 1_s;
  time::milliseconds suppressionPeriod = 200_ms;
  time::milliseconds periodicTimeout = 30_s;
  double periodicJitter = 0.1;
};

struct SyncProtocolOptions
{
  SvsProtocolVersion version = SvsProtocolVersion::V3;
  std::optional<BootstrapTime> bootstrapTime;
  std::optional<time::milliseconds> syncInterestLifetime;
  std::optional<time::milliseconds> suppressionPeriod;
  std::optional<time::milliseconds> periodicTimeout;
  double periodicJitter = 0.1;

  ResolvedSyncProtocolOptions resolve() const;
};

struct DecodedSyncEnvelope
{
  VersionVector stateVector;
  bool stateVectorDecoded = false;
  std::vector<Block> extensions;
  std::optional<Data> stateVectorData;
};

class SyncProtocolCodec
{
public:
  class Error : public std::runtime_error
  {
  public:
    using std::runtime_error::runtime_error;
  };

  using DataSigner = std::function<void(Data&)>;

  static constexpr size_t MAX_EXTENSION_BLOCKS = 16;

  static Name makeSyncName(const Name& groupPrefix, SvsProtocolVersion version);

  static Interest encode(const Name& groupPrefix,
                         const VersionVector& stateVector,
                         const std::vector<Block>& extensions,
                         const ResolvedSyncProtocolOptions& options,
                         const DataSigner& signData);

  static DecodedSyncEnvelope decode(const Interest& interest,
                                    const Name& groupPrefix,
                                    SvsProtocolVersion version,
                                    bool decodeSemanticState = true);

  static VersionVector decodeStateVector(const DecodedSyncEnvelope& envelope,
                                         SvsProtocolVersion version);
};

} // namespace ndn::svs

#endif // NDN_SVS_SYNC_PROTOCOL_HPP
