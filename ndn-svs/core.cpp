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

#include "core.hpp"
#include "tlv.hpp"
#include "worker.hpp"

#include <ndn-cxx/encoding/buffer-stream.hpp>
#include <ndn-cxx/lp/tags.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/security/verification-helpers.hpp>
#include <ndn-cxx/tag.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <utility>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

namespace ndn::svs {

namespace {

// This process-local marker identifies only the originating core, without owning it.
using SyncOriginTag = ndn::SimpleTag<std::weak_ptr<int>, 0x535653>;

} // namespace

static inline BootstrapTime
getCurrentBootstrapTime()
{
  const auto now = time::toUnixTimestamp<time::seconds>(time::system_clock::now());
  return static_cast<BootstrapTime>(now.count());
}

static std::uniform_int_distribution<>
makeRetxDistribution(time::milliseconds interval, double jitter)
{
  const double upperBound = std::numeric_limits<int>::max();
  const auto lower = std::clamp(interval.count() * (1.0 - jitter), 1.0, upperBound);
  const auto upper = std::clamp(interval.count() * (1.0 + jitter), lower, upperBound);
  return std::uniform_int_distribution<>(std::lround(lower), std::lround(upper));
}

SVSyncCore::SVSyncCore(ndn::Face& face,
                       const Name& syncPrefix,
                       const UpdateCallback& onUpdate,
                       const SecurityOptions& securityOptions,
                       const NodeID& nid,
                       std::optional<BootstrapTime> bootstrapTime)
  : SVSyncCore(face, syncPrefix, onUpdate, securityOptions, nid, bootstrapTime, nullptr)
{
}

SVSyncCore::SVSyncCore(ndn::Face& face,
                       const Name& syncPrefix,
                       const UpdateCallback& onUpdate,
                       const SecurityOptions& securityOptions,
                       const NodeID& nid,
                       std::optional<BootstrapTime> bootstrapTime,
                       const std::shared_ptr<detail::Worker>& worker)
  : SVSyncCore(face, syncPrefix, onUpdate, securityOptions, nid,
               SyncProtocolOptions{SvsProtocolVersion::V3, bootstrapTime, {}, {}, {}}, worker)
{
}

SVSyncCore::SVSyncCore(ndn::Face& face,
                       const Name& syncPrefix,
                       const UpdateCallback& onUpdate,
                       const SecurityOptions& securityOptions,
                       const NodeID& nid,
                       const SyncProtocolOptions& protocolOptions,
                       const std::shared_ptr<detail::Worker>& worker)
  : m_worker(worker ? worker : std::make_shared<detail::Worker>(face.getIoContext()))
  , m_ownsWorker(!worker)
  , m_timerTicket(m_worker->reserve())
  , m_face(face)
  , m_protocolOptions(protocolOptions.resolve())
  , m_syncPrefix(SyncProtocolCodec::makeSyncName(syncPrefix, m_protocolOptions.version))
  , m_securityOptions(securityOptions)
  , m_id(nid)
  , m_bootstrapTime(m_protocolOptions.version == SvsProtocolVersion::V2 ? 0 :
                    m_protocolOptions.bootstrapTime.value_or(getCurrentBootstrapTime()))
  , m_onUpdate(onUpdate)
  , m_maxSuppressionTime(m_protocolOptions.suppressionPeriod)
  , m_periodicSyncTime(m_protocolOptions.periodicTimeout)
  , m_periodicSyncJitter(m_protocolOptions.periodicJitter)
  , m_retxDist(makeRetxDistribution(m_periodicSyncTime, m_periodicSyncJitter))
  , m_intrReplyDist(0, m_maxSuppressionTime.count())
  , m_scheduler(m_face.getIoContext())
{
  const auto& signer = m_securityOptions.interestSigner;
  if (m_protocolOptions.version == SvsProtocolVersion::V2 &&
      signer->signingInfo.getSignerType() == security::SigningInfo::SIGNER_TYPE_HMAC) {
    m_v2HmacKeyChain.emplace("pib-memory:", "tpm-memory:");
    if (auto key = signer->signingInfo.getHmacKey())
      m_v2HmacKeyChain->importPrivateKey(signer->signingInfo.getSignerName(), std::move(key));
  }
  // Register the versioned Sync Interest prefix.
  const std::weak_ptr<int> lifetime = m_lifetime;
  // Keep the handle to unregister if registration finishes after the core is destroyed.
  auto registration = std::make_shared<ndn::RegisteredPrefixHandle>();
  *registration = m_face.setInterestFilter(
    m_syncPrefix,
    [this, lifetime] (const auto&, const Interest& interest) {
      if (!lifetime.expired())
        onSyncInterest(interest);
    },
    [this, lifetime, registration] (auto&&...) {
      if (lifetime.expired()) {
        registration->unregister();
        return;
      }
      sendInitialInterest();
    },
    [this, lifetime] (auto&&...) {
      if (lifetime.expired())
        return;
      // Throw after the registration callback returns.
      m_registrationFailureEvent =
        m_scheduler.schedule(0_ms, [] { NDN_THROW(Error("Failed to register sync prefix")); });
    },
    m_securityOptions.interestSigner->signingInfo);
  m_syncRegisteredPrefix = *registration;
}

SVSyncCore::~SVSyncCore()
{
  if (m_ownsWorker)
    m_worker->close();
  m_lifetime.reset();
}

void
SVSyncCore::setPeriodicSyncTime(time::milliseconds interval, double jitter)
{
  if (!std::isfinite(jitter))
    NDN_THROW(std::invalid_argument("SVS periodic jitter must be finite"));
  m_worker->call([this, interval, jitter] {
    m_periodicSyncTime = std::max(interval, 1_ms);
    m_periodicSyncJitter = std::clamp(jitter, 0.0, 1.0);
    m_retxDist = makeRetxDistribution(m_periodicSyncTime, m_periodicSyncJitter);
  });
}

static inline int
suppressionCurve(int constFactor, int value)
{
  // This curve increases the probability that only one or a few
  // nodes pick lower values for timers compared to other nodes.
  // This leads to better suppression results.
  // Increasing the curve factor makes the curve steeper =>
  // better for more nodes, but worse for fewer nodes.

  if (constFactor <= 0) {
    // A zero suppression window leaves no suppression timer to arm. Use the
    // normal randomized retransmission interval, as retxSyncInterest() does
    // when no suppression delay is supplied, instead of retrying immediately.
    return -1;
  }

  float c = constFactor;
  float v = value;
  float f = 10.0; // curve factor

  return static_cast<int>(c * (1.0 - std::exp((v - c) / (c / f))));
}

void
SVSyncCore::sendInitialInterest()
{
  m_worker->post([this] {
    if (m_timerGeneration == 0)
      armSyncTimer(100);
  }, m_timerTicket);
}

void
SVSyncCore::onSyncInterest(const Interest& interest)
{
  if (const auto origin = interest.getTag<SyncOriginTag>();
      origin && origin->get().lock() == m_lifetime)
    return;
  auto ticket = m_worker->reserveIncoming();
  if (ticket) {
    m_worker->post([this, interest, ticket] { decodeSyncInterest(interest, ticket); }, ticket);
  }
}

void
SVSyncCore::decodeSyncInterest(const Interest& interest, Ticket ticket)
{
  const auto tag = interest.getTag<ndn::lp::IncomingFaceIdTag>();
  const uint64_t incomingFace = tag ? *tag : 0;
  Data data;
  try {
    const auto& name = interest.getName();
    const bool hasValidName = name.size() == m_syncPrefix.size() + 1 &&
                              name.getPrefix(-1) == m_syncPrefix &&
                              name.get(-1).isParametersSha256Digest();
    const bool hasValidParameters =
      hasValidName && interest.hasApplicationParameters() && interest.isParametersDigestValid();
    if (!hasValidName || !hasValidParameters) {
      NDN_THROW(Error("invalid Sync Interest name or parameters digest"));
    }
    if (m_protocolOptions.version == SvsProtocolVersion::V2) {
      validateV2SyncInterest(interest, incomingFace, std::move(ticket));
      return;
    }
    auto params = interest.getApplicationParameters();
    params.parse();
    const bool hasEmbeddedData =
      params.elements_size() == 1 && params.elements().front().type() == ndn::tlv::Data;
    if (!hasEmbeddedData) {
      NDN_THROW(Error("Sync Interest must contain one State Vector Data"));
    }
    data.wireDecode(params.elements().front());
    if (data.getName() != m_syncPrefix || !data.getSignatureValue().isValid()) {
      NDN_THROW(Error("invalid State Vector Data"));
    }
  }
  catch (const std::exception&) {
    ++m_malformedEnvelopeRejects;
    return;
  }

  if (m_securityOptions.validator) {
    m_worker->onFace([this, worker = std::weak_ptr(m_worker),
                      validator = m_securityOptions.validator,
                      data = std::move(data), incomingFace, ticket] {
      validator->validate(
        data,
        [this, worker, incomingFace, ticket] (const Data& validated) {
          if (auto owner = worker.lock()) {
            owner->post([this, received = ReceivedSync{validated, incomingFace, ticket}]() mutable {
              onSyncInterestValidated(std::move(received));
            }, ticket);
          }
        },
        [this, worker, ticket] (const Data&, const auto&) {
          recordSignatureRejection(this, worker, ticket);
        });
    }, ticket);
  }
  else {
    onSyncInterestValidated({std::move(data), incomingFace, std::move(ticket)});
  }
}

void
SVSyncCore::recordSignatureRejection(SVSyncCore* core,
                                     const std::weak_ptr<detail::Worker>& worker,
                                     const Ticket& ticket)
{
  if (auto owner = worker.lock()) {
    owner->post([core] { ++core->m_signaturePolicyRejects; }, ticket);
  }
}

void
SVSyncCore::validateV2SyncInterest(const Interest& interest, uint64_t incomingFace, Ticket ticket)
{
  const auto& signer = m_securityOptions.interestSigner->signingInfo;
  if (m_v2HmacKeyChain) {
    if (security::verifySignature(interest, m_v2HmacKeyChain->getTpm(),
                                  signer.getSignerName(), DigestAlgorithm::SHA256)) {
      onSyncInterestValidated({interest, incomingFace, std::move(ticket)});
    }
    else {
      ++m_signaturePolicyRejects;
    }
  }
  else if (!m_securityOptions.validator) {
    // No validator configured: keep the historical unvalidated mode, like V3.
    onSyncInterestValidated({interest, incomingFace, std::move(ticket)});
  }
  else {
    m_worker->onFace([this, worker = std::weak_ptr(m_worker),
                      validator = m_securityOptions.validator, interest, incomingFace, ticket] {
      validator->validate(
        interest,
        [this, worker, incomingFace, ticket] (const Interest& validated) {
          if (auto owner = worker.lock()) {
            owner->post([this, received = ReceivedSync{validated, incomingFace, ticket}]() mutable {
              onSyncInterestValidated(std::move(received));
            }, ticket);
          }
        },
        [this, worker, ticket] (const Interest&, const auto&) {
          recordSignatureRejection(this, worker, ticket);
        });
    }, ticket);
  }
}

void
SVSyncCore::onSyncInterestValidated(ReceivedSync received)
{
  if (m_waitingForRecvExtra) {
    m_validatedSync.push_back(std::move(received));
    return;
  }
  std::shared_ptr<VersionVector> vvOther;
  Block extra;
  try {
    if (const auto* interest = std::get_if<Interest>(&received.packet)) {
      auto envelope = SyncProtocolCodec::decode(*interest, m_syncPrefix.getPrefix(-1),
                                                 SvsProtocolVersion::V2);
      vvOther = std::make_shared<VersionVector>(std::move(envelope.stateVector));
      for (const auto& extension : envelope.extensions) {
        if (extension.type() == tlv::MappingData)
          extra = extension;
      }
    }
    else {
      auto content = std::get<Data>(received.packet).getContent();
      content.parse();
      const auto& elements = content.elements();
      const bool hasStateVector = !elements.empty() && elements.front().type() == tlv::StateVector;
      const bool hasValidExtension =
        hasStateVector && elements.size() <= 2 &&
        (elements.size() == 1 || elements.back().type() == tlv::MappingData);
      if (!hasStateVector || !hasValidExtension) {
        NDN_THROW(Error("invalid State Vector Data content"));
      }
      vvOther = std::make_shared<VersionVector>(elements.front());
      if (elements.size() == 2)
        extra = elements.back();
    }
  }
  catch (const std::exception&) {
    ++m_vectorDecodeRejects;
    return;
  }

  const bool hasValidatedExtensions =
    std::holds_alternative<Data>(received.packet) ||
    m_securityOptions.interestSigner->signingInfo.getSignerType() !=
      security::SigningInfo::SIGNER_TYPE_NULL;
  if (extra.isValid() && m_recvExtraBlock &&
      (m_v2HmacKeyChain || (hasValidatedExtensions && m_securityOptions.validator))) {
    if (m_receiveExtraOnWorker) {
      try {
        m_recvExtraBlock(extra, *vvOther);
      }
      catch (const std::exception&) {
      }
      applySync(*vvOther, received.incomingFace, std::move(received.ticket));
      return;
    }
    m_waitingForRecvExtra = true;
    auto ticket = received.ticket;
    m_worker->onFace([this, worker = m_worker, callback = m_recvExtraBlock,
                      extra, vvOther, incomingFace = received.incomingFace, ticket] {
      try {
        callback(extra, *vvOther);
      }
      catch (const std::exception&) {
      }
      worker->post([this, vvOther, incomingFace, ticket] {
        m_waitingForRecvExtra = false;
        applySync(*vvOther, incomingFace, ticket);
        while (!m_waitingForRecvExtra && !m_validatedSync.empty()) {
          auto next = std::move(m_validatedSync.front());
          m_validatedSync.pop_front();
          onSyncInterestValidated(std::move(next));
        }
      }, ticket);
    }, ticket);
    return;
  }

  applySync(*vvOther, received.incomingFace, std::move(received.ticket));
}

void
SVSyncCore::applySync(const VersionVector& vvOther, uint64_t incomingFace, Ticket ticket)
{
  if (m_admitUpdate && !m_admitUpdate())
    return;

  auto result = mergeStateVector(vvOther);

  // Update protocol state before calling the application callback, which may destroy the core.
  if (!recordVector(vvOther)) {
    if (!result.myVectorNew) {
      retxSyncInterest(false);
    }
    else if (!result.recentUpdatesOnly) {
      enterSuppressionState(vvOther);
      int delay = suppressionCurve(m_maxSuppressionTime.count(),
                                   m_intrReplyDist(ndn::random::getRandomNumberEngine()));
      retxSyncInterest(false, delay);
    }
  }

  if (!result.missingInfo.empty()) {
    for (auto& e : result.missingInfo)
      e.incomingFace = incomingFace;
    if (m_onWorkerUpdate) {
      m_onWorkerUpdate(std::move(result.missingInfo), std::move(ticket));
    }
    else {
      m_worker->onFace([onUpdate = m_onUpdate, info = std::move(result.missingInfo)] {
        onUpdate(info);
      }, std::move(ticket));
    }
  }
}

void
SVSyncCore::retxSyncInterest(bool send, int delay)
{
  if (!m_worker->isCurrent()) {
    m_worker->call([this, send, delay] { retxSyncInterest(send, delay); });
    return;
  }
  if (send) {
    // Only send interest if in steady state or local vector has newer state
    // than recorded interests
    if (!m_recordedVv || mergeStateVector(*m_recordedVv).myVectorNew)
      sendSyncInterest();
    m_recordedVv = nullptr;
  }

  if (delay < 0)
    delay = m_retxDist(ndn::random::getRandomNumberEngine());
  armSyncTimer(delay);
}

void
SVSyncCore::armSyncTimer(int delay)
{
  std::lock_guard lock(m_facePlanMutex);
  m_nextTimer.emplace(delay, ++m_timerGeneration);
  flushFace();
}

void
SVSyncCore::flushFace()
{
  // Caller holds m_facePlanMutex until the single flush has been posted.
  if (std::exchange(m_faceFlushPending, true))
    return;
  m_worker->onFace([this] {
    std::optional<Interest> interest;
    std::optional<std::pair<int, uint64_t>> timer;
    {
      std::lock_guard lock(m_facePlanMutex);
      interest = std::exchange(m_nextInterest, std::nullopt);
      timer = std::exchange(m_nextTimer, std::nullopt);
      m_faceFlushPending = false;
    }
    if (interest) {
      // The announcement consumes no Data reply; release its local pending record after send.
      m_face.expressInterest(*interest, nullptr, nullptr, nullptr).cancel();
    }
    if (timer) {
      const auto [delay, generation] = *timer;
      m_retxEvent = m_scheduler.schedule(time::milliseconds(delay), [this, generation] {
        m_worker->post([this, generation] {
          if (generation == m_timerGeneration)
            retxSyncInterest(true);
        }, m_timerTicket);
      });
    }
    if (interest && m_getExtraOnWorker) {
      // The deferred announcement can extract the next mapping snapshot only after
      // the Face has accepted the pending Interest.
      m_worker->post([this] {
        if (std::exchange(m_sendAfterFlush, false))
          sendSyncInterest();
      }, m_timerTicket);
    }
  });
}

void
SVSyncCore::sendSyncInterest()
{
  if (m_getExtraOnWorker) {
    std::lock_guard lock(m_facePlanMutex);
    if (m_nextInterest) {
      m_sendAfterFlush = true;
      return;
    }
  }

  const auto generation = ++m_sendGeneration;
  if (m_waitingForGetExtra)
    return;
  auto snapshot = getStateSnapshot();
  if (!m_getExtraBlock) {
    encodeSyncInterest(std::move(snapshot), {});
    return;
  }
  if (m_getExtraOnWorker) {
    auto extra = (*m_getExtraBlock)(snapshot);
    encodeSyncInterest(std::move(snapshot), extra);
    return;
  }

  m_waitingForGetExtra = true;
  m_worker->onFace([this, worker = m_worker, snapshot = std::move(snapshot), generation,
                    callback = m_getExtraBlock, ticket = m_timerTicket]() mutable {
    Block extra;
    std::exception_ptr error;
    try {
      extra = (*callback)(snapshot);
    }
    catch (...) {
      error = std::current_exception();
    }
    worker->post([this, snapshot = std::move(snapshot), generation, extra, error]() mutable {
      m_waitingForGetExtra = false;
      if (error)
        std::rethrow_exception(error);
      if (generation != m_sendGeneration)
        sendSyncInterest();
      else
        encodeSyncInterest(std::move(snapshot), extra);
    }, ticket);
  });
}

void
SVSyncCore::encodeSyncInterest(VersionVector snapshot, const Block& extra)
{
  std::vector<Block> extensions;
  if (extra.isValid()) {
    if (extra.type() != tlv::MappingData)
      NDN_THROW(Error("extra block must be MappingData"));
    extensions.push_back(extra);
  }
  const auto groupPrefix = m_syncPrefix.getPrefix(-1);
  auto encode = [&] {
    auto interest = SyncProtocolCodec::encode(groupPrefix, snapshot, extensions, m_protocolOptions,
      [this] (Data& data) { m_securityOptions.dataSigner->sign(data); });
    if (m_protocolOptions.version == SvsProtocolVersion::V2) {
      const auto& signer = m_securityOptions.interestSigner;
      if (m_v2HmacKeyChain)
        m_v2HmacKeyChain->sign(interest, signer->signingInfo);
      else if (signer->signingInfo.getSignerType() != security::SigningInfo::SIGNER_TYPE_NULL)
        signer->sign(interest);
    }
    return interest;
  };
  auto interest = encode();
  if (extra.isValid() && interest.wireEncode().size() > ndn::MAX_NDN_PACKET_SIZE) {
    extensions.clear();
    interest = encode();
  }
  if (interest.wireEncode().size() > ndn::MAX_NDN_PACKET_SIZE)
    NDN_THROW(std::length_error("state vector exceeds the packet size limit"));
  interest.setTag(std::make_shared<SyncOriginTag>(m_lifetime));

  std::lock_guard lock(m_facePlanMutex);
  m_nextInterest = std::move(interest);
  m_sendAfterFlush = false;
  flushFace();
}

SVSyncCore::MergeResult
SVSyncCore::mergeStateVector(const VersionVector& vvOther)
{
  std::lock_guard<std::mutex> lock(m_vvMutex);
  SVSyncCore::MergeResult result;

  // Check if other vector has newer state
  for (const auto& entry : vvOther) {
    NodeID nidOther = entry.first;
    if (!m_vv.has(nidOther)) {
      m_vv.insert(nidOther);
      result.otherVectorNew = true;
    }
    for (const auto& seqEntry : entry.second) {
      BootstrapTime bootstrapTime = seqEntry.first;
      SeqNo seqOther = seqEntry.second;
      SeqNo seqCurrent = m_vv.get(nidOther, bootstrapTime);
      if (seqCurrent < seqOther) {
        result.otherVectorNew = true;
        SeqNo startSeq = seqCurrent + 1;
        result.missingInfo.push_back({nidOther, startSeq, seqOther, 0, bootstrapTime});
        m_vv.set(nidOther, bootstrapTime, seqOther);
      }
    }
  }

  // Check if I have newer state
  for (const auto& entry : m_vv) {
    NodeID nid = entry.first;
    if (!vvOther.has(nid)) {
      result.myVectorNew = true;
      if (time::system_clock::now() - m_vv.getLastUpdate(nid) >= m_maxSuppressionTime)
        result.recentUpdatesOnly = false;
    }
    for (const auto& seqEntry : entry.second) {
      BootstrapTime bootstrapTime = seqEntry.first;
      SeqNo seq = seqEntry.second;
      SeqNo seqOther = vvOther.get(nid, bootstrapTime);
      if (seqOther < seq) {
        result.myVectorNew = true;
        if (time::system_clock::now() - m_vv.getLastUpdate(nid) >= m_maxSuppressionTime)
          result.recentUpdatesOnly = false;
      }
    }
  }
  return result;
}

void
SVSyncCore::reset(bool isOnInterest)
{
}

VersionVector
SVSyncCore::getStateSnapshot() const
{
  std::lock_guard lock(m_vvMutex);
  return m_vv;
}

SeqNo
SVSyncCore::getSeqNo(const NodeID& nid) const
{
  std::lock_guard<std::mutex> lock(m_vvMutex);
  NodeID t_nid = (nid == EMPTY_NODE_ID) ? m_id : nid;
  return m_vv.get(t_nid, m_bootstrapTime);
}

void
SVSyncCore::updateSeqNo(const SeqNo& seq, const NodeID& nid)
{
  if (!m_worker->isCurrent()) {
    m_worker->call([this, seq, nid] { updateSeqNo(seq, nid); });
    return;
  }
  NodeID t_nid = (nid == EMPTY_NODE_ID) ? m_id : nid;

  {
    std::lock_guard<std::mutex> lock(m_vvMutex);
    const SeqNo prev = m_vv.get(t_nid, m_bootstrapTime);
    if (seq == 0 || seq < prev)
      NDN_THROW(
        std::invalid_argument("local sequence number must be positive and cannot decrease"));
    if (seq == prev)
      return;
    m_vv.set(t_nid, m_bootstrapTime, seq);
  }

  if (!std::exchange(m_sendRequested, true)) {
    auto announce = [this] {
      m_sendRequested = false;
      retxSyncInterest(true);
    };
    if (m_publicationBatchWindow > 0_ms) {
      m_worker->onFace([this, window = m_publicationBatchWindow, announce] {
        m_publicationSyncEvent = m_scheduler.schedule(window, [this, announce] {
          m_worker->post(announce, m_timerTicket);
        });
      }, m_timerTicket);
    }
    else {
      m_worker->post(std::move(announce), m_timerTicket);
    }
  }
}

void
SVSyncCore::setSyncInterestBatching(bool enabled, time::milliseconds window)
{
  if (window < 0_ms)
    NDN_THROW(std::invalid_argument("negative publication sync batching window"));
  m_worker->call([this, enabled, window] {
    m_publicationBatchWindow = enabled ? window : 0_ms;
  });
}

void
SVSyncCore::setGetExtraBlockCallback(const GetExtraBlockCallback& callback)
{
  m_worker->call([this, callback] {
    m_getExtraBlock = callback ? std::make_shared<GetExtraBlockCallback>(callback) : nullptr;
    m_getExtraOnWorker = false;
  });
}

void
SVSyncCore::setRecvExtraBlockCallback(const RecvExtraBlockCallback& callback)
{
  m_worker->call([this, callback] {
    m_recvExtraBlock = callback;
    m_receiveExtraOnWorker = false;
  });
}

std::set<NodeID>
SVSyncCore::getNodeIds() const
{
  std::lock_guard<std::mutex> lock(m_vvMutex);
  std::set<NodeID> sessionNames;
  for (const auto& nid : m_vv) {
    sessionNames.insert(nid.first);
  }
  return sessionNames;
}

long
SVSyncCore::getCurrentTime() const
{
  return std::chrono::duration_cast<std::chrono::microseconds>(
           std::chrono::steady_clock::now().time_since_epoch())
    .count();
}

bool
SVSyncCore::recordVector(const VersionVector& vvOther)
{
  if (!m_recordedVv)
    return false;

  for (const auto& entry : vvOther) {
    NodeID nidOther = entry.first;
    m_recordedVv->insert(nidOther);
    for (const auto& seqEntry : entry.second) {
      BootstrapTime bootstrapTime = seqEntry.first;
      SeqNo seqOther = seqEntry.second;
      SeqNo seqCurrent = m_recordedVv->get(nidOther, bootstrapTime);

      if (seqCurrent < seqOther) {
        m_recordedVv->set(nidOther, bootstrapTime, seqOther);
      }
    }
  }

  return true;
}

void
SVSyncCore::enterSuppressionState(const VersionVector& vvOther)
{
  if (!m_recordedVv)
    m_recordedVv = std::make_unique<VersionVector>(vvOther);
}

} // namespace ndn::svs
