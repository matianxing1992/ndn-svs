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
#include "mapping-provider.hpp"
#include "svspubsub.hpp"
#include "svsync.hpp"
#include "sync-protocol.hpp"
#include "tlv.hpp"
#include "worker.hpp"

#include "tests/boost-test.hpp"
#include <ndn-cxx/lp/nack.hpp>

#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/security/verification-helpers.hpp>
#include <ndn-cxx/util/dummy-client-face.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <algorithm>
#include <array>
#include <future>
#include <set>
#include <thread>

namespace ndn::tests {

using namespace ndn::svs;
using namespace std::chrono_literals;

static void
runIoUntil(Face& face, const std::function<bool()>& done)
{
  auto deadline = std::chrono::steady_clock::now() + 2s;
  while (!done() && std::chrono::steady_clock::now() < deadline) {
    face.getIoContext().restart();
    face.getIoContext().run_for(10ms);
  }
}

class CoreFixture
{
protected:
  CoreFixture()
    : m_syncPrefix("/ndn/test")
    , m_core(
        m_face,
        m_syncPrefix,
        [] (auto&&...) {},
        SecurityOptions::DEFAULT,
        SVSyncCore::EMPTY_NODE_ID)
  {
  }

protected:
  DummyClientFace m_face;
  Name m_syncPrefix;
  SVSyncCore m_core;
};

class PublicationValidator : public BaseValidator
{
public:
  bool rejectLast = false;
  bool rejectLastOnce = false;
  bool defer = false;
  Name rejectName;
  size_t validated = 0;
  std::vector<std::function<void()>> pending;

  void
  validate(const Data& data,
           const security::DataValidationSuccessCallback& success,
           const security::DataValidationFailureCallback& failure) override
  {
    ++validated;
    if (!rejectName.empty() && data.getName() == rejectName) {
      failure(data, security::ValidationError::INVALID_SIGNATURE);
    }
    else if ((rejectLast || rejectLastOnce) && data.getName()[-1].isSegment() &&
        data.getName()[-1].toSegment() == 1) {
      rejectLastOnce = false;
      failure(data, security::ValidationError::INVALID_SIGNATURE);
    }
    else if (defer)
      pending.push_back([data, success] { success(data); });
    else
      success(data);
  }
};

class ObservedSigner final : public BaseSigner
{
public:
  ObservedSigner(std::shared_ptr<BaseSigner> signer, std::function<void(const Data&)> onSign)
    : m_signer(std::move(signer))
    , m_onSign(std::move(onSign))
  {
  }

  void
  sign(Data& data) const override
  {
    m_onSign(data);
    m_signer->sign(data);
  }

private:
  const std::shared_ptr<BaseSigner> m_signer;
  const std::function<void(const Data&)> m_onSign;
};

BOOST_AUTO_TEST_SUITE(TestCore)

BOOST_AUTO_TEST_CASE(RangeContinuationAndShutdown)
{
  constexpr SeqNo COUNT = 27;
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  producer.linkTo(consumer);

  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  SVSPubSub source("/range", "/node", producer, [] (const auto&) {}, options);
  auto validator = std::make_shared<PublicationValidator>();
  auto security = SecurityOptions::DEFAULT;
  security.encapsulatedDataValidator = validator;
  std::unique_ptr<SVSPubSub> target;
  uint32_t revoked = 0;
  size_t revokedDeliveries = 0;
  size_t failures = 0;
  size_t updates = 0;
  bool destroyed = false;
  std::vector<SeqNo> delivered;
  options.bootstrapTime = 200;
  options.mappingFilter = [&] (const Name&, const auto&) {
    if (revoked != 0)
      target->unsubscribe(std::exchange(revoked, 0));
    return true;
  };
  options.onFetchError = [&] (const Name&) { ++failures; };
  target = std::make_unique<SVSPubSub>("/range", "/reader", consumer,
    [&] (const auto& info) {
      updates += std::count_if(info.begin(), info.end(), [] (const auto& range) {
        return range.low == 1 && range.high == COUNT;
      });
    }, options, security);
  revoked = target->subscribe("/app", [&] (const auto&) { ++revokedDeliveries; });
  target->subscribe("/app", [&] (const auto& data) {
    if (data.seqNo == COUNT + 2) {
      target.reset();
      destroyed = true;
    }
    else {
      delivered.push_back(data.seqNo);
    }
  });

  auto sentSync = [] (const auto& face) {
    return std::any_of(face.sentInterests.begin(), face.sentInterests.end(), [] (const auto& i) {
      return Name("/range").isPrefixOf(i.getName());
    });
  };
  // Either initial Sync Interest can suppress the other peer's first transmission.
  runIoUntil(consumer, [&] { return sentSync(producer) || sentSync(consumer); });
  BOOST_REQUIRE(sentSync(producer) || sentSync(consumer));
  for (SeqNo i = 0; i < COUNT; ++i)
    source.publish("/app/item/1", Buffer{1});
  // Prepare the final advertisement while Face is stopped, so the burst is one range.
  source.getSVSync().getCore().retxSyncInterest(true);
  runIoUntil(consumer, [&] { return delivered.size() >= COUNT || failures != 0; });
  BOOST_REQUIRE_EQUAL(delivered.size(), COUNT);
  std::sort(delivered.begin(), delivered.end());
  for (SeqNo i = 0; i < COUNT; ++i)
    BOOST_CHECK_EQUAL(delivered[i], i + 1);
  BOOST_CHECK_EQUAL(revokedDeliveries, 0);
  BOOST_CHECK_EQUAL(updates, 1);
  BOOST_CHECK_EQUAL(failures, 0);

  validator->defer = true;
  source.publish("/app/item/2", Buffer{2});
  runIoUntil(consumer, [&] { return !validator->pending.empty(); });
  BOOST_REQUIRE_EQUAL(validator->pending.size(), 1);
  source.publish("/app/item", Buffer{3});
  runIoUntil(consumer, [&] { return validator->pending.size() == 2; });
  BOOST_REQUIRE_EQUAL(validator->pending.size(), 2);
  auto destroyOnDelivery = std::move(validator->pending.back());
  validator->pending.pop_back();
  destroyOnDelivery();
  runIoUntil(consumer, [&] { return destroyed; });
  BOOST_REQUIRE(destroyed);
  for (const auto& completion : validator->pending)
    completion();
  validator->pending.clear();
  bool faceContinued = false;
  boost::asio::post(io, [&] { faceContinued = true; });
  runIoUntil(consumer, [&] { return faceContinued; });
  BOOST_CHECK(faceContinued);
  BOOST_CHECK_EQUAL(delivered.size(), COUNT);
  BOOST_CHECK_EQUAL(failures, 0);
}

BOOST_AUTO_TEST_CASE(ProducerCatchUpUsesObservedSync)
{
  for (auto version : {SvsProtocolVersion::V2, SvsProtocolVersion::V3}) {
    boost::asio::io_context io;
    DummyClientFace::Options faceOptions;
    faceOptions.enableRegistrationReply = true;
    DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
    producer.linkTo(consumer);
    SVSPubSubOptions options;
    options.syncProtocol.version = version;
    options.syncProtocol.periodicTimeout = 100_ms;
    SVSPubSub source("/catch-up", "/writer", producer, [] (const auto&) {}, options);
    SeqNo observed = 0;
    SVSPubSub target("/catch-up", "/reader", consumer, [&] (const auto& ranges) {
      for (const auto& range : ranges) {
        if (range.nodeId == Name("/writer"))
          observed = std::max(observed, range.high);
      }
    }, options);
    for (SeqNo seq = 1; seq <= 3; ++seq)
      BOOST_REQUIRE_EQUAL(source.publish("/app/item/1", Buffer{1}), seq);
    runIoUntil(consumer, [&] { return observed == 3; });
    BOOST_REQUIRE_EQUAL(observed, 3);

    std::vector<SeqNo> recovered;
    size_t canceledDeliveries = 0;
    auto canceled = target.subscribeToProducerWithCatchUp(
      "/writer", [&] (const auto&) { ++canceledDeliveries; }, 3, 2_s);
    target.unsubscribe(canceled);
    auto recovering = target.subscribeToProducerWithCatchUp(
      "/writer", [&] (const auto& item) { recovered.push_back(item.seqNo); }, 2, 2_s);
    runIoUntil(consumer, [&] { return recovered.size() == 2; });
    BOOST_REQUIRE_EQUAL(recovered.size(), 2);
    std::sort(recovered.begin(), recovered.end());
    BOOST_CHECK_EQUAL(recovered[0], 2);
    BOOST_CHECK_EQUAL(recovered[1], 3);

    io.restart();
    io.run_for(20ms);
    std::vector<SeqNo> fresh;
    auto agedOut = target.subscribeToProducerWithCatchUp(
      "/writer", [&] (const auto& item) { fresh.push_back(item.seqNo); }, 3, 1_ms);
    BOOST_REQUIRE_EQUAL(source.publish("/app/item/2", Buffer{2}), 4);
    runIoUntil(consumer, [&] { return recovered.size() >= 3 && !fresh.empty(); });
    BOOST_REQUIRE_EQUAL(recovered.size(), 3);
    BOOST_CHECK_EQUAL(recovered.back(), 4);
    BOOST_REQUIRE_EQUAL(fresh.size(), 1);
    BOOST_CHECK_EQUAL(fresh.front(), 4);
    BOOST_CHECK_EQUAL(canceledDeliveries, 0);

    target.unsubscribe(recovering);
    target.unsubscribe(agedOut);
    std::vector<SeqNo> topic;
    target.subscribe("/app", [&] (const auto& item) { topic.push_back(item.seqNo); });
    BOOST_REQUIRE_EQUAL(source.publish("/app/item", Buffer{3}), 5);
    runIoUntil(consumer, [&] { return !topic.empty(); });
    BOOST_REQUIRE_EQUAL(topic.size(), 1);
    BOOST_CHECK_EQUAL(topic.front(), 5);
  }
}

BOOST_AUTO_TEST_CASE(PublicationFetchHonorsWindowLifetimeAndBackoff)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  const Name group("/fetch-options");
  const Name node("/producer");
  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  options.publicationFetchWindow = 1;
  options.publicationFetchInterestLifetime = 35_ms;
  options.publicationFetchInnerRetries = 1;
  options.publicationFetchRetries = 1;
  options.publicationFetchFailureBackoff = 60_ms;
  options.publicationFetchMaxBackoff = 80_ms;
  SVSPubSub source(group, node, producer, [] (const auto&) {}, options);
  SVSPubSub target(group, "/consumer", consumer, [] (const auto&) {}, options);
  const auto first = source.getSVSync().getDataName(node, 100, 1);
  const auto second = source.getSVSync().getDataName(node, 100, 2);
  std::vector<Name> interests;
  std::vector<time::steady_clock::time_point> firstAttempts;
  std::set<Name> permitted;
  producer.onSendInterest.connect([&] (const Interest& interest) {
    if (group.isPrefixOf(interest.getName()))
      consumer.receive(interest);
  });
  producer.onSendData.connect([&] (const Data& data) {
    if (permitted.count(data.getName()) != 0)
      consumer.receive(data);
  });
  consumer.onSendInterest.connect([&] (const Interest& interest) {
    const auto& name = interest.getName();
    if (name != first && name != second)
      return;
    interests.push_back(name);
    BOOST_CHECK_EQUAL(interest.getInterestLifetime(), 35_ms);
    if (name == first) {
      firstAttempts.push_back(time::steady_clock::now());
      if (firstAttempts.size() <= 2)
        return;
    }
    permitted.insert(name);
    producer.receive(interest);
  });
  std::vector<SeqNo> delivered;
  target.subscribeToProducer(node, [&] (const auto& item) { delivered.push_back(item.seqNo); });
  BOOST_REQUIRE_EQUAL(source.publish("/one", Buffer{1}), 1);
  BOOST_REQUIRE_EQUAL(source.publish("/two", Buffer{2}), 2);
  runIoUntil(consumer, [&] { return delivered.size() == 2; });
  BOOST_REQUIRE_EQUAL(delivered.size(), 2);
  const std::vector<Name> expected{first, first, first, second};
  BOOST_CHECK_EQUAL_COLLECTIONS(interests.begin(), interests.end(), expected.begin(), expected.end());
  BOOST_REQUIRE_EQUAL(firstAttempts.size(), 3);
  BOOST_CHECK(firstAttempts[2] - firstAttempts[1] >= 75_ms);
}


BOOST_FIXTURE_TEST_CASE(MergeStateVector, CoreFixture)
{
  std::vector<MissingDataInfo> missingInfo;

  VersionVector v = m_core.getStateSnapshot();
  BOOST_CHECK_EQUAL(v.get("one"), 0);
  BOOST_CHECK_EQUAL(v.get("two"), 0);
  BOOST_CHECK_EQUAL(v.get("three"), 0);
  BOOST_CHECK_EQUAL(missingInfo.size(), 0);

  VersionVector v1;
  v1.set("one", 100, 1);
  v1.set("two", 200, 2);
  missingInfo = m_core.mergeStateVector(v1).missingInfo;

  v = m_core.getStateSnapshot();
  BOOST_CHECK_EQUAL(v.get("one"), 1);
  BOOST_CHECK_EQUAL(v.get("two"), 2);
  BOOST_CHECK_EQUAL(v.get("three"), 0);
  BOOST_CHECK_EQUAL(missingInfo.size(), 2);

  VersionVector v2;
  v2.set("one", 100, 1);
  v2.set("two", 200, 1);
  v2.set("three", 300, 3);
  missingInfo = m_core.mergeStateVector(v2).missingInfo;

  v = m_core.getStateSnapshot();
  BOOST_CHECK_EQUAL(v.get("one"), 1);
  BOOST_CHECK_EQUAL(v.get("two"), 2);
  BOOST_CHECK_EQUAL(v.get("three"), 3);

  BOOST_REQUIRE_EQUAL(missingInfo.size(), 1);
  BOOST_CHECK_EQUAL(missingInfo[0].nodeId, "three");
  BOOST_CHECK_EQUAL(missingInfo[0].bootstrapTime, 300);
  BOOST_CHECK_EQUAL(missingInfo[0].low, 1);
  BOOST_CHECK_EQUAL(missingInfo[0].high, 3);

  {
    VersionVector local;
    local.set("one", 100, 2);
    local.set("local-only", 700, 7);

    VersionVector remote;
    remote.set("one", 100, 5);
    remote.set("two", 200, 1);

    m_core.getState() = local;
    auto result = m_core.mergeStateVector(remote);

    BOOST_CHECK(result.myVectorNew);
    BOOST_CHECK(result.otherVectorNew);
    auto current = m_core.getStateSnapshot();
    BOOST_CHECK_EQUAL(current.get("one"), 5);
    BOOST_CHECK_EQUAL(current.get("two"), 1);
    BOOST_CHECK_EQUAL(current.get("local-only"), 7);

    BOOST_REQUIRE_EQUAL(result.missingInfo.size(), 2);
    BOOST_CHECK_EQUAL(result.missingInfo[0].nodeId, "one");
    BOOST_CHECK_EQUAL(result.missingInfo[0].bootstrapTime, 100);
    BOOST_CHECK_EQUAL(result.missingInfo[0].low, 3);
    BOOST_CHECK_EQUAL(result.missingInfo[0].high, 5);
    BOOST_CHECK_EQUAL(result.missingInfo[1].nodeId, "two");
    BOOST_CHECK_EQUAL(result.missingInfo[1].bootstrapTime, 200);
    BOOST_CHECK_EQUAL(result.missingInfo[1].low, 1);
    BOOST_CHECK_EQUAL(result.missingInfo[1].high, 1);
  }
}

BOOST_AUTO_TEST_CASE(SyncInterestContainsDataSignedByConfiguredIdentity)
{
  const Name syncPrefix("/ndn/test");
  DummyClientFace face;
  KeyChain keyChain("pib-memory:core-signing", "tpm-memory:core-signing");
  auto identity = keyChain.createIdentity("/core/signer");
  SecurityOptions options(keyChain);
  options.dataSigner->signingInfo = security::signingByIdentity("/core/signer");
  SVSyncCore core(face, syncPrefix, [] (auto&&...) {}, options);
  core.sendInitialInterest();
  runIoUntil(face, [&] {
    return std::any_of(
      face.sentInterests.begin(), face.sentInterests.end(), [&] (const Interest& interest) {
        return syncPrefix.isPrefixOf(interest.getName());
      });
  });

  const auto found = std::find_if(
    face.sentInterests.begin(), face.sentInterests.end(), [&] (const Interest& interest) {
      return syncPrefix.isPrefixOf(interest.getName());
    });
  BOOST_REQUIRE(found != face.sentInterests.end());
  BOOST_REQUIRE_GE(found->getName().size(), syncPrefix.size() + 2);
  BOOST_CHECK(found->getName().at(syncPrefix.size()).isVersion());
  BOOST_CHECK_EQUAL(found->getName().at(syncPrefix.size()).toVersion(), 3);
  BOOST_CHECK_EQUAL(found->getInterestLifetime(), 1_s);

  auto params = found->getApplicationParameters();
  params.parse();
  BOOST_REQUIRE(!params.elements().empty());
  BOOST_CHECK_EQUAL(params.elements().front().type(), ndn::tlv::Data);
  Data data(params.elements().front());
  BOOST_CHECK_EQUAL(data.getName(), Name(syncPrefix).appendVersion(3));
  BOOST_CHECK(security::verifySignature(data, identity.getDefaultKey()));
}

BOOST_AUTO_TEST_CASE(SyncAnnouncementCancelsOnlyOwnPendingInterest)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  KeyChain keyChain("pib-memory:core-announcement", "tpm-memory:core-announcement");
  DummyClientFace face(io, keyChain, faceOptions);
  const Name syncPrefix("/announcement-cancel");
  const auto syncName = SyncProtocolCodec::makeSyncName(syncPrefix, SvsProtocolVersion::V3);
  SVSyncCore core(face, syncPrefix, [] (const auto&) {}, SecurityOptions::DEFAULT, "/node", 100);

  const Name liveName("/announcement-cancel-live");
  bool liveSatisfied = false;
  face.expressInterest(Interest(liveName).setInterestLifetime(10_s),
                       [&] (const Interest&, const Data& data) {
                         BOOST_CHECK_EQUAL(data.getName(), liveName);
                         liveSatisfied = true;
                       },
                       nullptr, nullptr);

  const auto syncSent = [&] {
    return std::any_of(face.sentInterests.begin(), face.sentInterests.end(),
                       [&] (const Interest& interest) {
                         return syncName.isPrefixOf(interest.getName());
                       });
  };
  runIoUntil(face, syncSent);
  BOOST_REQUIRE(syncSent());

  // Drain the posted send and cancellation of the announcement before checking the table.
  bool drained = false;
  boost::asio::post(io, [&] { drained = true; });
  runIoUntil(face, [&] { return drained; });
  BOOST_REQUIRE(drained);
  BOOST_REQUIRE_EQUAL(face.getNPendingInterests(), 1);

  Data data(liveName);
  data.setContent(Buffer{0x2a});
  keyChain.sign(data, security::SigningInfo(security::SigningInfo::SIGNER_TYPE_SHA256));
  face.receive(data);
  runIoUntil(face, [&] { return liveSatisfied && face.getNPendingInterests() == 0; });
  BOOST_CHECK(liveSatisfied);
  BOOST_CHECK_EQUAL(face.getNPendingInterests(), 0);
}

BOOST_AUTO_TEST_CASE(LocalSyncLoopbackSkipsOnlyOrigin)
{
  DummyClientFace face({true, true});
  auto validatorA = std::make_shared<PublicationValidator>();
  auto validatorB = std::make_shared<PublicationValidator>();
  auto securityA = SecurityOptions::DEFAULT;
  auto securityB = SecurityOptions::DEFAULT;
  securityA.validator = validatorA;
  securityB.validator = validatorB;
  SVSyncCore a(face, "/local-sync", [](const auto&) {}, securityA, "/a", 42);
  SVSyncCore b(face, "/local-sync", [](const auto&) {}, securityB, "/b", 42);
  face.getIoContext().run_for(10ms);

  a.updateSeqNo(1);
  runIoUntil(face, [&] { return b.getSeqNo("/a") == 1; });
  BOOST_REQUIRE_EQUAL(b.getSeqNo("/a"), 1);
  BOOST_CHECK_EQUAL(validatorA->validated, 0);
  BOOST_CHECK_EQUAL(validatorB->validated, 1);

  b.updateSeqNo(1);
  runIoUntil(face, [&] { return a.getSeqNo("/b") == 1; });
  BOOST_REQUIRE_EQUAL(a.getSeqNo("/b"), 1);
  BOOST_CHECK_EQUAL(validatorA->validated, 1);
  BOOST_CHECK_EQUAL(validatorB->validated, 1);

  const auto outgoing = std::find_if(face.sentInterests.begin(), face.sentInterests.end(),
    [](const Interest& interest) { return Name("/local-sync").isPrefixOf(interest.getName()); });
  BOOST_REQUIRE(outgoing != face.sentInterests.end());
  // A network packet has no local origin marker and must still be validated.
  const auto beforeA = validatorA->validated;
  const auto beforeB = validatorB->validated;
  face.receive(Interest(outgoing->wireEncode()));
  runIoUntil(face, [&] {
    return validatorA->validated > beforeA && validatorB->validated > beforeB;
  });
  BOOST_CHECK_EQUAL(validatorA->validated, beforeA + 1);
  BOOST_CHECK_EQUAL(validatorB->validated, beforeB + 1);
}

BOOST_AUTO_TEST_CASE(IndependentWorkersShareFaceWithoutBlockingIo)
{
  DummyClientFace face;
  std::promise<void> release;
  auto gate = release.get_future().share();
  std::promise<std::thread::id> aEntered;
  std::promise<std::thread::id> bEntered;
  auto aThread = aEntered.get_future();
  auto bThread = bEntered.get_future();
  auto optsA = SecurityOptions::DEFAULT;
  auto optsB = SecurityOptions::DEFAULT;
  optsA.pubSigner = std::make_shared<ObservedSigner>(optsA.pubSigner, [&] (const Data& data) {
    if (data.getName() == Name("/fail"))
      throw std::runtime_error("intentional signing failure");
    aEntered.set_value(std::this_thread::get_id());
    gate.wait_for(5s);
  });
  std::thread::id aCoreId;
  std::thread::id aMappingId;
  std::promise<void> aCoreSigned;
  auto aCoreReady = aCoreSigned.get_future();
  std::once_flag firstCoreSign;
  optsA.dataSigner = std::make_shared<ObservedSigner>(optsA.dataSigner, [&] (const Data& data) {
    if (Name("/worker-a").isPrefixOf(data.getName())) {
      std::call_once(firstCoreSign, [&] {
        aCoreId = std::this_thread::get_id();
        aCoreSigned.set_value();
      });
    }
  });
  optsA.mappingSigner = std::make_shared<ObservedSigner>(
    optsA.mappingSigner ? optsA.mappingSigner : SecurityOptions::DEFAULT.dataSigner,
    [&] (const Data&) { aMappingId = std::this_thread::get_id(); });
  optsB.dataSigner = std::make_shared<ObservedSigner>(optsB.dataSigner, [&] (const Data&) {
    bEntered.set_value(std::this_thread::get_id());
  });

  SVSPubSub a("/worker-a", "/a", face, [] (const auto&) {}, {}, optsA);
  SVSyncCore b(face, "/worker-b", [] (const auto&) {}, optsB, "/b");
  std::vector<std::pair<SeqNo, std::exception_ptr>> completed;
  auto onComplete = [&] (SeqNo seq, std::exception_ptr error) {
    completed.emplace_back(seq, error);
  };
  boost::asio::post(face.getIoContext(), [&] {
    a.publishAsync("/test", Buffer({1, 2, 3}), onComplete);
  });
  runIoUntil(face, [&] { return aThread.wait_for(0s) == std::future_status::ready; });
  const bool aIsBlocked = aThread.wait_for(0s) == std::future_status::ready;
  auto callB = std::async(std::launch::async, [&] { b.updateSeqNo(1); });
  const bool bFinished = bThread.wait_for(2s) == std::future_status::ready;

  bool heartbeat = false;
  boost::asio::post(face.getIoContext(), [&] { heartbeat = true; });
  face.getIoContext().restart();
  face.getIoContext().poll();
  const bool aStillBlocked = completed.empty();
  a.publishAsync("/fail", Buffer({4}), onComplete);
  const auto outstanding = a.getPublicationPreparationStats().outstanding;
  release.set_value();
  callB.get();
  runIoUntil(face, [&] {
    return completed.size() == 2 && aCoreReady.wait_for(0s) == std::future_status::ready;
  });

  BOOST_REQUIRE(aIsBlocked);
  BOOST_REQUIRE(bFinished);
  BOOST_CHECK(heartbeat);
  BOOST_CHECK(aStillBlocked);
  BOOST_CHECK_EQUAL(outstanding, 2);
  BOOST_REQUIRE_EQUAL(completed.size(), 2);
  BOOST_CHECK_EQUAL(completed[0].first, 1);
  BOOST_CHECK(!completed[0].second);
  BOOST_CHECK_EQUAL(completed[1].first, 0);
  BOOST_CHECK(completed[1].second);
  const auto stats = a.getPublicationPreparationStats();
  BOOST_CHECK_EQUAL(stats.failed, 1);
  BOOST_CHECK_EQUAL(stats.cancelled, 0);
  BOOST_CHECK_EQUAL(stats.outstanding, 0);
  BOOST_CHECK_EQUAL(a.getSVSync().getCore().getSeqNo(), 1);
  BOOST_REQUIRE(aCoreReady.wait_for(0s) == std::future_status::ready);
  const auto idA = aThread.get();
  const auto idB = bThread.get();
  BOOST_CHECK(idA == aCoreId);
  BOOST_CHECK(idA == aMappingId);
  BOOST_CHECK(idA != idB);
  BOOST_CHECK(idA != std::this_thread::get_id());
  BOOST_CHECK(idB != std::this_thread::get_id());
}

BOOST_AUTO_TEST_CASE(IncomingBacklogLeavesPublicationCapacity)
{
  boost::asio::io_context io;
  ndn::svs::detail::Worker worker(io);
  std::vector<ndn::svs::detail::Worker::Ticket> incoming;
  for (size_t i = 0; i < 56; ++i) {
    auto ticket = worker.reserveIncoming();
    BOOST_REQUIRE(ticket);
    incoming.push_back(std::move(ticket));
  }
  BOOST_CHECK(!worker.reserveIncoming());

  auto synchronousPublication = worker.require();
  std::vector<ndn::svs::detail::Worker::Ticket> publications;
  for (size_t i = 0; i < 7; ++i) {
    auto ticket = worker.reservePublication(256);
    BOOST_REQUIRE(ticket);
    publications.push_back(std::move(ticket));
  }
  BOOST_CHECK(!worker.reservePublication(256));
  ndn::svs::detail::Worker::ReservationStatus status;
  BOOST_CHECK(!worker.reservePublication(256, &status));
  BOOST_CHECK(status == ndn::svs::detail::Worker::ReservationStatus::OPERATION_LIMIT);
  BOOST_CHECK_THROW(worker.require(), std::runtime_error);

  publications.clear();
  synchronousPublication.reset();
  incoming.pop_back();
  BOOST_CHECK(worker.reserveIncoming());
}

BOOST_AUTO_TEST_CASE(AsyncPublicationBacklogLeavesReceiveCapacity)
{
  boost::asio::io_context io;
  ndn::svs::detail::Worker worker(io);
  std::vector<ndn::svs::detail::Worker::Ticket> publications;
  for (size_t i = 0; i < 32; ++i) {
    auto ticket = worker.reservePublication(256);
    BOOST_REQUIRE(ticket);
    publications.push_back(std::move(ticket));
  }
  BOOST_CHECK(!worker.reservePublication(256));
  ndn::svs::detail::Worker::ReservationStatus status;
  BOOST_CHECK(!worker.reservePublication(256, &status));
  BOOST_CHECK(status == ndn::svs::detail::Worker::ReservationStatus::PUBLICATION_LIMIT);

  auto sync = worker.reserve();
  auto fetch = worker.reserve();
  BOOST_CHECK(sync);
  BOOST_CHECK(fetch);

  publications.pop_back();
  BOOST_CHECK(worker.reservePublication(256));

  DummyClientFace face(io);
  SVSPubSub publisher("/capacity", "/node", face, [] (const auto&) {});
  Buffer metadataValue(8 * 1024 * 1024 + 1024);
  std::fill(metadataValue.begin(), metadataValue.end(), 0);
  auto metadata = makeBinaryBlock(ndn::tlv::Content, metadataValue);
  BOOST_CHECK_EXCEPTION(publisher.publishAsync("/item", Buffer{1}, [] (auto, auto) {},
                                               SVSPubSub::EMPTY_NAME, SVSPubSub::FRESH_FOREVER,
                                               {std::move(metadata)}),
                        std::runtime_error, [] (const std::runtime_error& error) {
                          return dynamic_cast<const PublicationCapacityError*>(&error) == nullptr;
                        });
}

BOOST_AUTO_TEST_CASE(PublicationCapacityStatusesDistinguishCauses)
{
  using Status = ndn::svs::detail::Worker::ReservationStatus;
  boost::asio::io_context io;
  ndn::svs::detail::Worker worker(io);

  Status status = Status::CLOSED;
  BOOST_CHECK(!worker.reservePublication(8 * 1024 * 1024 + 1, &status));
  BOOST_CHECK(status == Status::OVERSIZED);

  auto large = worker.reservePublication(8 * 1024 * 1024 - 1, &status);
  BOOST_REQUIRE(large);
  BOOST_CHECK(status == Status::SUCCESS);
  BOOST_CHECK(!worker.reservePublication(2, &status));
  BOOST_CHECK(status == Status::BYTE_LIMIT);
  large.reset();

  worker.close();
  BOOST_CHECK(!worker.reservePublication(1, &status));
  BOOST_CHECK(status == Status::CLOSED);
  BOOST_CHECK_THROW(worker.require(), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(PublicationCountSaturationThrowsCapacityError)
{
  DummyClientFace face;
  std::promise<void> signingStarted;
  std::promise<void> releaseSigning;
  auto signing = signingStarted.get_future();
  const auto release = releaseSigning.get_future().share();
  bool started = false;
  auto security = SecurityOptions::DEFAULT;
  security.pubSigner = std::make_shared<ObservedSigner>(security.pubSigner,
    [&] (const Data&) {
      if (!started) {
        started = true;
        signingStarted.set_value();
      }
      release.wait_for(2s);
    });
  SVSPubSub source("/publication-count", "/writer", face, [] (const auto&) {}, {}, security);

  source.publishAsync("/app/item", Buffer{1}, [] (SeqNo, std::exception_ptr) {});
  BOOST_REQUIRE(signing.wait_for(2s) == std::future_status::ready);
  for (size_t i = 1; i < 32; ++i) {
    source.publishAsync(Name("/app/item").appendSequenceNumber(i), Buffer{1},
                        [] (SeqNo, std::exception_ptr) {});
  }
  BOOST_CHECK_THROW(
    source.publishAsync("/app/overflow", Buffer{1}, [] (SeqNo, std::exception_ptr) {}),
    PublicationCapacityError);
  releaseSigning.set_value();
}

BOOST_AUTO_TEST_CASE(ReservedPublicationSequenceSurvivesMixedCallers)
{
  DummyClientFace face;
  auto security = SecurityOptions::DEFAULT;
  std::promise<void> releaseFirst;
  std::promise<void> releaseFailure;
  const auto firstGate = releaseFirst.get_future().share();
  const auto failureGate = releaseFailure.get_future().share();
  security.pubSigner = std::make_shared<ObservedSigner>(security.pubSigner,
    [&] (const Data& data) {
      if (data.getName() == Name("/held"))
        firstGate.wait_for(2s);
      else if (data.getName() == Name("/fail")) {
        failureGate.wait_for(2s);
        throw std::runtime_error("reservation signing failed");
      }
    });
  SVSPubSub source("/reservations", "/a", face, [] (const auto&) {}, {}, security);
  const Buffer bytes{1};
  auto first = std::async(std::launch::async, [&] { return source.publishAsync("/held", bytes); });
  const auto firstReady = first.wait_for(500ms);
  if (firstReady != std::future_status::ready)
    releaseFirst.set_value();
  BOOST_REQUIRE(firstReady == std::future_status::ready);
  BOOST_CHECK_EQUAL(first.get(), 1);
  BOOST_CHECK_EQUAL(source.getSVSync().getCore().getSeqNo(), 0);

  SeqNo completed = 0;
  source.publishAsync("/callback", Buffer{2}, [&] (SeqNo seq, auto error) {
    BOOST_CHECK(!error);
    completed = seq;
  });
  BOOST_CHECK_EQUAL(source.publishAsync("/next", bytes), 3);
  auto sync = std::async(std::launch::async, [&] { return source.publish("/sync", bytes); });
  releaseFirst.set_value();
  BOOST_CHECK_EQUAL(sync.get(), 4);
  runIoUntil(face, [&] { return completed != 0; });
  BOOST_CHECK_EQUAL(completed, 2);
  BOOST_REQUIRE_EQUAL(source.getSVSync().getCore().getSeqNo(), 4);

  BOOST_CHECK_EQUAL(source.publishAsync("/fail", bytes), 5);
  bool canceled = false;
  source.publishAsync("/queued", Buffer{3}, [&] (SeqNo seq, auto error) {
    BOOST_CHECK_EQUAL(seq, 0);
    canceled = error != nullptr;
  });
  releaseFailure.set_value();
  runIoUntil(face, [&] { return canceled; });
  BOOST_REQUIRE(canceled);
  BOOST_CHECK_EQUAL(source.getSVSync().getCore().getSeqNo(), 4);
  BOOST_CHECK_THROW(source.publishAsync("/cannot-reuse", bytes), std::runtime_error);
  BOOST_CHECK_THROW(source.publish("/also-stopped", bytes), std::runtime_error);
  BOOST_CHECK_EQUAL(source.publish("/other", bytes, "/alias"), 1);
  const auto stats = source.getPublicationPreparationStats();
  BOOST_CHECK_EQUAL(stats.failed, 1);
  BOOST_CHECK_EQUAL(stats.cancelled, 1);
  BOOST_CHECK_EQUAL(stats.outstanding, 0);

  bool completedAfterClose = false;
  {
    SVSPubSub closing("/closing", "/b", face, [] (const auto&) {});
    BOOST_CHECK_EQUAL(closing.publishAsync("/reserved", bytes), 1);
    closing.publishAsync("/callback", Buffer{2},
      [&] (SeqNo, auto) { completedAfterClose = true; });
  }
  face.getIoContext().restart();
  face.getIoContext().run_for(20ms);
  BOOST_CHECK(!completedAfterClose);
}

BOOST_AUTO_TEST_CASE(GuardedCallbackPublicationDoesNotConsumeSequence)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  producer.linkTo(consumer);

  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  SVSPubSub source("/guarded", "/writer", producer, [] (const auto&) {}, options);
  SVSPubSub target("/guarded", "/reader", consumer, [] (const auto&) {}, options);

  std::vector<Name> delivered;
  target.subscribe("/app", [&] (const auto& item) { delivered.push_back(item.name); });

  std::vector<std::pair<SeqNo, std::exception_ptr>> completed;
  source.publishAsync("/app/rejected", Buffer{1}, [&] (SeqNo seq, std::exception_ptr error) {
    completed.emplace_back(seq, error);
  }, Name(), 1_s, {}, [] { return false; });
  source.publishAsync("/app/committed", Buffer{2}, [&] (SeqNo seq, std::exception_ptr error) {
    completed.emplace_back(seq, error);
  }, Name(), 1_s, {}, [] { return true; });

  runIoUntil(consumer, [&] { return completed.size() == 2 && delivered.size() == 1; });
  BOOST_REQUIRE_EQUAL(completed.size(), 2);
  BOOST_CHECK_EQUAL(completed[0].first, 0);
  BOOST_CHECK(completed[0].second);
  BOOST_CHECK_EQUAL(completed[1].first, 1);
  BOOST_CHECK(!completed[1].second);
  BOOST_REQUIRE_EQUAL(delivered.size(), 1);
  BOOST_CHECK_EQUAL(delivered.front(), Name("/app/committed"));
  BOOST_CHECK_EQUAL(source.getSVSync().getCore().getSeqNo("/writer"), 1);
  const auto stats = source.getPublicationPreparationStats();
  BOOST_CHECK_EQUAL(stats.failed, 1);
  BOOST_CHECK_EQUAL(stats.outstanding, 0);
}

BOOST_AUTO_TEST_CASE(PublicationSyncBatchAnnouncesLatestSequence)
{
  boost::asio::io_context io;
  DummyClientFace::Options options;
  options.enableRegistrationReply = true;
  DummyClientFace face(io, options);
  SVSyncCore core(face, "/batch", [] (const auto&) {}, SecurityOptions::DEFAULT, "/node", 100);
  runIoUntil(face, [&] { return !face.sentInterests.empty(); });
  BOOST_REQUIRE(!face.sentInterests.empty());

  face.sentInterests.clear();
  core.setSyncInterestBatching(true, time::milliseconds(75));
  core.updateSeqNo(1);
  core.updateSeqNo(2);
  core.updateSeqNo(3);
  BOOST_CHECK_EQUAL(core.getSeqNo(), 3);
  io.restart();
  io.poll();
  BOOST_CHECK(face.sentInterests.empty());

  runIoUntil(face, [&] { return !face.sentInterests.empty(); });
  BOOST_REQUIRE_EQUAL(face.sentInterests.size(), 1);
  auto params = face.sentInterests.front().getApplicationParameters();
  params.parse();
  const Data data(params.get(ndn::tlv::Data));
  auto content = data.getContent();
  content.parse();
  const VersionVector announced(content.get(ndn::svs::tlv::StateVector));
  BOOST_CHECK_EQUAL(announced.get("/node", 100), 3);
}

BOOST_AUTO_TEST_CASE(TransportFaceUsesApplicationCallbackLoop)
{
  boost::asio::io_context networkIo;
  boost::asio::io_context applicationIo;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(networkIo, faceOptions), consumer(networkIo, faceOptions);
  producer.linkTo(consumer);
  const Name group("/split-face");
  const Name publisher("/writer");
  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  options.useMappingPiggyback = true;
  auto source = std::make_unique<SVSPubSub>(group, publisher, producer, [] (const auto&) {},
                                          options, SecurityOptions::DEFAULT, applicationIo);
  options.bootstrapTime = 200;
  SVSPubSub target(group, "/reader", consumer, [] (const auto&) {},
                   options, SecurityOptions::DEFAULT, applicationIo);

  const Name name("/app/data");
  size_t completed = 0;
  size_t delivered = 0;
  target.subscribe("/app", [&] (const auto& item) {
    BOOST_CHECK(applicationIo.get_executor().running_in_this_thread());
    BOOST_CHECK_EQUAL(item.name, name);
    BOOST_CHECK_EQUAL(item.seqNo, 1);
    ++delivered;
  });
  source->publishAsync(name, Buffer{42}, [&] (SeqNo seq, std::exception_ptr error) {
    BOOST_CHECK(applicationIo.get_executor().running_in_this_thread());
    BOOST_CHECK_EQUAL(seq, 1);
    BOOST_CHECK(!error);
    ++completed;
  });
  runIoUntil(consumer, [&] { return !producer.sentData.empty(); });
  BOOST_REQUIRE(!producer.sentData.empty());
  BOOST_CHECK_EQUAL(completed, 0);
  BOOST_CHECK_EQUAL(delivered, 0);

  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while ((completed != 1 || delivered != 1) && std::chrono::steady_clock::now() < deadline) {
    networkIo.restart();
    networkIo.run_for(10ms);
    applicationIo.restart();
    applicationIo.poll();
  }
  BOOST_REQUIRE_EQUAL(completed, 1);
  BOOST_REQUIRE_EQUAL(delivered, 1);

  source->publishAsync("/cancel", Buffer{43}, [&] (SeqNo, std::exception_ptr) {
    BOOST_FAIL("publication callback executed after its owner was closed");
  });
  runIoUntil(producer, [&] { return source->getSVSync().getCore().getSeqNo(publisher) == 2; });
  BOOST_REQUIRE_EQUAL(source->getSVSync().getCore().getSeqNo(publisher), 2);
  source.reset();
  applicationIo.restart();
  applicationIo.poll();
}

BOOST_AUTO_TEST_CASE(UnsolicitedPublicationDataRespectsSuppression)
{
  const Name group("/unsolicited");
  const Name producer("/writer");
  const auto syncName = SyncProtocolCodec::makeSyncName(group, SvsProtocolVersion::V3);
  for (bool suppress : {false, true}) {
    boost::asio::io_context io;
    DummyClientFace::Options faceOptions;
    faceOptions.enableRegistrationReply = true;
    DummyClientFace face(io, faceOptions);
    SVSPubSubOptions options;
    options.bootstrapTime = 100;
    options.useMappingPiggyback = true;
    BOOST_REQUIRE(!options.suppressUnsolicitedData);
    options.suppressUnsolicitedData = suppress;
    SVSPubSub source(group, producer, face, [] (const auto&) {}, options);
    const auto name = source.getSVSync().getDataName(producer, 100, 1);
    BOOST_REQUIRE_EQUAL(source.publish("/app/data", Buffer{42}), 1);
    const auto announced = [&] {
      for (const auto& interest : face.sentInterests) {
        if (syncName.isPrefixOf(interest.getName())) {
          const auto envelope = SyncProtocolCodec::decode(interest, group, SvsProtocolVersion::V3);
          if (envelope.stateVector.get(producer, 100) == 1)
            return true;
        }
      }
      return false;
    };
    runIoUntil(face, announced);
    BOOST_REQUIRE(announced());
    io.restart();
    io.poll();
    if (!suppress) {
      BOOST_REQUIRE_EQUAL(face.sentData.size(), 1);
      BOOST_CHECK_EQUAL(face.sentData.front().getName(), name);
      continue;
    }
    BOOST_REQUIRE(face.sentData.empty());
    const auto stored = source.getSVSync().getDataStore().find(Interest(name));
    BOOST_REQUIRE(stored);
    for (size_t count = 1; count <= 2; ++count) {
      face.receive(Interest(name));
      runIoUntil(face, [&] { return face.sentData.size() == count; });
      BOOST_REQUIRE_EQUAL(face.sentData.size(), count);
      BOOST_CHECK(face.sentData.back().wireEncode() == stored->wireEncode());
    }
  }
}

BOOST_AUTO_TEST_CASE(CommittedPublicationsReleaseCreditBeforeApplicationCallback)
{
  boost::asio::io_context networkIo;
  DummyClientFace::Options options;
  options.enableRegistrationReply = true;
  DummyClientFace face(networkIo, options);
  const Name producer("/credit-writer");
  SVSPubSub source("/publication-credit", producer, face, [] (const auto&) {});
  auto& core = source.getSVSync().getCore();
  runIoUntil(face, [&] { return !face.sentInterests.empty(); });
  BOOST_REQUIRE(!face.sentInterests.empty());

  std::vector<SeqNo> callbacks;
  SeqNo admitted = 0;
  for (SeqNo seq = 1; seq <= 65; ++seq) {
    const auto name = Name("/app/credit").appendSequenceNumber(seq);
    try {
      source.publishAsync(name, Buffer{42},
        [&] (SeqNo committed, std::exception_ptr failure) {
          BOOST_CHECK(!failure);
          callbacks.push_back(committed);
        });
    }
    catch (const PublicationCapacityError& error) {
      BOOST_CHECK_MESSAGE(admitted >= 40, error.what());
      BOOST_CHECK_EQUAL(error.what(), "SVS worker is closed or its publication limit was reached");
      break;
    }
    catch (const std::runtime_error& error) {
      BOOST_FAIL("unexpected runtime_error: " << error.what());
      break;
    }
    // A synchronous Worker command follows the publication in its queue.
    core.setSyncInterestBatching(false);
    BOOST_REQUIRE_EQUAL(core.getSeqNo(producer), seq);
    admitted = seq;
  }
  BOOST_REQUIRE_GE(admitted, 40);
  BOOST_REQUIRE_LE(admitted, 64);
  BOOST_CHECK(callbacks.empty());

  networkIo.restart();
  networkIo.poll();
  BOOST_REQUIRE_EQUAL(callbacks.size(), admitted);
  for (SeqNo seq = 1; seq <= admitted; ++seq)
    BOOST_CHECK_EQUAL(callbacks[seq - 1], seq);
}

BOOST_AUTO_TEST_CASE(PublicationNameIncludesSessionAndTypedSequence)
{
  DummyClientFace face;
  SVSync sync(
    "/group",
    "/node",
    face,
    [] (const auto&) {},
    SecurityOptions::DEFAULT,
    SVSync::DEFAULT_DATASTORE,
    1700000000);

  const auto name = sync.getDataName("/node", 1700000000, 7);
  BOOST_REQUIRE_EQUAL(name.size(), 4);
  BOOST_CHECK_EQUAL(name.getPrefix(2), "/node/group");
  BOOST_CHECK(name.at(2).isTimestamp());
  BOOST_CHECK_EQUAL(name.at(2).toNumber(), 1700000000ULL);
  BOOST_CHECK(name.at(3).isSequenceNumber());
  BOOST_CHECK_EQUAL(name.at(3).toSequenceNumber(), 7);
  BOOST_CHECK(name != sync.getDataName("/node", 1700000001, 7));
}

BOOST_AUTO_TEST_CASE(DefaultBaseValidatorRejectsInterests)
{
  BaseValidator validator;
  bool accepted = false;
  bool rejected = false;
  validator.validate(Interest(Name("/untrusted")),
                     [&] (const Interest&) { accepted = true; },
                     [&] (const Interest&, const security::ValidationError&) { rejected = true; });
  BOOST_CHECK(!accepted);
  BOOST_CHECK(rejected);
}

BOOST_AUTO_TEST_CASE(MappingDataUsesV3WireFormat)
{
  MappingList list("/node");
  list.pairs.push_back({7, {"/app/data", {}}});

  auto encoded = list.encode();
  encoded.parse();
  BOOST_REQUIRE_EQUAL(encoded.type(), ndn::svs::tlv::MappingData);
  BOOST_REQUIRE_EQUAL(encoded.elements_size(), 2);
  auto entry = encoded.elements().at(1);
  entry.parse();
  BOOST_REQUIRE_EQUAL(entry.type(), ndn::svs::tlv::MappingEntry);
  BOOST_REQUIRE_EQUAL(entry.elements_size(), 2);
  BOOST_CHECK_EQUAL(entry.elements().at(0).type(), ndn::svs::tlv::MappingSeqNo);
  BOOST_CHECK_EQUAL(ndn::encoding::readNonNegativeInteger(entry.elements().at(0)), 7);
  BOOST_CHECK_EQUAL(entry.elements().at(1).type(), ndn::tlv::Name);

  MappingList decoded(encoded);
  BOOST_REQUIRE_EQUAL(decoded.pairs.size(), 1);
  BOOST_CHECK_EQUAL(decoded.pairs.front().first, 7);
  BOOST_CHECK_EQUAL(decoded.pairs.front().second.first, "/app/data");
}

BOOST_AUTO_TEST_CASE(MappingDataUsesV2WireFormat)
{
  MappingList list("/node", ndn::svs::SvsProtocolVersion::V2);
  list.pairs.push_back({7, {"/app/data", {}}});

  auto encoded = list.encode();
  encoded.parse();
  BOOST_REQUIRE_EQUAL(encoded.type(), ndn::svs::tlv::MappingData);
  BOOST_REQUIRE_EQUAL(encoded.elements_size(), 2);
  auto entry = encoded.elements().at(1);
  entry.parse();
  BOOST_REQUIRE_EQUAL(entry.type(), ndn::svs::tlv::MappingEntry);
  BOOST_REQUIRE_EQUAL(entry.elements_size(), 2);
  // Legacy V2 uses TLV 204 for the sequence number, not the V3 SeqNo type 214.
  BOOST_CHECK_EQUAL(entry.elements().at(0).type(), ndn::svs::tlv::SeqNoV2);
  BOOST_CHECK_EQUAL(ndn::encoding::readNonNegativeInteger(entry.elements().at(0)), 7);
  BOOST_CHECK_EQUAL(entry.elements().at(1).type(), ndn::tlv::Name);

  MappingList decoded(encoded, ndn::svs::SvsProtocolVersion::V2);
  BOOST_REQUIRE_EQUAL(decoded.pairs.size(), 1);
  BOOST_CHECK_EQUAL(decoded.pairs.front().first, 7);
  BOOST_CHECK_EQUAL(decoded.pairs.front().second.first, "/app/data");
}

BOOST_AUTO_TEST_CASE(FailedMappingReplacementKeepsSignedReply)
{
  DummyClientFace face;
  size_t signatures = 0;
  auto options = SecurityOptions::DEFAULT;
  options.mappingSigner = std::make_shared<ObservedSigner>(
    options.dataSigner, [&] (const Data&) { ++signatures; });
  MappingProvider mappings("/group", "/node", face, options);
  const MappingEntryPair original{"/app/data", {}};
  mappings.insertMapping("/node", 42, 1, original);
  const auto padding = name::Component(std::string(MAX_NDN_PACKET_SIZE, 'x'));
  const MappingEntryPair oversized{"/other", {padding}};
  BOOST_CHECK_THROW(mappings.insertMapping("/node", 42, 1, oversized), std::length_error);
  BOOST_CHECK(mappings.getMapping("/node", 42, 1) == original);
  mappings.insertMapping("/node", 42, 1, original);
  BOOST_CHECK_EQUAL(signatures, 2);
}

BOOST_AUTO_TEST_CASE(MappingBudgetPreservesNamedPublicationRetrieval)
{
  class Verifier : public BaseValidator
  {
  public:
    Verifier(security::pib::Key key, Name reject)
      : m_key(std::move(key)), m_reject(std::move(reject))
    {
    }

    Name hold;
    std::function<void()> resume;
    std::optional<Data> substitute;

    void
    validate(const Data& data, const security::DataValidationSuccessCallback& success,
             const security::DataValidationFailureCallback& failure) override
    {
      if (!m_reject.empty() && data.getName() == m_reject) {
        m_reject.clear();
        ++m_rejectionCount;
        failure(data, security::ValidationError::INVALID_SIGNATURE);
      }
      else if (security::verifySignature(data, m_key)) {
        if (substitute && substitute->getName() == data.getName()) {
          success(*substitute);
          substitute.reset();
        }
        else if (!hold.empty() && data.getName() == hold)
          resume = [success, data] { success(data); };
        else
          success(data);
      }
      else {
        failure(data, security::ValidationError::INVALID_SIGNATURE);
      }
    }

    size_t
    getRejectionCount() const
    {
      return m_rejectionCount;
    }

  private:
    security::pib::Key m_key;
    Name m_reject;
    size_t m_rejectionCount = 0;
  };
  constexpr size_t maxInlinePublicationBytes = 3072;
  constexpr size_t preferredInlinePublicationBytes = 1600;
  enum class Case {
    SmallBudget, Inline, InlineRejected, InnerInlineRejected, Parallel, OuterRejected,
    InnerRejected, Substituted, Large, Partial, Mixed
  };
  for (const auto scenario : {Case::SmallBudget, Case::Inline, Case::InlineRejected,
                             Case::InnerInlineRejected, Case::Parallel, Case::OuterRejected,
                             Case::InnerRejected, Case::Substituted, Case::Large,
                             Case::Partial, Case::Mixed}) {
    const bool parallel = scenario == Case::Parallel || scenario == Case::OuterRejected ||
                          scenario == Case::InnerRejected || scenario == Case::Substituted;
    const bool rejectOuter = scenario == Case::InlineRejected || scenario == Case::OuterRejected;
    const bool rejectInner = scenario == Case::InnerInlineRejected ||
                             scenario == Case::InnerRejected;
    const bool acceptInline = scenario == Case::Inline || scenario == Case::Parallel;
    const bool partial = scenario == Case::Partial;
    const bool mixed = scenario == Case::Mixed;
    const size_t budget = scenario == Case::SmallBudget ? 1
                        : (partial ? 1400 : (mixed ? maxInlinePublicationBytes : 4096));
    const SeqNo publications = partial ? 4 : (mixed ? 3 : 1);
    const auto makePayload = [&] (SeqNo seq) {
      size_t size = 1;
      if (scenario == Case::Large)
        size = 3200;
      else if (acceptInline || rejectOuter)
        size = 2048;
      else if (partial)
        size = 650;
      else if (mixed)
        size = seq == 1 ? 1800 : 400;
      Buffer payload(size);
      std::fill(payload.begin(), payload.end(), 42);
      return payload;
    };
    std::vector<Buffer> payloads;
    for (SeqNo seq = 1; seq <= publications; ++seq)
      payloads.push_back(makePayload(seq));
    boost::asio::io_context io;
    DummyClientFace::Options faceOptions;
    faceOptions.enableRegistrationReply = true;
    DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
    producer.linkTo(consumer);
    const Name group("/mapping-budget");
    const Name publisher("/writer");
    SVSPubSubOptions options;
    options.bootstrapTime = 100;
    options.useMappingPiggyback = true;
    options.suppressUnsolicitedData = parallel;
    options.maxApplicationParametersSize = budget;
    KeyChain keys("pib-memory:", "tpm-memory:");
    const auto signer = keys.createIdentity("/mapping-budget/signer");
    SecurityOptions security(keys);
    security.dataSigner->signingInfo = security::signingByIdentity(signer);
    security.pubSigner->signingInfo = security::signingByIdentity(signer);
    SVSPubSub source(group, publisher, producer, [] (const auto&) {}, options, security);
    if (partial || mixed) {
      source.getSVSync().getCore().setSyncInterestBatching(true, time::milliseconds(25));
    }
    const auto publicationName = source.getSVSync().getDataName(publisher, 100, 1);
    auto outerVerifier = std::make_shared<Verifier>(
      signer.getDefaultKey(), rejectOuter ? publicationName : Name());
    security.validator = outerVerifier;
    auto innerVerifier = std::make_shared<Verifier>(
      signer.getDefaultKey(), rejectInner ? Name("/app/item").appendSequenceNumber(1) : Name());
    if (parallel)
      options.parallelInlineValidation = true;
    if (scenario == Case::Substituted) {
      auto& other = innerVerifier->substitute.emplace(Name("/app/item").appendSequenceNumber(1));
      other.setContent("different signed payload");
      keys.sign(other, security::signingByIdentity(signer));
    }
    if (acceptInline) {
      outerVerifier->hold = publicationName;
      innerVerifier->hold = Name("/app/item").appendSequenceNumber(1);
    }
    security.encapsulatedDataValidator = innerVerifier;
    options.bootstrapTime = 200;
    SVSPubSub target(group, "/reader", consumer, [] (const auto&) {}, options, security);
    std::set<SeqNo> delivered;
    const auto appName = [] (SeqNo seq) {
      return Name("/app/item").appendSequenceNumber(seq);
    };
    target.subscribe("/app", [&] (const auto& item) {
      BOOST_REQUIRE_GE(item.seqNo, 1);
      BOOST_REQUIRE_LE(item.seqNo, publications);
      BOOST_CHECK(delivered.insert(item.seqNo).second);
      BOOST_CHECK_EQUAL(item.name, appName(item.seqNo));
      const auto& payload = payloads[item.seqNo - 1];
      BOOST_CHECK_EQUAL_COLLECTIONS(item.data.begin(), item.data.end(),
                                    payload.begin(), payload.end());
    });
    for (SeqNo seq = 1; seq <= publications; ++seq) {
      BOOST_REQUIRE_EQUAL(source.publish(appName(seq), payloads[seq - 1]), seq);
    }
    if (acceptInline) {
      runIoUntil(consumer, [&] {
        return outerVerifier->resume && (!parallel || innerVerifier->resume);
      });
      BOOST_REQUIRE(outerVerifier->resume);
      if (!parallel) {
        BOOST_CHECK(!innerVerifier->resume);
        outerVerifier->resume();
        runIoUntil(consumer, [&] { return innerVerifier->resume != nullptr; });
      }
      BOOST_REQUIRE(outerVerifier->resume && innerVerifier->resume);
      innerVerifier->resume();
      if (parallel) {
        innerVerifier->resume();
        consumer.getIoContext().restart();
        consumer.getIoContext().run_for(20ms);
        BOOST_CHECK(delivered.empty());
        outerVerifier->resume();
      }
    }
    runIoUntil(consumer, [&] { return delivered.size() == publications; });
    BOOST_CHECK_EQUAL(outerVerifier->getRejectionCount(), rejectOuter ? 1 : 0);
    BOOST_CHECK(!innerVerifier->substitute);
    BOOST_CHECK_EQUAL(innerVerifier->getRejectionCount(), rejectInner ? 1 : 0);
    BOOST_REQUIRE_EQUAL(delivered.size(), publications);
    if (mixed) {
      const auto outer = std::find_if(producer.sentData.begin(), producer.sentData.end(),
        [&] (const Data& data) { return data.getName() == publicationName; });
      BOOST_REQUIRE(outer != producer.sentData.end());
      BOOST_CHECK_GT(outer->wireEncode().size(), preferredInlinePublicationBytes);
      BOOST_CHECK_LE(outer->wireEncode().size(), maxInlinePublicationBytes);
    }

    std::set<SeqNo> namedFetches;
    for (SeqNo seq = 1; seq <= publications; ++seq) {
      BOOST_CHECK_EQUAL(delivered.count(seq), 1);
      const auto name = source.getSVSync().getDataName(publisher, 100, seq);
      if (std::any_of(consumer.sentInterests.begin(), consumer.sentInterests.end(),
                      [&] (const Interest& interest) { return interest.getName() == name; }))
        namedFetches.insert(seq);
    }
    if (partial) {
      BOOST_CHECK_GT(namedFetches.size(), 0);
      BOOST_CHECK_LT(namedFetches.size(), publications);
    }
    else if (mixed) {
      // The large first publication is not inlined; both smaller later publications are.
      BOOST_CHECK_EQUAL(namedFetches.size(), 1);
      BOOST_CHECK_EQUAL(namedFetches.count(1), 1);
      BOOST_CHECK_EQUAL(namedFetches.count(2), 0);
      BOOST_CHECK_EQUAL(namedFetches.count(3), 0);
    }
    else {
      BOOST_CHECK_EQUAL(namedFetches.size(), acceptInline ? 0 : 1);
    }

    size_t matchingAnnouncements = 0;
    size_t embeddedMappings = 0;
    size_t inlinePackets = 0;
    std::set<SeqNo> inlineSeqs;
    const auto syncName = SyncProtocolCodec::makeSyncName(group, SvsProtocolVersion::V3);
    for (const auto& interest : producer.sentInterests) {
      if (!syncName.isPrefixOf(interest.getName())) {
        continue;
      }
      const auto envelope = SyncProtocolCodec::decode(interest, group, SvsProtocolVersion::V3);
      if (envelope.stateVector.get(publisher, 100) != publications) {
        continue;
      }
      ++matchingAnnouncements;
      for (const auto& block : envelope.extensions) {
        BOOST_REQUIRE_EQUAL(block.type(), ndn::svs::tlv::MappingData);
        BOOST_CHECK_LE(block.size(), budget);
        ++embeddedMappings;
        const MappingList mappings(block);
        for (const auto& [seq, mapping] : mappings.pairs) {
          const auto count = std::count_if(mapping.second.begin(), mapping.second.end(),
            [](const Block& item) { return item.type() == ndn::svs::tlv::InlinePublication; });
          inlinePackets += count;
          if (count > 0) {
            inlineSeqs.insert(seq);
            if (mixed) {
              for (const auto& item : mapping.second) {
                if (item.type() == ndn::svs::tlv::InlinePublication)
                  BOOST_CHECK_LE(item.value_size(), preferredInlinePublicationBytes);
              }
            }
          }
        }
      }
    }
    BOOST_CHECK_GT(matchingAnnouncements, 0);
    BOOST_CHECK_EQUAL(embeddedMappings > 0, budget > 1);
    BOOST_CHECK_EQUAL(inlinePackets > 0,
                      parallel || acceptInline || rejectOuter || rejectInner || partial || mixed);
    if (mixed) {
      // Smaller publications are offered first despite the larger one preceding them.
      BOOST_CHECK_EQUAL(inlineSeqs.size(), 2);
      BOOST_CHECK_EQUAL(inlineSeqs.count(1), 0);
      BOOST_CHECK_EQUAL(inlineSeqs.count(2), 1);
      BOOST_CHECK_EQUAL(inlineSeqs.count(3), 1);
    }
  }
}

BOOST_AUTO_TEST_CASE(PendingSyncInterestPreservesInlinePublications)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions);
  const Name group("/pending-inline");
  const Name publisher("/writer");
  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  options.useMappingPiggyback = true;
  SVSPubSub source(group, publisher, producer, [] (const auto&) {}, options);
  auto& core = source.getSVSync().getCore();
  const auto syncName = SyncProtocolCodec::makeSyncName(group, SvsProtocolVersion::V3);
  const auto latestTransmitted = [&] {
    for (const auto& interest : producer.sentInterests) {
      if (!syncName.isPrefixOf(interest.getName()))
        continue;
      const auto envelope = SyncProtocolCodec::decode(interest, group, SvsProtocolVersion::V3);
      if (envelope.stateVector.get(publisher, 100) == 2)
        return true;
    }
    return false;
  };

  // Keep the Face stopped so the first signed piggyback Interest remains pending.
  BOOST_REQUIRE_EQUAL(source.publish("/app/item/1", Buffer{1}), 1);
  core.setSyncInterestBatching(false, 0_ms);
  BOOST_REQUIRE_EQUAL(source.publish("/app/item/2", Buffer{2}), 2);
  core.setSyncInterestBatching(false, 0_ms);

  runIoUntil(producer, latestTransmitted);
  BOOST_REQUIRE(latestTransmitted());

  std::set<SeqNo> inlineSeqs;
  bool latestAdvertised = false;
  for (const auto& interest : producer.sentInterests) {
    if (!syncName.isPrefixOf(interest.getName()))
      continue;
    const auto envelope = SyncProtocolCodec::decode(interest, group, SvsProtocolVersion::V3);
    if (envelope.stateVector.get(publisher, 100) == 2)
      latestAdvertised = true;
    for (const auto& block : envelope.extensions) {
      if (block.type() != ndn::svs::tlv::MappingData)
        continue;
      const MappingList mappings(block);
      for (const auto& [seq, mapping] : mappings.pairs) {
        for (const auto& item : mapping.second) {
          if (item.type() != ndn::svs::tlv::InlinePublication)
            continue;
          const Data outer(item.blockFromValue());
          BOOST_CHECK_EQUAL(outer.getName(),
                            source.getSVSync().getDataName(publisher, 100, seq));
          inlineSeqs.insert(seq);
        }
      }
    }
  }
  BOOST_CHECK_MESSAGE(latestAdvertised, "latest publication state was not advertised");
  BOOST_CHECK_EQUAL(inlineSeqs.count(1), 1);
  BOOST_CHECK_EQUAL(inlineSeqs.count(2), 1);
  BOOST_CHECK_EQUAL(inlineSeqs.size(), 2);
}

BOOST_AUTO_TEST_CASE(RemoteMappingFailureAndCancellation)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  const Name group("/mapping-test");
  const Name producerId("/producer");
  const Name failedQuery = Name(producerId).append(group)
    .append(name::Component::fromNumber(100, ndn::tlv::TimestampNameComponent))
    .append("MAPPING").appendSequenceNumber(1).appendSequenceNumber(1);
  const Name silentQuery = failedQuery.getPrefix(-2).appendSequenceNumber(2).appendSequenceNumber(2);
  const Name rejectedQuery = failedQuery.getPrefix(-2).appendSequenceNumber(5).appendSequenceNumber(5);
  size_t silentQueries = 0;
  producer.onSendInterest.connect([&] (const Interest& interest) {
    if (group.isPrefixOf(interest.getName())) {
      consumer.receive(interest);
    }
  });
  consumer.onSendInterest.connect([&] (const Interest& interest) {
    if (interest.getName() == failedQuery) {
      lp::Nack nack(interest);
      nack.setReason(lp::NackReason::NO_ROUTE);
      boost::asio::post(io, [&, nack] { consumer.receive(nack); });
    }
    else if (interest.getName() == silentQuery) {
      ++silentQueries;
    }
    else if (group.isPrefixOf(interest.getName()) ||
             producerId.isPrefixOf(interest.getName())) {
      producer.receive(interest);
    }
  });
  producer.onSendData.connect([&] (const Data& data) { consumer.receive(data); });

  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  SVSPubSub source(group, producerId, producer, [] (const auto&) {}, options);
  std::vector<Name> failures;
  std::vector<SeqNo> delivered;
  options.bootstrapTime = 200;
  options.onFetchError = [&] (const Name& name) { failures.push_back(name); };
  auto validator = std::make_shared<PublicationValidator>();
  validator->rejectName = rejectedQuery;
  auto security = SecurityOptions::DEFAULT;
  security.mappingValidator = validator;
  security.nRetriesOnValidationFail = -1;
  SVSPubSub target(group, "/reader", consumer, [] (const auto&) {}, options, security);
  auto onPublication = [&] (const auto& data) { delivered.push_back(data.seqNo); };
  auto handle = target.subscribe("/app", onPublication);

  BOOST_REQUIRE_EQUAL(source.publish("/app/item/1", Buffer{1}), 1);
  runIoUntil(consumer, [&] { return !failures.empty(); });
  BOOST_REQUIRE_EQUAL(failures.size(), 1);
  BOOST_CHECK_EQUAL(failures.front(), failedQuery);
  BOOST_CHECK(delivered.empty());

  BOOST_REQUIRE_EQUAL(source.publish("/app/item/2", Buffer{2}), 2);
  runIoUntil(consumer, [&] { return silentQueries != 0; });
  BOOST_REQUIRE_EQUAL(silentQueries, 1);

  BOOST_REQUIRE_EQUAL(source.publish("/app/item", Buffer{3}), 3);
  runIoUntil(consumer, [&] { return !delivered.empty(); });
  BOOST_REQUIRE_EQUAL(delivered.size(), 1);
  BOOST_CHECK_EQUAL(delivered.front(), 3);
  BOOST_CHECK_EQUAL(failures.size(), 1);

  target.unsubscribe(handle);

  target.subscribe("/app", onPublication);
  BOOST_REQUIRE_EQUAL(source.publish("/app/item", Buffer{4}), 4);
  runIoUntil(consumer, [&] { return delivered.size() == 2; });
  BOOST_REQUIRE_EQUAL(delivered.size(), 2);
  BOOST_CHECK_EQUAL(delivered.back(), 4);

  BOOST_REQUIRE_EQUAL(source.publish("/app/item", Buffer{5}), 5);
  runIoUntil(consumer, [&] { return failures.size() == 2; });
  BOOST_REQUIRE_EQUAL(failures.size(), 2);
  BOOST_CHECK_EQUAL(failures.back(), rejectedQuery);
  // Allow enough time for the retired query's original timeout and retry.
  io.restart();
  io.run_for(2100ms);
  BOOST_CHECK_EQUAL(silentQueries, 1);
}

BOOST_AUTO_TEST_CASE(ThreeNodesRecoverLostSyncUpdateAndRebootstrap)
{
  boost::asio::io_context io;
  DummyClientFace::Options options;
  options.enableRegistrationReply = true;
  std::array<std::unique_ptr<DummyClientFace>, 3> faces;
  std::array<std::unique_ptr<SVSyncCore>, 3> cores;
  const std::array<Name, 3> names{{Name("/a"), Name("/b"), Name("/c")}};
  bool drop = false;
  for (size_t i = 0; i < faces.size(); ++i)
    faces[i] = std::make_unique<DummyClientFace>(io, options);
  for (size_t i = 0; i < faces.size(); ++i) {
    faces[i]->onSendInterest.connect([&, i] (const Interest& interest) {
      if (!Name("/group/v=3").isPrefixOf(interest.getName()))
        return;
      for (size_t j = 0; j < faces.size(); ++j) {
        if (j != i && !(drop && i == 0 && j == 2))
          faces[j]->receive(interest);
      }
    });
    cores[i] = std::make_unique<SVSyncCore>(
      *faces[i], "/group", [] (const auto&) {}, SecurityOptions::DEFAULT, names[i], 100);
    for (size_t j = 0; j < names.size(); ++j)
      cores[i]->getState().set(names[j], 100, 10 + j);
    cores[i]->retxSyncInterest(false);
  }
  io.run_for(std::chrono::milliseconds(80));
  io.restart();
  drop = true;
  cores[0]->updateSeqNo(11);
  runIoUntil(*faces[1], [&] { return cores[1]->getStateSnapshot().get("/a", 100) == 11; });
  BOOST_CHECK_EQUAL(cores[1]->getStateSnapshot().get("/a", 100), 11);
  BOOST_CHECK_EQUAL(cores[2]->getStateSnapshot().get("/a", 100), 10);
  cores[0]->retxSyncInterest(false, 50);
  drop = false;
  runIoUntil(*faces[2], [&] { return cores[2]->getStateSnapshot().get("/a", 100) == 11; });
  BOOST_CHECK_EQUAL(cores[2]->getStateSnapshot().get("/a", 100), 11);
  cores[0].reset();
  cores[0] = std::make_unique<SVSyncCore>(
    *faces[0], "/group", [] (const auto&) {}, SecurityOptions::DEFAULT, "/a", 101);
  cores[1]->retxSyncInterest(false, 50);
  cores[2]->retxSyncInterest(false, 50);
  cores[0]->updateSeqNo(1);
  runIoUntil(*faces[0], [&] {
    return std::all_of(cores.begin(), cores.end(), [] (const auto& core) {
      return core->getStateSnapshot().get("/a", 100) == 11 && core->getStateSnapshot().get("/a", 101) == 1;
    });
  });
  for (const auto& core : cores) {
    BOOST_CHECK_EQUAL(core->getStateSnapshot().get("/a", 100), 11);
    BOOST_CHECK_EQUAL(core->getStateSnapshot().get("/a", 101), 1);
  }
  for (const auto& face : faces)
    BOOST_CHECK(std::none_of(face->sentData.begin(), face->sentData.end(), [] (const Data& data) {
      return Name("/group").isPrefixOf(data.getName());
    }));
}

BOOST_AUTO_TEST_CASE(SegmentsAreValidatedAndDeliveredOnce)
{
  for (int mode : {0, 1, 2, 3, 4, 5}) {
    const bool reject = mode == 1 || mode == 2 || mode == 5;
    boost::asio::io_context io;
    DummyClientFace::Options faceOptions;
    faceOptions.enableRegistrationReply = true;
    DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
    producer.linkTo(consumer);
    SVSPubSubOptions options;
    options.bootstrapTime = 100;
    SVSPubSub source("/group", "/node", producer, [] (const auto&) {}, options);
    auto outer = std::make_shared<PublicationValidator>();
    auto inner = std::make_shared<PublicationValidator>();
    outer->rejectLast = mode == 1;
    inner->rejectLast = mode == 2 || mode == 5;
    inner->rejectLastOnce = mode == 4;
    inner->defer = mode == 3;
    SecurityOptions security = SecurityOptions::DEFAULT;
    security.validator = outer;
    security.encapsulatedDataValidator = inner;
    security.nRetriesOnValidationFail = mode >= 4 ? 1 : 0;
    security.millisBeforeRetryOnValidationFail = 10;
    options.bootstrapTime = 200;
    size_t errors = 0;
    options.onFetchError = [&] (const Name& name) {
      BOOST_CHECK_EQUAL(name, source.getSVSync().getDataName("/alias", 100, 1));
      ++errors;
    };
    SVSPubSub target("/group", "/reader", consumer, [] (const auto&) {}, options, security);
    std::vector<uint8_t> payload(SVSPubSub::MAX_DATA_SIZE * 2, 42);
    size_t blobs = 0;
    std::map<uint64_t, size_t> segments;
    std::map<uint64_t, size_t> secondSubscriber;
    Block firstWire, blobEvidence;
    target.subscribeToProducer("/alias", [&] (const auto& data) {
      BOOST_REQUIRE(data.packet);
      BOOST_CHECK_EQUAL(data.packet->getName(), Name(data.name).appendVersion(0).appendSegment(0));
      blobEvidence = data.packet->wireEncode();
      BOOST_CHECK_EQUAL_COLLECTIONS(
        data.data.begin(), data.data.end(), payload.begin(), payload.end());
      ++blobs;
    });
    target.subscribeToProducer(
      "/alias",
      [&] (const auto& data) {
        BOOST_REQUIRE(data.packet);
        BOOST_CHECK_EQUAL(data.packet->getFinalBlock()->toSegment(), 1);
        if (data.packet->getName()[-1].toSegment() == 0)
          firstWire = data.packet->wireEncode();
        ++segments[data.packet->getName()[-1].toSegment()];
      },
      false,
      true);
    target.subscribeToProducer(
      "/alias",
      [&] (const auto& data) { ++secondSubscriber[data.packet->getName()[-1].toSegment()]; },
      false,
      true);
    io.run_for(std::chrono::milliseconds(150));
    io.restart();
    source.publish("/app/segmented", payload, "/alias", 0_ms);
    io.run_for(std::chrono::milliseconds(600));
    if (mode == 3) {
      BOOST_CHECK_EQUAL(blobs, 0);
      for (int step = 0; step < 3; ++step) {
        auto pending = std::move(inner->pending);
        inner->pending.clear();
        for (auto it = pending.rbegin(); it != pending.rend(); ++it)
          (*it)();
        io.restart();
        io.run_for(std::chrono::milliseconds(100));
      }
    }
    BOOST_CHECK_EQUAL(blobs, reject ? 0 : 1);
    if (!reject)
      BOOST_CHECK(blobEvidence == firstWire);
    BOOST_CHECK_EQUAL(errors, mode == 5 ? 2 : (reject || mode == 4 ? 1 : 0));
    BOOST_CHECK_EQUAL(segments.size(), reject ? 1 : 2);
    BOOST_CHECK(segments == secondSubscriber);
    for (const auto& [segment, count] : segments)
      BOOST_CHECK_EQUAL(count, 1);
    BOOST_CHECK_GE(outer->validated, 2);
    BOOST_CHECK_EQUAL(inner->validated, mode == 1 ? 1 : mode >= 4 ? 4 : 2);
  }
}

BOOST_AUTO_TEST_CASE(SubscribeWhilePublicationIsValidating)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  producer.linkTo(consumer);
  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  SVSPubSub source("/group", "/node", producer, UpdateCallback{}, options);
  options.bootstrapTime = 200;
  auto security = SecurityOptions::DEFAULT;
  auto validator = std::make_shared<PublicationValidator>();
  validator->defer = true;
  security.encapsulatedDataValidator = validator;
  SVSPubSub target("/group", "/reader", consumer, UpdateCallback{}, options, security);
  size_t original = 0, late = 0;
  target.subscribeWithRegex(Regex("^<app><item>$"), [&] (const auto&) { ++original; });
  io.run_for(20ms);
  source.publish("/app/item", Buffer{1});
  runIoUntil(consumer, [&] { return !validator->pending.empty(); });
  BOOST_REQUIRE_EQUAL(validator->pending.size(), 1);
  target.subscribe("/app", [&] (const auto&) { ++late; });
  validator->pending.front()();
  runIoUntil(consumer, [&] { return original && late; });
  BOOST_CHECK_EQUAL(original, 1);
  BOOST_CHECK_EQUAL(late, 1);
}

BOOST_AUTO_TEST_CASE(RegexSubscriptionMatchesWholeComponentSequences)
{
  boost::asio::io_context io;
  DummyClientFace::Options faceOptions;
  faceOptions.enableRegistrationReply = true;
  DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
  producer.linkTo(consumer);
  SVSPubSubOptions options;
  options.bootstrapTime = 100;
  SVSPubSub source("/group", "/node", producer, UpdateCallback{}, options);
  options.bootstrapTime = 200;
  SVSPubSub target("/group", "/reader", consumer, UpdateCallback{}, options);
  const auto literal = Regex::fromName(Name("/app/item-1"))->getExpr().substr(1);
  Regex pattern("^(<>*)" + literal + "(<>*)$");
  std::set<Name> expected, received;
  target.subscribeWithRegex(pattern, [&] (const auto& item) { received.insert(item.name); });
  io.run_for(20ms);
  for (const Name& name : std::vector<Name>{"/app/item-1", "/node/app/item-1/tail",
                                           "/app/app/item-1", "/app/other/item-1",
                                           "/app/item-10", "/32=app/item-1"}) {
    if (pattern.match(name))
      expected.insert(name);
    source.publish(name, Buffer{1});
  }
  io.restart();
  io.run_for(150ms);
  BOOST_REQUIRE_EQUAL(expected.size(), 3);
  BOOST_CHECK(received == expected);
}

BOOST_AUTO_TEST_CASE(RegexSubscriptionsUseNamesAndExistingFetchPaths)
{
  for (bool producerSubscription : {false, true}) {
    for (bool segmented : {false, true}) {
      boost::asio::io_context io;
      DummyClientFace::Options faceOptions;
      faceOptions.enableRegistrationReply = true;
      DummyClientFace producer(io, faceOptions), consumer(io, faceOptions);
      producer.linkTo(consumer);
      SVSPubSubOptions options;
      options.bootstrapTime = 100;
      SVSPubSub source("/group", "/node", producer, [] (const auto&) {}, options);
      options.bootstrapTime = 200;
      SVSPubSub target("/group", "/reader", consumer, UpdateCallback{}, options);
      size_t blobs = 0, packets = 0, prefixes = 0, mappings = 0;
      const std::vector<uint8_t> payload(segmented ? 16000 : 3, 42);
      auto handle =
        target.subscribeWithRegex(Regex("^<app><camera-[0-9]+>$"), [&] (const auto& item) {
          ++blobs;
          BOOST_CHECK_EQUAL(item.name, "/app/camera-1");
          BOOST_CHECK_EQUAL_COLLECTIONS(
            item.data.begin(), item.data.end(), payload.begin(), payload.end());
        });
      auto packetHandle = target.subscribeWithRegex(
        Regex("^<app><camera-[0-9]+>$"),
        [&] (const auto& item) {
          ++packets;
          BOOST_REQUIRE(item.packet.has_value());
          BOOST_CHECK(Name("/app/camera-1").isPrefixOf(item.packet->getName()));
        },
        true, true);
      target.subscribeWithRegex(Regex("^<app><camera-[0-9]+>$"), [&] (const auto& item) {
        ++mappings;
        BOOST_CHECK_EQUAL(item.name, "/app/camera-1");
        BOOST_CHECK(item.data.empty());
        BOOST_CHECK(!item.packet);
      }, false, false);
      target.subscribe("/app/camera-1", [&] (const auto&) { ++prefixes; });
      if (producerSubscription)
        target.subscribeToProducer("/node", [] (const auto&) {});
      io.run_for(std::chrono::milliseconds(20));
      io.restart();
      source.publish("/app/camera-1", payload);
      source.publish("/app/other", payload);
      io.run_for(std::chrono::milliseconds(150));
      BOOST_CHECK_EQUAL(blobs, 1);
      BOOST_CHECK_GE(packets, 1);
      BOOST_CHECK_EQUAL(prefixes, 1);
      BOOST_CHECK_EQUAL(mappings, 1);
      const auto before = packets;
      target.unsubscribe(handle);
      target.unsubscribe(packetHandle);
      io.restart();
      source.publish("/app/camera-1", payload);
      io.run_for(std::chrono::milliseconds(150));
      BOOST_CHECK_EQUAL(blobs, 1);
      BOOST_CHECK_EQUAL(packets, before);
      BOOST_CHECK_EQUAL(prefixes, 2);
      BOOST_CHECK_EQUAL(mappings, 2);
    }
  }
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace ndn::tests
