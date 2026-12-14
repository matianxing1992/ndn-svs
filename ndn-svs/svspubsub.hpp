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

#ifndef NDN_SVS_SVSPUBSUB_HPP
#define NDN_SVS_SVSPUBSUB_HPP

#include "core.hpp"
#include "mapping-provider.hpp"
#include "security-options.hpp"
#include "store.hpp"
#include "svsync.hpp"

#include <ndn-cxx/security/validator.hpp>
#include <ndn-cxx/util/regex.hpp>
#include <ndn-cxx/util/scheduler.hpp>
#include <ndn-cxx/util/segment-fetcher.hpp>

#include <boost/asio/io_context.hpp>

#include <atomic>
#include <deque>
#include <exception>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <tuple>

namespace ndn::svs {

/**
 * @brief A publication was rejected because temporary worker capacity is saturated.
 *
 * The publication was rejected before submission, so it reserved no sequence number.
 * A caller may retry after other work retires.
 */
class PublicationCapacityError : public std::runtime_error
{
public:
  PublicationCapacityError();
  using std::runtime_error::runtime_error;
};

/**
 * @brief Options for SVS pub/sub constructor
 */
struct SVSPubSubOptions
{
  /// @brief Interface to store data packets
  std::shared_ptr<DataStore> dataStore = SVSync::DEFAULT_DATASTORE;

  /**
   * @brief Send publication timestamp in mapping blocks.
   *
   * This option should be enabled in all instances for
   * correct usage of the maxPubAge option.
   */
  bool useTimestamp = true;

  /**
   * @brief Maximum age of publications to be fetched.
   *
   * The useTimestamp option should be enabled for this to work.
   */
  time::milliseconds maxPubAge = 0_ms;

  /** @brief Session start time in Unix seconds; defaults to the current time. */
  std::optional<BootstrapTime> bootstrapTime;

  /** @brief Retry limits for data and mappings; -1 retries indefinitely. */
  int dataRetries = 12;
  int mappingRetries = -1;

  /**
   * @brief Called when a publication or mapping fetch fails.
   * Also called when validation fails after partial delivery, even if a retry follows.
   */
  std::function<void(const Name&)> onFetchError;

  /** @brief Maximum encoded outer Data size, including both signatures and names. */
  size_t maxPacketSize = ndn::MAX_NDN_PACKET_SIZE;

  /**
   * @brief Decide whether a publication may reach topic subscribers.
   *
   * Called before queuing topic delivery, with the application name and additional
   * mapping blocks.
   * Return true to allow topic delivery, or false to skip it.
   * Producer subscriptions are unaffected and may already have fetched the Data.
   */
  std::function<bool(const Name&, const std::vector<Block>&)> mappingFilter;

  /**
   * @brief Include mappings in signed State Vector Data.
   *
   * MappingData is appended after StateVector. Small signed publications may
   * be carried in it within the same budget. Disabled by default.
   */
  bool useMappingPiggyback = false;

  /** Maximum encoded size of MappingData added to a Sync Interest. */
  size_t maxApplicationParametersSize = 4096;

  /** @brief Sync wire version and timing. This can override the legacy bootstrapTime. */
  SyncProtocolOptions syncProtocol;

  /** Retries after the publication's initial fetch attempt. Negative retries indefinitely. */
  int publicationFetchRetries = 2;
  /** Retransmissions after an Interest timeout within one publication fetch attempt. */
  int publicationFetchInnerRetries = 2;
  /** Lifetime of a publication fetch Interest. */
  time::milliseconds publicationFetchInterestLifetime = 500_ms;
  /** Initial and maximum delays between publication fetch attempts. */
  time::milliseconds publicationFetchFailureBackoff = 50_ms;
  time::milliseconds publicationFetchMaxBackoff = 2_s;
  /** Maximum number of concurrently active publication fetches. */
  uint16_t publicationFetchWindow = 10;

  /**
   * Validate both layers of an inline SVS v3 publication concurrently.
   * Enable only for independent validators. Inner validation may start even
   * if the outer packet is later rejected. Delivery requires both approvals.
   */
  bool parallelInlineValidation = false;

  /**
   * Skip sending unsegmented Data at publication time. Pending Interests
   * may need retransmission. Inline delivery and named fetch remain available.
   */
  bool suppressUnsolicitedData = false;
};

/**
 * @brief A pub/sub interface for SVS.
 *
 * This interface provides a high level API to use SVS for pub/sub applications.
 * Every node can produce data under a prefix which is served to subscribers
 * for that stream.
 * publish() and publishPacket() may be called from another thread.
 * Change subscriptions on the Face thread or while its loop is stopped.
 * See SVSyncBase for signer and store requirements.
 */
class SVSPubSub : noncopyable
{
public:
  /**
   * @brief Constructor.
   * @param syncPrefix The prefix of the sync group
   * @param nodePrefix Default prefix to publish data under
   * @param face The face used to communication
   * @param updateCallback The callback function to handle state updates; may be empty for
   *                       subscription-only callers
   * @param securityOptions Signing and validation for sync interests and data
   * @param dataStore Interface to store data packets
   *
   * Application callbacks are posted to the Face I/O context.
   */
  SVSPubSub(const Name& syncPrefix,
            const Name& nodePrefix,
            ndn::Face& face,
            UpdateCallback updateCallback,
            const SVSPubSubOptions& options = {},
            const SecurityOptions& securityOptions = SecurityOptions::DEFAULT);

  /**
   * @brief Constructor with a separate execution context for application callbacks.
   *
   * The caller keeps @p face and both I/O contexts alive until destruction.
   * Transport, validation entry points, and timers use the Face context.
   * Publication completions, updates, subscription delivery, mapping filters,
   * and fetch-error callbacks use @p applicationIo. Both may use the same context.
   *
   * Serialize destruction with callbacks on both contexts. For separate threads,
   * stop and join the transport loop before destroying the instance on the application
   * executor. Queued Worker completions are suppressed after the instance closes.
   */
  SVSPubSub(const Name& syncPrefix,
            const Name& nodePrefix,
            ndn::Face& face,
            UpdateCallback updateCallback,
            const SVSPubSubOptions& options,
            const SecurityOptions& securityOptions,
            boost::asio::io_context& applicationIo);

  virtual ~SVSPubSub();

  struct SubscriptionData
  {
    /** @brief Name of the received publication */
    const Name& name;

    /** @brief Payload of received data */
    const span<const uint8_t> data;

    /** @brief Producer of the publication */
    const Name& producerPrefix;

    /** @brief The sequence number of the publication */
    const SeqNo seqNo;

    /** @brief Original inner Data, or the first segment for a reassembled publication.
     *  Absent for mapping-only notifications. Each signature covers its own packet.
     */
    const std::optional<Data>& packet;
  };

  /** Callback returning the received data, producer and sequence number */
  using SubscriptionCallback = std::function<void(const SubscriptionData&)>;

  /**
   * @brief Sign and publish a binary BLOB on the pub/sub group.
   *
   * @param name name for the publication
   * @param value data buffer
   * @param nodePrefix Name to publish the data under
   * @param freshnessPeriod freshness period for the data
   * @param mappingBlocks Additional blocks to be published with the mapping
   * (use sparingly)
   */
  SeqNo publish(const Name& name,
                span<const uint8_t> value,
                const Name& nodePrefix = EMPTY_NAME,
                time::milliseconds freshnessPeriod = FRESH_FOREVER,
                std::vector<Block> mappingBlocks = {});

  using PublishCallback = std::function<void(SeqNo, std::exception_ptr)>;

  struct PublicationPreparationStats
  {
    uint64_t failed = 0;
    uint64_t cancelled = 0;
    uint64_t outstanding = 0;
  };

  /** @brief Return the async publication outcomes and current pre-commit work. */
  PublicationPreparationStats getPublicationPreparationStats() const noexcept;

  /** Submit an owned publication without blocking Face.
   *  Throws if admission fails. Once admitted, @p complete is called on the application
   *  I/O context with the committed sequence or with sequence zero and an error, unless
   *  the instance closes.
   */
  void publishAsync(const Name& name, Buffer value, PublishCallback complete,
                    const Name& nodePrefix = EMPTY_NAME,
                    time::milliseconds freshnessPeriod = FRESH_FOREVER,
                    std::vector<Block> mappingBlocks = {});

  /** Submit an owned publication if @p canCommit admits it on the worker.
   *  The predicate runs after packet preparation, immediately before commitment.
   *  A false result or exception completes with sequence zero and the error, without
   *  consuming a sequence; later callback publications remain eligible.
   */
  void publishAsync(const Name& name, Buffer value, PublishCallback complete,
                    const Name& nodePrefix, time::milliseconds freshnessPeriod,
                    std::vector<Block> mappingBlocks, std::function<bool()> canCommit);

  /** Queue a publication and return its reserved sequence before signing and commitment.
   *  If an earlier publication fails after a sequence was exposed, this producer stops
   *  publishing for the remainder of the session.
   */
  SeqNo publishAsync(const Name& name, span<const uint8_t> value,
                      const Name& nodePrefix = EMPTY_NAME,
                      time::milliseconds freshnessPeriod = FRESH_FOREVER,
                      std::vector<Block> mappingBlocks = {});

  /**
   * @brief Subscribe to a application name prefix.
   *
   * @param prefix Prefix of the application data
   * @param callback Callback when new data is received
   * @param packets Subscribe to the raw Data packets instead of BLOBs
   *
   * @returns Handle to the subscription
   */
  uint32_t subscribe(const Name& prefix, const SubscriptionCallback& callback, bool packets = false);

  /**
   * @brief Subscribe to application names matching an ndn-cxx name regex.
   *
   * @param regex Component-based NDN name regex, not a URI/string regex
   * @param callback Callback when matching data is received
   * @param packets Subscribe to raw Data packets instead of BLOBs
   *
   * @returns Handle accepted by unsubscribe()
   */
  uint32_t subscribeWithRegex(const Regex& regex,
                              const SubscriptionCallback& callback,
                              bool packets = false);

  /** @brief Subscribe to matching data, or just its mapping when autofetch is false. */
  uint32_t subscribeWithRegex(const Regex& regex, const SubscriptionCallback& callback,
                              bool autofetch, bool packets);

  /**
   * @brief Subscribe to a data producer
   *
   * @param nodePrefix Prefix of the producer
   * @param callback Callback when new data is received from the producer
   * @param prefetch Mark as low latency stream and prefetch data
   * @param packets Subscribe to the raw Data packets instead of BLOBs
   *
   * @returns Handle to the subscription
   */
  uint32_t subscribeToProducer(const Name& nodePrefix,
                               const SubscriptionCallback& callback,
                               bool prefetch = false,
                               bool packets = false);

  /** @brief Subscribe and fetch a bounded suffix already observed through Sync.
   *
   * The count limit applies across matching producer sessions and is capped at 4096.
   * Age is measured from when the Sync update was observed. Zero count or nonpositive age
   * disables catch-up.
   */
  uint32_t subscribeToProducerWithCatchUp(const Name& nodePrefix,
                                          const SubscriptionCallback& callback,
                                          size_t maxKnownPublications,
                                          time::milliseconds catchUpAge = 1_s,
                                          bool prefetch = false,
                                          bool packets = false);

  /**
   * @brief Unsubscribe from a stream using a handle
   *
   * @param handle Handle received during subscription
   */
  void unsubscribe(uint32_t handle);

  /**
   * @brief Publish a encapsulated Data packet in the session and trigger
   * synchronization updates. The encapsulated packet MUST be signed.
   *
   * This method provides a low level API to publish signed Data packets.
   * Using the publish method is recommended for most applications.
   * The packet must not have FinalBlockId; use publish for segmented blobs.
   *
   * @param data Data packet to publish
   * @param nodePrefix Name to publish the data under
   * @param mappingBlocks Additional blocks to be published with the mapping
   * (use sparingly)
   */
  SeqNo publishPacket(const Data& data,
                      const Name& nodePrefix = EMPTY_NAME,
                      std::vector<Block> mappingBlocks = {});

  /** @brief Get the underlying sync */
  SVSync& getSVSync()
  {
    return m_svsync;
  }

  const ResolvedSyncProtocolOptions&
  getSyncProtocolOptions()
  {
    return m_svsync.getCore().getProtocolOptions();
  }

private:
  struct Subscription
  {
    uint32_t id;
    Name prefix; ///< For regex subscriptions, the literal infix if recognized.
    SubscriptionCallback callback;
    bool isPacketSubscription;
    bool prefetch;
    std::shared_ptr<Regex> regex;
    std::shared_ptr<std::atomic_bool> active = std::make_shared<std::atomic_bool>(true);
    bool catchUp = false;
    bool autofetch = true;

    bool matches(const Name& name) const;
  };

  using PublicationKey = std::tuple<Name, BootstrapTime, SeqNo>;
  using Ticket = std::shared_ptr<const void>;
  using PreparePublication = std::function<SeqNo(const Ticket&)>;

  enum class PublicationMode
  {
    SYNCHRONOUS,
    ASYNC_CALLBACK,
    ASYNC_RESERVED,
  };

  struct PublicationSequence
  {
    SeqNo committed;
    SeqNo lastExposed = 0;
    size_t outstanding = 0;
    bool stopped = false;
  };

  struct PendingRange
  {
    explicit PendingRange(const MissingDataInfo& info)
      : info(info)
    {
    }

    MissingDataInfo info;
    SeqNo next = 0;
    size_t pendingMappings = 0;
    std::set<SeqNo> missingMappings;
    bool waitingForFilter = false;
    std::optional<std::pair<MappingEntryPair, bool>> filterResult;
    bool done = false;
  };

  struct PendingUpdate
  {
    Ticket ticket;
    std::vector<PendingRange> ranges;
    size_t remaining;
    uint32_t lastLiveSubscriber = 0;
    uint32_t catchUpSubscriber = 0;
  };

  struct RecentProducerUpdate
  {
    MissingDataInfo range;
    time::steady_clock::time_point observedAt;
  };

  struct Fetch
  {
    std::vector<Subscription> subscriptions;
    Ticket ticket;
    uint64_t generation = 0;
    std::set<std::pair<uint32_t, uint64_t>> delivered;
    bool hasFaceWork = false;
    bool catchUpOnly = false;
    int retriesRemaining = 0;
    time::milliseconds nextBackoff{0};
    // Exact topic-only mapping selection and its subscription high-water mark.
    std::optional<std::pair<Name, uint32_t>> matchedTopic = std::nullopt;
  };

  std::vector<Subscription> getSubscriptions(const PublicationKey& publication, const Name& name);
  void updateCallbackInternal(std::vector<MissingDataInfo> info, Ticket ticket);
  void drainUpdates();
  void scheduleUpdates();
  PendingRange* findRange(const Ticket& ticket, size_t index);
  bool processNext(PendingUpdate& update, size_t index);
  void queryMappings(PendingRange& range, const Ticket& ticket, size_t index);
  bool filterMapping(PendingRange& range, const MappingEntryPair& mapping,
                     const Ticket& ticket, size_t index);

  Block onGetExtraData(const VersionVector& vv);

  void onRecvExtraData(const Block& block, const VersionVector& vv);

  /// @brief Insert a mapping entry into the store
  void insertMapping(const NodeID& nid,
                     BootstrapTime bootstrapTime,
                     SeqNo seqNo,
                     const Name& name,
                     std::vector<Block> additional,
                     const std::shared_ptr<const Data>& outer,
                     const std::shared_ptr<const void>& ticket);

  SeqNo prepareAndPublish(const Name& name, span<const uint8_t> value, const Name& nodePrefix,
                          time::milliseconds freshnessPeriod, std::vector<Block> mappingBlocks,
                          const std::shared_ptr<const void>& ticket,
                          const std::function<bool()>& canCommit = {});

  SeqNo submitOwnedPublication(const Name& name, Buffer value, PublishCallback complete,
                               const Name& nodePrefix, time::milliseconds freshnessPeriod,
                               std::vector<Block> mappingBlocks, PublicationMode mode,
                               std::function<bool()> canCommit = {});
  SeqNo submitPublication(const NodeID& node, PreparePublication prepare, PublishCallback complete,
                          Ticket ticket, PublicationMode mode);
  SeqNo publishAndWait(const NodeID& node, PreparePublication prepare);

  void commitPublication(const NodeID& nid, SeqNo seqNo, const Name& name,
                         std::vector<Block> mappingBlocks,
                         span<const std::shared_ptr<const Data>> packets,
                         const std::shared_ptr<const Data>& unsolicited,
                         const std::shared_ptr<const void>& ticket);

  void fetchPublication(const PublicationKey& publication, int retries, int validationRetries,
                        bool allowInline = true);
  void validateInline(const PublicationKey& publication, uint64_t generation,
                      const std::shared_ptr<const Data>& outer, int retries, int validationRetries);
  void deliverUnsegmented(const PublicationKey& publication, const Data& inner,
                          const Ticket& ticket);
  void retryPublicationFetch(const PublicationKey& publication, uint64_t generation,
                             int innerRetries, int validationRetries);
  void onSyncData(const Data& data, const PublicationKey& publication,
                  uint64_t generation, int retries, int validationRetries, bool usedInline = false);
  void startSegments(const PublicationKey& publication, uint64_t generation,
                     const Data& firstData, const Name& innerName,
                     int retries, int validationRetries, const Ticket& ticket);
  void onSegment(const PublicationKey& publication, uint64_t generation, const Data& outer,
                 const Ticket& ticket);
  void onSegmentsComplete(const PublicationKey& publication, uint64_t generation,
                          const ConstBufferPtr& bytes);
  bool isCurrent(const PublicationKey& publication, uint64_t generation) const;
  void deliver(const PublicationKey& publication, Name name, Buffer value,
               std::optional<Data> packet, std::vector<Subscription> subscriptions,
               const Ticket& ticket);
  void retryLater(const PublicationKey& publication, const Ticket& ticket,
                  time::milliseconds delay, std::function<void()> retry);
  void stopSegments(const PublicationKey& publication, const Ticket& ticket);
  void reportFetchError(const Name& name, const Ticket& ticket);
  void cleanUpFetch(const PublicationKey& publication);
  void failFetch(const PublicationKey& publication);

public:
  static inline const Name EMPTY_NAME;
  static constexpr size_t MAX_DATA_SIZE = 8000;
  // The stream receive limit includes the LP envelope. Reserve room for its
  // metadata around signed publication Data so an accepted Data packet does
  // not become an undecodable 8800-byte frame.
  static constexpr size_t MAX_SIGNED_PUBLICATION_SIZE = 8192;
  static constexpr time::milliseconds FRESH_FOREVER = time::years(10000); // well ...

private:
  Face& m_face;
  const Name m_syncPrefix;
  const Name m_dataPrefix;
  const std::shared_ptr<UpdateCallback> m_onUpdate;
  const SVSPubSubOptions m_opts;
  const SecurityOptions m_securityOptions;
  const std::shared_ptr<detail::Worker> m_worker;
  std::mutex m_publicationMutex;
  std::map<NodeID, PublicationSequence> m_publicationSequences;
  std::atomic_uint64_t m_publicationsFailed{0};
  std::atomic_uint64_t m_publicationsCancelled{0};
  std::atomic_uint64_t m_publicationsOutstanding{0};
  SVSync m_svsync;
  ndn::Scheduler m_scheduler;

  std::map<PublicationKey, std::shared_ptr<ndn::SegmentFetcher>> m_segmentFetchers;
  std::map<PublicationKey, scheduler::ScopedEventId> m_fetchRetryEvents;
  std::shared_ptr<int> m_lifetime = std::make_shared<int>(0);

  // Provider for mapping interests
  MappingProvider m_mappingProvider;

  // MappingList to be sent in the next update with sync interest
  MappingList m_notificationMappingList;
  // A publication is eligible for inline carriage up to this encoded outer Data size.
  static constexpr size_t MAX_INLINE_PUBLICATION_BYTES = 3072;
  // On a MappingData overflow, publications up to the former limit are packed first.
  static constexpr size_t PREFERRED_INLINE_PUBLICATION_BYTES = 1600;
  static constexpr size_t MAX_INLINE_PUBLICATIONS = 64;
  std::map<PublicationKey, std::shared_ptr<const Data>> m_inlinePublications;

  uint32_t m_subscriptionCount = 0;
  std::vector<Subscription> m_producerSubscriptions;
  std::vector<Subscription> m_prefixSubscriptions;

  std::deque<PendingUpdate> m_updates;
  static constexpr size_t MAX_RECENT_PRODUCER_UPDATES = 4096;
  std::deque<RecentProducerUpdate> m_recentProducerUpdates;
  Fetcher::Scope m_subscriptionScope = 1;
  size_t m_mappingQueries = 0;
  bool m_updateScheduled = false;
  uint64_t m_fetchGeneration = 0;
  std::map<PublicationKey, Fetch> m_fetches;
};

} // namespace ndn::svs

#endif // NDN_SVS_SVSPUBSUB_HPP
