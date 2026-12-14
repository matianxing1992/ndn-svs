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

#include "benchmark-security.hpp"

#include <ndn-svs/svspubsub.hpp>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <pthread.h>
#include <sched.h>
#include <time.h>

using namespace ndn;
using namespace ndn::svs;

namespace {

constexpr uint64_t NS_PER_SECOND = 1000000000ULL;
constexpr uint64_t PUBLICATION_TIMEOUT_NS = 5 * NS_PER_SECOND;
constexpr uint64_t MAX_TOTAL_SLOTS = 10000000;
constexpr uint32_t PAYLOAD_VERSION = 0x53565231; // "SVR1"
constexpr uint8_t PHASE_WARMUP = 0;
constexpr uint8_t PHASE_MEASURED = 1;
constexpr size_t PAYLOAD_HEADER_SIZE = 32;
constexpr uint8_t PAYLOAD_FILL = 0xa5;

const char* const USAGE =
  "Usage: svs-rate --self NAME --remote NAME --schema PATH --out PATH\n"
  "                --start-ns NS --rate RATE [options]\n"
  "\n"
  "Native SVSPubSub latency probe.  Both processes must use the same absolute\n"
  "CLOCK_MONOTONIC start time and run until start + warmup + duration + drain.\n"
  "\n"
  "Required options:\n"
  "  --self NAME          local NDN name, e.g. /bench/a\n"
  "  --remote NAME        peer NDN name, e.g. /bench/b\n"
  "  --schema PATH        ValidatorConfig schema used by the ECDSA identity\n"
  "  --out PATH           JSON summary path; receipts are written to PATH.csv\n"
  "  --start-ns NS        shared absolute CLOCK_MONOTONIC time in nanoseconds\n"
  "  --rate RATE          offered publications per second; 0 receives only\n"
  "\n"
  "Options:\n"
  "  --remote-rate RATE   peer offered rate; required when --rate is 0\n"
  "  --warmup SEC         warmup seconds before measurement (default 10)\n"
  "  --duration SEC       measured seconds (default 60)\n"
  "  --drain SEC          drain seconds after measurement (default 10)\n"
  "  --payload BYTES      publication payload bytes (default 256, minimum 32)\n"
  "  --suppress-ms MS     Sync suppression period (default 0)\n"
  "  --batch-ms MS        Sync interest batching window (default 0)\n"
  "  --help, -h           print this usage\n"
  "\n"
  "Environment overrides:\n"
  "  SVS_BENCH_FETCH_WINDOW N    publication fetch window in [1,65535] (SDK default)\n"
  "  SVS_BENCH_MAPPING_BUDGET N  MappingData budget in [1,8192] (default 4096)\n"
  "  SVS_BENCH_RT_PACER 0|1      run the producer pacer at real-time priority\n";

uint64_t
nowNs()
{
  timespec ts{};
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    throw std::runtime_error(std::string("clock_gettime(CLOCK_MONOTONIC): ") +
                             std::strerror(errno));
  }
  return static_cast<uint64_t>(ts.tv_sec) * NS_PER_SECOND +
         static_cast<uint64_t>(ts.tv_nsec);
}

void
sleepUntilNs(uint64_t deadlineNs)
{
  timespec ts{};
  ts.tv_sec = static_cast<time_t>(deadlineNs / NS_PER_SECOND);
  ts.tv_nsec = static_cast<long>(deadlineNs % NS_PER_SECOND);
  while (::clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr) == EINTR) {
  }
}

void
waitUntilOrAborted(uint64_t deadlineNs, const std::atomic<bool>& abort)
{
  while (!abort.load(std::memory_order_relaxed)) {
    const uint64_t now = nowNs();
    if (now >= deadlineNs) {
      return;
    }
    const uint64_t slice = std::min<uint64_t>(deadlineNs - now, 100000000ULL);
    sleepUntilNs(now + slice);
  }
}

uint32_t
readBe32(const uint8_t* p)
{
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t
readBe64(const uint8_t* p)
{
  return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
         (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
         (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
         (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
}

void
writeBe32(uint8_t* p, uint32_t value)
{
  p[0] = static_cast<uint8_t>(value >> 24);
  p[1] = static_cast<uint8_t>(value >> 16);
  p[2] = static_cast<uint8_t>(value >> 8);
  p[3] = static_cast<uint8_t>(value);
}

void
writeBe64(uint8_t* p, uint64_t value)
{
  p[0] = static_cast<uint8_t>(value >> 56);
  p[1] = static_cast<uint8_t>(value >> 48);
  p[2] = static_cast<uint8_t>(value >> 40);
  p[3] = static_cast<uint8_t>(value >> 32);
  p[4] = static_cast<uint8_t>(value >> 24);
  p[5] = static_cast<uint8_t>(value >> 16);
  p[6] = static_cast<uint8_t>(value >> 8);
  p[7] = static_cast<uint8_t>(value);
}

uint64_t
secondsToNs(long double seconds)
{
  return static_cast<uint64_t>(std::floor(seconds * NS_PER_SECOND + 0.5L));
}

uint64_t
ceilSlots(long double slots)
{
  if (slots <= 0) {
    return 0;
  }
  const long double nearest = std::round(slots);
  const long double tolerance = 1e-9L * std::max(1.0L, std::fabs(slots));
  if (std::fabs(slots - nearest) <= tolerance) {
    return static_cast<uint64_t>(nearest);
  }
  return static_cast<uint64_t>(std::ceil(slots));
}

struct Schedule
{
  uint64_t startNs = 0;
  uint64_t measureStartNs = 0;
  uint64_t measureEndNs = 0;
  uint64_t commonEndNs = 0;
  uint64_t totalSlots = 0;
  uint64_t warmupSlots = 0;
  uint64_t measuredSlots = 0;
  uint64_t nominalPeriodNs = 0;
  double sourceRate = 0;
};

uint64_t
slotDeadlineNs(uint64_t index, double rate, uint64_t startNs)
{
  const long double offset = static_cast<long double>(index) * NS_PER_SECOND /
                             static_cast<long double>(rate);
  return startNs + static_cast<uint64_t>(std::floor(offset + 0.5L));
}

std::string
phaseName(bool measured)
{
  return measured ? "measured" : "warmup";
}

std::string
jsonEscape(const std::string& value)
{
  std::string escaped;
  escaped.reserve(value.size());
  for (char c : value) {
    switch (c) {
      case '"':
        escaped += "\\\"";
        break;
      case '\\':
        escaped += "\\\\";
        break;
      case '\b':
        escaped += "\\b";
        break;
      case '\f':
        escaped += "\\f";
        break;
      case '\n':
        escaped += "\\n";
        break;
      case '\r':
        escaped += "\\r";
        break;
      case '\t':
        escaped += "\\t";
        break;
      default:
        escaped += c;
        break;
    }
  }
  return escaped;
}

std::string
csvEscape(const std::string& value)
{
  if (value.find_first_of(",\"\r\n") == std::string::npos) {
    return value;
  }
  std::string escaped = "\"";
  for (char c : value) {
    if (c == '"') {
      escaped += "\"\"";
    }
    else {
      escaped += c;
    }
  }
  escaped += '"';
  return escaped;
}

class CsvWriter
{
public:
  explicit CsvWriter(const std::string& path)
    : m_out(path, std::ios::out | std::ios::trunc)
  {
    if (!m_out) {
      throw std::runtime_error("cannot open receipt CSV: " + path);
    }
    write({"event", "seq", "phase", "scheduled_ns", "api_start_ns", "admit_ns",
           "send_ns", "library_seq", "callback_ns", "recv_ns", "latency_ns",
           "over_deadline", "name", "status", "detail"});
  }

  void
  write(const std::vector<std::string>& fields)
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    for (size_t i = 0; i < fields.size(); ++i) {
      if (i != 0) {
        m_out << ',';
      }
      m_out << csvEscape(fields[i]);
    }
    m_out << '\n';
  }

private:
  std::mutex m_mutex;
  std::ofstream m_out;
};

struct Args
{
  std::string self;
  std::string remote;
  std::string schema;
  std::string out;
  uint64_t startNs = 0;
  double rate = -1.0;
  double remoteRate = -1.0;
  double warmup = 10.0;
  double duration = 60.0;
  double drain = 10.0;
  size_t payload = 256;
  double suppressMs = 0.0;
  double batchMs = 0.0;
  bool help = false;

  Name selfName;
  Name remoteName;

  bool
  isProducer() const
  {
    return rate > 0.0;
  }
};

void
requireValue(int argc, char** argv, int& i, const std::string& option)
{
  if (i + 1 >= argc) {
    throw std::invalid_argument("missing value for " + option);
  }
  ++i;
}

uint64_t
parseU64(const std::string& text, const std::string& option)
{
  if (text.empty() || text[0] == '-') {
    throw std::invalid_argument("invalid unsigned value for " + option + ": " + text);
  }
  size_t consumed = 0;
  uint64_t value = 0;
  try {
    value = std::stoull(text, &consumed, 10);
  }
  catch (const std::exception&) {
    throw std::invalid_argument("invalid unsigned value for " + option + ": " + text);
  }
  if (consumed != text.size()) {
    throw std::invalid_argument("invalid unsigned value for " + option + ": " + text);
  }
  return value;
}

double
parseDouble(const std::string& text, const std::string& option)
{
  size_t consumed = 0;
  double value = 0;
  try {
    value = std::stod(text, &consumed);
  }
  catch (const std::exception&) {
    throw std::invalid_argument("invalid number for " + option + ": " + text);
  }
  if (consumed != text.size() || !std::isfinite(value)) {
    throw std::invalid_argument("invalid number for " + option + ": " + text);
  }
  return value;
}

Args
parseArgs(int argc, char** argv)
{
  Args args;
  for (int i = 1; i < argc; ++i) {
    const std::string option = argv[i];
    if (option == "--help" || option == "-h") {
      args.help = true;
    }
    else if (option == "--self") {
      requireValue(argc, argv, i, option);
      args.self = argv[i];
    }
    else if (option == "--remote") {
      requireValue(argc, argv, i, option);
      args.remote = argv[i];
    }
    else if (option == "--schema") {
      requireValue(argc, argv, i, option);
      args.schema = argv[i];
    }
    else if (option == "--out") {
      requireValue(argc, argv, i, option);
      args.out = argv[i];
    }
    else if (option == "--start-ns") {
      requireValue(argc, argv, i, option);
      args.startNs = parseU64(argv[i], option);
    }
    else if (option == "--rate") {
      requireValue(argc, argv, i, option);
      args.rate = parseDouble(argv[i], option);
    }
    else if (option == "--remote-rate") {
      requireValue(argc, argv, i, option);
      args.remoteRate = parseDouble(argv[i], option);
    }
    else if (option == "--warmup") {
      requireValue(argc, argv, i, option);
      args.warmup = parseDouble(argv[i], option);
    }
    else if (option == "--duration") {
      requireValue(argc, argv, i, option);
      args.duration = parseDouble(argv[i], option);
    }
    else if (option == "--drain") {
      requireValue(argc, argv, i, option);
      args.drain = parseDouble(argv[i], option);
    }
    else if (option == "--payload") {
      requireValue(argc, argv, i, option);
      const uint64_t value = parseU64(argv[i], option);
      if (value > std::numeric_limits<size_t>::max()) {
        throw std::invalid_argument("payload is too large");
      }
      args.payload = static_cast<size_t>(value);
    }
    else if (option == "--suppress-ms") {
      requireValue(argc, argv, i, option);
      args.suppressMs = parseDouble(argv[i], option);
    }
    else if (option == "--batch-ms") {
      requireValue(argc, argv, i, option);
      args.batchMs = parseDouble(argv[i], option);
    }
    else {
      throw std::invalid_argument("unknown option: " + option);
    }
  }
  return args;
}

void
validateArgs(Args& args)
{
  if (args.self.empty() || args.remote.empty() || args.schema.empty() || args.out.empty()) {
    throw std::invalid_argument("--self, --remote, --schema, and --out are required");
  }
  if (args.startNs == 0) {
    throw std::invalid_argument("--start-ns must be a positive absolute CLOCK_MONOTONIC value");
  }
  if (args.rate < 0.0) {
    throw std::invalid_argument("--rate is required and must be nonnegative");
  }
  if (args.remoteRate < 0.0) {
    if (args.rate == 0.0) {
      throw std::invalid_argument("--remote-rate is required when --rate is 0");
    }
    args.remoteRate = args.rate;
  }
  if (args.rate == 0.0 && args.remoteRate <= 0.0) {
    throw std::invalid_argument("--remote-rate must be positive for a receive-only probe");
  }
  if (args.warmup < 0.0 || args.duration <= 0.0 || args.drain < 0.0) {
    throw std::invalid_argument("--warmup and --drain must be nonnegative; --duration must be positive");
  }
  if (args.payload < PAYLOAD_HEADER_SIZE || args.payload > SVSPubSub::MAX_DATA_SIZE) {
    throw std::invalid_argument("--payload must be between 32 and " +
                                std::to_string(SVSPubSub::MAX_DATA_SIZE) + " bytes");
  }
  if (args.suppressMs < 0.0 || args.batchMs < 0.0) {
    throw std::invalid_argument("--suppress-ms and --batch-ms must be nonnegative");
  }
  if (args.suppressMs > static_cast<double>(std::numeric_limits<int64_t>::max()) ||
      args.batchMs > static_cast<double>(std::numeric_limits<int64_t>::max())) {
    throw std::invalid_argument("--suppress-ms or --batch-ms is too large");
  }

  args.selfName = Name(args.self);
  args.remoteName = Name(args.remote);
  if (args.selfName.empty() || args.remoteName.empty()) {
    throw std::invalid_argument("--self and --remote must be nonempty NDN names");
  }
  if (args.selfName == args.remoteName) {
    throw std::invalid_argument("--self and --remote must differ");
  }

  const long double publishSeconds = static_cast<long double>(args.warmup) + args.duration;
  const long double totalSeconds = publishSeconds + args.drain;
  if (totalSeconds > (static_cast<long double>(std::numeric_limits<uint64_t>::max()) -
                      args.startNs) /
                       static_cast<long double>(NS_PER_SECOND)) {
    throw std::invalid_argument("start time plus run duration overflows nanoseconds");
  }

  const double sourceRate = args.rate > 0.0 ? args.rate : args.remoteRate;
  const long double offeredSlots = static_cast<long double>(sourceRate) * publishSeconds;
  if (offeredSlots > static_cast<long double>(MAX_TOTAL_SLOTS)) {
    throw std::invalid_argument("offered slot count is too large (maximum " +
                                std::to_string(MAX_TOTAL_SLOTS) + ")");
  }
}

Schedule
makeSchedule(const Args& args)
{
  Schedule schedule;
  schedule.startNs = args.startNs;
  schedule.sourceRate = args.rate > 0.0 ? args.rate : args.remoteRate;
  schedule.measureStartNs = args.startNs +
                            secondsToNs(static_cast<long double>(args.warmup));
  schedule.measureEndNs = args.startNs +
                          secondsToNs(static_cast<long double>(args.warmup) + args.duration);
  schedule.commonEndNs = args.startNs +
                         secondsToNs(static_cast<long double>(args.warmup) + args.duration +
                                     args.drain);
  schedule.nominalPeriodNs = static_cast<uint64_t>(
    std::floor(static_cast<long double>(NS_PER_SECOND) / schedule.sourceRate + 0.5L));
  schedule.totalSlots = ceilSlots(static_cast<long double>(schedule.sourceRate) *
                                  (static_cast<long double>(args.warmup) + args.duration));

  uint64_t low = 0;
  uint64_t high = schedule.totalSlots;
  while (low < high) {
    const uint64_t middle = low + (high - low) / 2;
    if (slotDeadlineNs(middle, schedule.sourceRate, schedule.startNs) <
        schedule.measureStartNs) {
      low = middle + 1;
    }
    else {
      high = middle;
    }
  }
  schedule.warmupSlots = low;
  schedule.measuredSlots = schedule.totalSlots - schedule.warmupSlots;
  return schedule;
}

struct PublicationState
{
  PublicationState(uint64_t seq, uint64_t scheduledNs, uint64_t apiStartNs,
                   uint64_t sendNs, bool measured)
    : seq(seq)
    , scheduledNs(scheduledNs)
    , apiStartNs(apiStartNs)
    , sendNs(sendNs)
    , measured(measured)
  {
  }

  const uint64_t seq;
  const uint64_t scheduledNs;
  const uint64_t apiStartNs;
  const uint64_t sendNs;
  const bool measured;

  std::atomic<bool> admitted{false};
  std::atomic<bool> admissionFailed{false};
  std::atomic<bool> callbackDone{false};
  std::atomic<bool> callbackError{false};
  std::atomic<uint64_t> callbackNs{0};
  std::atomic<uint64_t> librarySeq{0};
};

std::string
exceptionText(std::exception_ptr error)
{
  if (!error) {
    return {};
  }
  try {
    std::rethrow_exception(error);
  }
  catch (const std::exception& e) {
    return e.what();
  }
  catch (...) {
    return "unknown exception";
  }
}

uint64_t
percentile(const std::vector<uint64_t>& sorted, double p)
{
  if (sorted.empty()) {
    return 0;
  }
  size_t index = static_cast<size_t>(std::ceil(p * static_cast<double>(sorted.size())));
  if (index == 0) {
    index = 1;
  }
  index = std::min(index, sorted.size());
  return sorted[index - 1];
}

} // namespace

int
main(int argc, char** argv)
{
  Args args;
  try {
    args = parseArgs(argc, argv);
    if (args.help) {
      std::cout << USAGE;
      return 0;
    }
    validateArgs(args);
  }
  catch (const std::exception& e) {
    std::cerr << "svs-rate: " << e.what() << "\n\n" << USAGE;
    return 2;
  }

  const Schedule schedule = makeSchedule(args);
  const bool producer = args.isProducer();

  try {
    boost::asio::io_context io;
    boost::asio::io_context applicationIo;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
      applicationWorkGuard = boost::asio::make_work_guard(applicationIo);
    Face face(io);
    KeyChain keyChain;
    const SecurityOptions securityOptions =
      makeBenchmarkSecurity(face, keyChain, args.selfName, args.schema);

    SVSPubSubOptions options;
    options.useTimestamp = true;
    options.maxPubAge = 0_ms;
    options.useMappingPiggyback = true;
    if (const char* value = std::getenv("SVS_BENCH_FETCH_WINDOW")) {
      size_t parsed = 0;
      const auto window = std::stoul(value, &parsed);
      if (value[parsed] != '\0' || window < 1 || window > std::numeric_limits<uint16_t>::max()) {
        throw std::invalid_argument("SVS_BENCH_FETCH_WINDOW must be in [1, 65535]");
      }
      options.publicationFetchWindow = static_cast<uint16_t>(window);
    }
    options.maxApplicationParametersSize = 4096;
    if (const char* value = std::getenv("SVS_BENCH_MAPPING_BUDGET")) {
      const auto budget = std::stoul(value);
      if (budget < 1 || budget > 8192) {
        throw std::invalid_argument("SVS_BENCH_MAPPING_BUDGET must be in [1, 8192]");
      }
      options.maxApplicationParametersSize = budget;
    }

    options.syncProtocol.syncInterestLifetime = 1_s;
    options.syncProtocol.suppressionPeriod =
      time::milliseconds(static_cast<int64_t>(std::llround(args.suppressMs)));
    options.syncProtocol.periodicTimeout = 1_s;

    CsvWriter csv(args.out + ".csv");
    std::ofstream jsonOut(args.out, std::ios::out | std::ios::trunc);
    if (!jsonOut) {
      throw std::runtime_error("cannot open JSON output: " + args.out);
    }

    std::unique_ptr<SVSPubSub> pubsub;
    std::thread faceThread;
    std::thread applicationThread;
    std::thread publisherThread;
    std::atomic<bool> abort{false};
    std::exception_ptr faceError;
    std::exception_ptr applicationError;
    std::exception_ptr publisherError;
    std::exception_ptr setupError;
    bool pacerRealtimeRequested = false;
    int pacerPolicy = -1;
    int pacerPriority = -1;

    const Name syncPrefix("/bench/sync");
    const Name localDataPrefix = [&] {
      Name name(args.selfName);
      name.append("data");
      name.appendVersion(args.startNs);
      return name;
    }();
    const Name peerDataPrefix = [&] {
      Name name(args.remoteName);
      name.append("data");
      name.appendVersion(args.startNs);
      return name;
    }();

    std::vector<std::shared_ptr<PublicationState>> publications;
    if (producer) {
      publications.resize(schedule.totalSlots);
    }

    std::atomic<uint64_t> attemptedTotal{0};
    std::atomic<uint64_t> attemptedMeasured{0};
    std::atomic<uint64_t> admittedTotal{0};
    std::atomic<uint64_t> admittedMeasured{0};
    std::atomic<uint64_t> failedTotal{0};
    std::atomic<uint64_t> failedMeasured{0};
    std::atomic<uint64_t> callbackErrorsTotal{0};
    std::atomic<uint64_t> callbackErrorsMeasured{0};
    std::atomic<uint64_t> lateAttemptsMeasured{0};
    uint64_t syncCallbackInvocations = 0;
    uint64_t syncRows = 0;
    uint64_t syncRowsRejected = 0;
    BootstrapTime bootstrapTime = 0;

    uint64_t callbacksTotal = 0;
    uint64_t warmupDelivered = 0;
    uint64_t deliveredMeasured = 0;
    uint64_t duplicateTotal = 0;
    uint64_t duplicateMeasured = 0;
    uint64_t invalidTotal = 0;
    uint64_t invalidMeasured = 0;
    uint64_t overDeadlineMeasured = 0;
    uint64_t validTotal = 0;
    std::set<uint64_t> seenSequences;
    std::vector<uint64_t> latencyNs;
    latencyNs.reserve(static_cast<size_t>(std::min<uint64_t>(
      schedule.measuredSlots, 10000000ULL)));

    try {
      if (const char* value = std::getenv("SVS_BENCH_RT_PACER")) {
        const std::string requested(value);
        if (requested == "1") {
          pacerRealtimeRequested = producer;
        }
        else if (!requested.empty() && requested != "0") {
          throw std::invalid_argument("SVS_BENCH_RT_PACER must be 0 or 1");
        }
      }

      pubsub = std::make_unique<SVSPubSub>(
        syncPrefix, args.selfName, face,
        [&](const std::vector<MissingDataInfo>& info) {
          const uint64_t recvNs = nowNs();
          ++syncCallbackInvocations;
          for (const auto& range : info) {
            if (range.nodeId != args.remoteName) {
              continue;
            }
            if (range.low == 0 || range.high < range.low ||
                range.high > schedule.totalSlots) {
              ++syncRowsRejected;
              continue;
            }
            for (uint64_t librarySeq = range.low; librarySeq <= range.high; ++librarySeq) {
              ++syncRows;
              csv.write({"sync", "", "", "", "", "", "", std::to_string(librarySeq), "",
                         std::to_string(recvNs), "", "0", range.nodeId.toUri(), "ok",
                         std::to_string(range.bootstrapTime)});
              if (librarySeq == range.high) {
                break;
              }
            }
          }
        },
        options, securityOptions, applicationIo);
      bootstrapTime = pubsub->getSVSync().getCore().getBootstrapTime();

      pubsub->getSVSync().getCore().setSyncInterestBatching(
        args.batchMs > 0.0,
        time::milliseconds(static_cast<int64_t>(std::llround(args.batchMs))));

      if (!producer) {
        pubsub->subscribe(peerDataPrefix,
          [&](const SVSPubSub::SubscriptionData& data) {
            const uint64_t recvNs = nowNs();
            ++callbacksTotal;

            try {
              if (data.data.size() < PAYLOAD_HEADER_SIZE) {
                ++invalidTotal;
                csv.write({"delivery", "", "", "", "", "", "", "", "", std::to_string(recvNs),
                           "", "0", data.name.toUri(), "invalid", "short payload"});
                return;
              }

              const uint8_t* bytes = data.data.data();
              const uint64_t seq = readBe64(bytes + 8);
              const uint64_t scheduledNs = readBe64(bytes + 16);
              const uint64_t sendNs = readBe64(bytes + 24);
              const bool phaseMeasured = bytes[4] == PHASE_MEASURED;
              const bool seqInRange = seq >= 1 && seq <= schedule.totalSlots;
              const bool expectedMeasured =
                seqInRange &&
                slotDeadlineNs(seq - 1, schedule.sourceRate, schedule.startNs) >=
                  schedule.measureStartNs;

              std::string detail;
              auto fail = [&](const std::string& reason) {
                if (!detail.empty()) {
                  detail += "; ";
                }
                detail += reason;
              };

              if (data.data.size() != args.payload) {
                fail("payload size");
              }
              if (readBe32(bytes) != PAYLOAD_VERSION) {
                fail("version");
              }
              if (bytes[4] != PHASE_WARMUP && bytes[4] != PHASE_MEASURED) {
                fail("phase marker");
              }
              if (bytes[5] != 0 || bytes[6] != 0 || bytes[7] != 0) {
                fail("reserved header bytes");
              }
              if (!seqInRange) {
                fail("sequence range");
              }
              else if (scheduledNs !=
                       slotDeadlineNs(seq - 1, schedule.sourceRate, schedule.startNs)) {
                fail("scheduled time");
              }
              else if (bytes[4] != (expectedMeasured ? PHASE_MEASURED : PHASE_WARMUP)) {
                fail("phase mismatch");
              }
              if (scheduledNs > sendNs || sendNs < schedule.startNs ||
                  recvNs < sendNs) {
                fail("send time");
              }
              for (size_t i = PAYLOAD_HEADER_SIZE; i < data.data.size(); ++i) {
                if (bytes[i] != PAYLOAD_FILL) {
                  fail("payload fill");
                  break;
                }
              }

              bool nameMatches = false;
              try {
                Name expectedName(args.remoteName);
                expectedName.append("data");
                expectedName.appendVersion(args.startNs);
                expectedName.appendNumber(seq);
                nameMatches = data.name == expectedName;
              }
              catch (const std::exception&) {
                fail("name");
              }
              if (!nameMatches) {
                fail("name/sequence");
              }
              if (data.producerPrefix != args.remoteName) {
                fail("producer namespace");
              }

              const uint64_t latency = recvNs >= sendNs ? recvNs - sendNs : 0;
              if (!detail.empty()) {
                ++invalidTotal;
                if (expectedMeasured || (phaseMeasured && seqInRange)) {
                  ++invalidMeasured;
                }
                csv.write({"delivery", std::to_string(seq), phaseName(phaseMeasured),
                           std::to_string(scheduledNs), "", "", std::to_string(sendNs),
                           std::to_string(data.seqNo), "", std::to_string(recvNs),
                           std::to_string(latency), "0", data.name.toUri(), "invalid",
                           detail});
                return;
              }

              if (!seenSequences.insert(seq).second) {
                ++duplicateTotal;
                if (expectedMeasured) {
                  ++duplicateMeasured;
                }
                csv.write({"delivery", std::to_string(seq), phaseName(expectedMeasured),
                           std::to_string(scheduledNs), "", "", std::to_string(sendNs),
                           std::to_string(data.seqNo), "", std::to_string(recvNs),
                           std::to_string(latency), "0", data.name.toUri(), "duplicate",
                           "duplicate sequence"});
                return;
              }

              ++validTotal;
              if (expectedMeasured) {
                ++deliveredMeasured;
                latencyNs.push_back(latency);
                const bool overDeadline = latency > PUBLICATION_TIMEOUT_NS;
                if (overDeadline) {
                  ++overDeadlineMeasured;
                }
                csv.write({"delivery", std::to_string(seq), "measured",
                           std::to_string(scheduledNs), "", "", std::to_string(sendNs),
                           std::to_string(data.seqNo), "", std::to_string(recvNs),
                           std::to_string(latency), overDeadline ? "1" : "0",
                           data.name.toUri(), "valid",
                           overDeadline ? "delivery exceeded 5 seconds" : ""});
              }
              else {
                ++warmupDelivered;
                csv.write({"delivery", std::to_string(seq), "warmup",
                           std::to_string(scheduledNs), "", "", std::to_string(sendNs),
                           std::to_string(data.seqNo), "", std::to_string(recvNs),
                           std::to_string(latency), "0", data.name.toUri(), "valid",
                           "warmup (not measured)"});
              }
            }
            catch (const std::exception& e) {
              ++invalidTotal;
              csv.write({"delivery", "", "", "", "", "", "", "", "", std::to_string(recvNs),
                         "", "0", data.name.toUri(), "invalid", e.what()});
            }
            catch (...) {
              ++invalidTotal;
              csv.write({"delivery", "", "", "", "", "", "", "", "", std::to_string(recvNs),
                         "", "0", data.name.toUri(), "invalid", "unknown exception"});
            }
          });
      }

      applicationThread = std::thread([&] {
        try {
          applicationIo.run();
        }
        catch (...) {
          applicationError = std::current_exception();
          abort.store(true, std::memory_order_relaxed);
          io.stop();
        }
      });

      faceThread = std::thread([&] {
        try {
          face.processEvents();
        }
        catch (...) {
          faceError = std::current_exception();
          abort.store(true, std::memory_order_relaxed);
          io.stop();
        }
      });

      if (producer) {
        publisherThread = std::thread([&] {
          try {
            if (pacerRealtimeRequested) {
              sched_param param{};
              param.sched_priority = 10;
              const int setError =
                ::pthread_setschedparam(::pthread_self(), SCHED_FIFO, &param);
              if (setError != 0) {
                throw std::system_error(setError, std::generic_category(),
                                        "pthread_setschedparam(SCHED_FIFO)");
              }
            }

            int actualPolicy = -1;
            sched_param actualParam{};
            const int getError =
              ::pthread_getschedparam(::pthread_self(), &actualPolicy, &actualParam);
            if (getError != 0) {
              throw std::system_error(getError, std::generic_category(),
                                      "pthread_getschedparam");
            }
            pacerPolicy = actualPolicy;
            pacerPriority = actualParam.sched_priority;

            const Name publicationPrefix = localDataPrefix;
            for (uint64_t index = 0; index < schedule.totalSlots; ++index) {
              if (abort.load(std::memory_order_relaxed)) {
                break;
              }

              const uint64_t scheduledNs =
                slotDeadlineNs(index, args.rate, schedule.startNs);
              sleepUntilNs(scheduledNs);
              if (abort.load(std::memory_order_relaxed)) {
                break;
              }

              const uint64_t seq = index + 1;
              const bool measured = index >= schedule.warmupSlots;
              const uint64_t apiStartNs = nowNs();

              if (measured && apiStartNs > scheduledNs + schedule.nominalPeriodNs) {
                ++lateAttemptsMeasured;
              }

              if (measured) {
                ++attemptedMeasured;
              }
              ++attemptedTotal;

              Name publicationName(publicationPrefix);
              publicationName.appendNumber(seq);
              const std::string publicationUri = publicationName.toUri();

              csv.write({"attempt", std::to_string(seq), phaseName(measured),
                         std::to_string(scheduledNs), std::to_string(apiStartNs), "", "",
                         "", "", "", "", "0", publicationUri, "recorded", ""});

              const uint64_t sendNs = apiStartNs;
              Buffer payload(args.payload);
              std::fill(payload.begin(), payload.end(), PAYLOAD_FILL);
              writeBe32(payload.data(), PAYLOAD_VERSION);
              payload[4] = measured ? PHASE_MEASURED : PHASE_WARMUP;
              payload[5] = 0;
              payload[6] = 0;
              payload[7] = 0;
              writeBe64(payload.data() + 8, seq);
              writeBe64(payload.data() + 16, scheduledNs);
              writeBe64(payload.data() + 24, sendNs);

              auto state = std::make_shared<PublicationState>(
                seq, scheduledNs, apiStartNs, sendNs, measured);
              publications[index] = state;

              try {
                pubsub->publishAsync(
                  publicationName, std::move(payload),
                  [&, state, publicationUri](SeqNo librarySeq, std::exception_ptr error) {
                    const uint64_t callbackNs = nowNs();
                    state->librarySeq.store(librarySeq, std::memory_order_relaxed);
                    state->callbackError.store(error != nullptr,
                                               std::memory_order_relaxed);
                    state->callbackNs.store(callbackNs, std::memory_order_relaxed);
                    state->callbackDone.store(true, std::memory_order_relaxed);

                    if (error) {
                      ++callbackErrorsTotal;
                      if (state->measured) {
                        ++callbackErrorsMeasured;
                      }
                    }

                    const uint64_t latency = callbackNs >= state->apiStartNs
                                               ? callbackNs - state->apiStartNs
                                               : 0;
                    csv.write({"callback", std::to_string(state->seq),
                               phaseName(state->measured),
                               std::to_string(state->scheduledNs),
                               std::to_string(state->apiStartNs), "",
                               std::to_string(state->sendNs),
                               std::to_string(librarySeq), std::to_string(callbackNs),
                               "", std::to_string(latency), "0",
                               publicationUri, error ? "error" : "ok",
                               exceptionText(error)});
                  },
                  args.selfName);
              }
              catch (const std::exception& e) {
                state->admissionFailed.store(true, std::memory_order_relaxed);
                ++failedTotal;
                if (measured) {
                  ++failedMeasured;
                }
                csv.write({"admission", std::to_string(seq), phaseName(measured),
                           std::to_string(scheduledNs), std::to_string(apiStartNs),
                           std::to_string(nowNs()), std::to_string(sendNs), "", "", "",
                           "", "0", publicationName.toUri(), "rejected", e.what()});
                continue;
              }
              catch (...) {
                state->admissionFailed.store(true, std::memory_order_relaxed);
                ++failedTotal;
                if (measured) {
                  ++failedMeasured;
                }
                csv.write({"admission", std::to_string(seq), phaseName(measured),
                           std::to_string(scheduledNs), std::to_string(apiStartNs),
                           std::to_string(nowNs()), std::to_string(sendNs), "", "", "",
                           "", "0", publicationName.toUri(), "rejected",
                           "unknown exception"});
                continue;
              }

              state->admitted.store(true, std::memory_order_relaxed);
              ++admittedTotal;
              if (measured) {
                ++admittedMeasured;
              }
              csv.write({"admission", std::to_string(seq), phaseName(measured),
                         std::to_string(scheduledNs), std::to_string(apiStartNs),
                         std::to_string(nowNs()), std::to_string(sendNs), "", "", "",
                         "", "0", publicationName.toUri(), "admitted", ""});
            }
          }
          catch (...) {
            publisherError = std::current_exception();
            abort.store(true, std::memory_order_relaxed);
            io.stop();
          }
        });
      }

      waitUntilOrAborted(schedule.commonEndNs, abort);
    }
    catch (...) {
      setupError = std::current_exception();
      abort.store(true, std::memory_order_relaxed);
    }

    abort.store(true, std::memory_order_relaxed);
    if (publisherThread.joinable()) {
      publisherThread.join();
    }
    io.stop();
    if (faceThread.joinable()) {
      faceThread.join();
    }
    applicationWorkGuard.reset();
    applicationIo.stop();
    if (applicationThread.joinable()) {
      applicationThread.join();
    }

    const uint64_t finishedNs = nowNs();
    uint64_t publicationTimeoutsMeasured = 0;
    uint64_t unresolvedMeasured = 0;

    if (producer) {
      for (const auto& state : publications) {
        if (!state || !state->measured || !state->admitted.load(std::memory_order_relaxed)) {
          continue;
        }

        const bool done = state->callbackDone.load(std::memory_order_relaxed);
        const uint64_t callbackNs = state->callbackNs.load(std::memory_order_relaxed);
        const uint64_t librarySeq = state->librarySeq.load(std::memory_order_relaxed);
        uint64_t referenceNs = done ? callbackNs : finishedNs;
        const uint64_t elapsed = referenceNs >= state->apiStartNs
                                   ? referenceNs - state->apiStartNs
                                   : 0;

        if (done) {
          if (elapsed >= PUBLICATION_TIMEOUT_NS) {
            ++publicationTimeoutsMeasured;
            csv.write({"timeout", std::to_string(state->seq), "measured",
                       std::to_string(state->scheduledNs),
                       std::to_string(state->apiStartNs), "",
                       std::to_string(state->sendNs), std::to_string(librarySeq),
                       std::to_string(callbackNs), "", std::to_string(elapsed), "0",
                       "", "timeout", "callback after 5 seconds"});
          }
        }
        else if (elapsed >= PUBLICATION_TIMEOUT_NS) {
          ++publicationTimeoutsMeasured;
          csv.write({"timeout", std::to_string(state->seq), "measured",
                     std::to_string(state->scheduledNs),
                     std::to_string(state->apiStartNs), "",
                     std::to_string(state->sendNs), "", "", "",
                     std::to_string(elapsed), "0", "", "timeout",
                     "no callback within 5 seconds"});
        }
        else {
          ++unresolvedMeasured;
          csv.write({"unresolved", std::to_string(state->seq), "measured",
                     std::to_string(state->scheduledNs),
                     std::to_string(state->apiStartNs), "",
                     std::to_string(state->sendNs), "", "", "",
                     std::to_string(elapsed), "0", "", "unresolved",
                     "no callback before shutdown"});
        }
      }
    }

    SVSPubSub::PublicationPreparationStats preparationStats;
    if (pubsub) {
      preparationStats = pubsub->getPublicationPreparationStats();
    }

    // All publishers have stopped and the Face and application threads have been
    // stopped and joined.
    pubsub.reset();

    std::sort(latencyNs.begin(), latencyNs.end());
    const uint64_t p50 = percentile(latencyNs, 0.50);
    const uint64_t p95 = percentile(latencyNs, 0.95);
    const uint64_t p99 = percentile(latencyNs, 0.99);

    jsonOut << std::fixed << std::setprecision(3);
    jsonOut << "{\n";
    jsonOut << "  \"self\": \"" << jsonEscape(args.self) << "\",\n";
    jsonOut << "  \"remote\": \"" << jsonEscape(args.remote) << "\",\n";
    jsonOut << "  \"role\": \"" << (producer ? "producer" : "receiver") << "\",\n";
    jsonOut << "  \"application_callbacks_separate\": true,\n";
    jsonOut << "  \"pacer_realtime_requested\": "
            << (pacerRealtimeRequested ? "true" : "false") << ",\n";
    jsonOut << "  \"pacer_policy\": " << pacerPolicy << ",\n";
    jsonOut << "  \"pacer_priority\": " << pacerPriority << ",\n";
    jsonOut << "  \"rate\": " << args.rate << ",\n";
    jsonOut << "  \"remote_rate\": " << args.remoteRate << ",\n";
    jsonOut << "  \"start_ns\": " << schedule.startNs << ",\n";
    jsonOut << "  \"warmup_s\": " << args.warmup << ",\n";
    jsonOut << "  \"duration_s\": " << args.duration << ",\n";
    jsonOut << "  \"drain_s\": " << args.drain << ",\n";
    jsonOut << "  \"payload_bytes\": " << args.payload << ",\n";
    jsonOut << "  \"publication_fetch_window\": " << options.publicationFetchWindow << ",\n";
    jsonOut << "  \"mapping_budget_bytes\": " << options.maxApplicationParametersSize << ",\n";
    jsonOut << "  \"suppress_ms\": " << args.suppressMs << ",\n";
    jsonOut << "  \"batch_ms\": " << args.batchMs << ",\n";
    jsonOut << "  \"sync_prefix\": \"/bench/sync\",\n";
    jsonOut << "  \"schedule\": {\n";
    jsonOut << "    \"total_slots\": " << schedule.totalSlots << ",\n";
    jsonOut << "    \"warmup_slots\": " << schedule.warmupSlots << ",\n";
    jsonOut << "    \"offered_measured_slots\": " << schedule.measuredSlots << ",\n";
    jsonOut << "    \"measure_start_ns\": " << schedule.measureStartNs << ",\n";
    jsonOut << "    \"measure_end_ns\": " << schedule.measureEndNs << ",\n";
    jsonOut << "    \"common_end_ns\": " << schedule.commonEndNs << "\n";
    jsonOut << "  },\n";
    jsonOut << "  \"offered_measured_slots\": " << schedule.measuredSlots << ",\n";
    jsonOut << "  \"attempted_total\": " << attemptedTotal.load() << ",\n";
    jsonOut << "  \"attempted_measured\": " << attemptedMeasured.load() << ",\n";
    jsonOut << "  \"admitted_total\": " << admittedTotal.load() << ",\n";
    jsonOut << "  \"admitted_measured\": " << admittedMeasured.load() << ",\n";
    jsonOut << "  \"failed_admissions_total\": " << failedTotal.load() << ",\n";
    jsonOut << "  \"failed_admissions_measured\": " << failedMeasured.load() << ",\n";
    jsonOut << "  \"callback_failures_total\": " << callbackErrorsTotal.load() << ",\n";
    jsonOut << "  \"callback_failures_measured\": " << callbackErrorsMeasured.load() << ",\n";
    jsonOut << "  \"late_send_attempts_measured\": "
            << lateAttemptsMeasured.load() << ",\n";
    jsonOut << "  \"publication_timeout_ns\": " << PUBLICATION_TIMEOUT_NS << ",\n";
    jsonOut << "  \"publication_timeouts_measured\": "
            << publicationTimeoutsMeasured << ",\n";
    jsonOut << "  \"unresolved_measured\": " << unresolvedMeasured << ",\n";
    jsonOut << "  \"bootstrap_time\": " << bootstrapTime << ",\n";
    jsonOut << "  \"sync_callback_enabled\": true,\n";
    jsonOut << "  \"sync_callback_invocations\": "
            << syncCallbackInvocations << ",\n";
    jsonOut << "  \"sync_rows\": " << syncRows << ",\n";
    jsonOut << "  \"sync_rows_rejected\": " << syncRowsRejected << ",\n";
    jsonOut << "  \"callbacks_total\": " << callbacksTotal << ",\n";
    jsonOut << "  \"warmup_delivered\": " << warmupDelivered << ",\n";
    jsonOut << "  \"valid_delivered_total\": " << validTotal << ",\n";
    jsonOut << "  \"delivered_measured\": " << deliveredMeasured << ",\n";
    jsonOut << "  \"duplicate_total\": " << duplicateTotal << ",\n";
    jsonOut << "  \"duplicate_measured\": " << duplicateMeasured << ",\n";
    jsonOut << "  \"invalid_total\": " << invalidTotal << ",\n";
    jsonOut << "  \"invalid_measured\": " << invalidMeasured << ",\n";
    jsonOut << "  \"over_deadline_measured\": " << overDeadlineMeasured << ",\n";
    jsonOut << "  \"over_deadline_definition\": "
               "\"valid measured delivery more than 5 seconds after API start\",\n";
    jsonOut << "  \"expected_max_seq\": " << schedule.totalSlots << ",\n";
    jsonOut << "  \"library_publication_failures\": "
            << preparationStats.failed << ",\n";
    jsonOut << "  \"library_publication_cancelled\": "
            << preparationStats.cancelled << ",\n";
    jsonOut << "  \"library_publication_outstanding\": "
            << preparationStats.outstanding << ",\n";
    jsonOut << "  \"latency_ns\": {\n";
    jsonOut << "    \"count\": " << latencyNs.size() << ",\n";
    jsonOut << "    \"p50\": " << p50 << ",\n";
    jsonOut << "    \"p95\": " << p95 << ",\n";
    jsonOut << "    \"p99\": " << p99 << ",\n";
    jsonOut << "    \"min\": " << (latencyNs.empty() ? 0 : latencyNs.front()) << ",\n";
    jsonOut << "    \"max\": " << (latencyNs.empty() ? 0 : latencyNs.back()) << ",\n";
    jsonOut << "    \"unit\": \"ns\"\n";
    jsonOut << "  },\n";
    jsonOut << "  \"p50_ns\": " << p50 << ",\n";
    jsonOut << "  \"p95_ns\": " << p95 << ",\n";
    jsonOut << "  \"p99_ns\": " << p99 << "\n";
    jsonOut << "}\n";
    jsonOut.close();
    if (!jsonOut) {
      throw std::runtime_error("failed to write JSON output: " + args.out);
    }

    std::cout << "RESULT role=" << (producer ? "producer" : "receiver")
              << " attempted_measured=" << attemptedMeasured.load()
              << " admitted_measured=" << admittedMeasured.load()
              << " delivered_measured=" << deliveredMeasured
              << " p50_ns=" << p50 << " p95_ns=" << p95 << " p99_ns=" << p99
              << std::endl;

    if (setupError) {
      std::rethrow_exception(setupError);
    }
    if (publisherError) {
      std::rethrow_exception(publisherError);
    }
    if (faceError) {
      std::rethrow_exception(faceError);
    }
    if (applicationError) {
      std::rethrow_exception(applicationError);
    }
    return 0;
  }
  catch (const std::exception& e) {
    std::cerr << "svs-rate: " << e.what() << std::endl;
    return 1;
  }
  catch (...) {
    std::cerr << "svs-rate: unknown fatal error" << std::endl;
    return 1;
  }
}
