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

#include "security-options.hpp"

#include <map>

namespace ndn::svs {

namespace {

std::shared_ptr<std::mutex>
getSigningMutex(KeyChain& keyChain)
{
  static std::mutex registryMutex;
  static std::map<KeyChain*, std::weak_ptr<std::mutex>> mutexes;
  std::lock_guard lock(registryMutex);
  for (auto it = mutexes.begin(); it != mutexes.end();) {
    if (it->second.expired())
      it = mutexes.erase(it);
    else
      ++it;
  }
  auto& entry = mutexes[&keyChain];
  if (auto mutex = entry.lock())
    return mutex;
  auto mutex = std::make_shared<std::mutex>();
  entry = mutex;
  return mutex;
}

} // namespace

KeyChainSigner::KeyChainSigner(KeyChain& keyChain)
  : m_keyChain(keyChain)
  , m_mutex(getSigningMutex(keyChain))
{
}

const SecurityOptions SecurityOptions::DEFAULT{ SecurityOptions::DEFAULT_KEYCHAIN };

BaseSigner::~BaseSigner() = default;

void
KeyChainSigner::sign(Interest& interest) const
{
  std::lock_guard<std::mutex> lock(*m_mutex);
  m_keyChain.sign(interest, signingInfo);
}

void
KeyChainSigner::sign(Data& data) const
{
  std::lock_guard<std::mutex> lock(*m_mutex);
  m_keyChain.sign(data, signingInfo);
}

SecurityOptions::SecurityOptions(KeyChain& keyChain)
{
  interestSigner = std::make_shared<KeyChainSigner>(keyChain);
  dataSigner = std::make_shared<KeyChainSigner>(keyChain);
  pubSigner = std::make_shared<KeyChainSigner>(keyChain);
  interestSigner->signingInfo.setSignedInterestFormat(security::SignedInterestFormat::V03);
}

} // namespace ndn::svs
