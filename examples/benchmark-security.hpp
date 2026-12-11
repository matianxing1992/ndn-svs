#ifndef NDN_SVS_EXAMPLES_BENCHMARK_SECURITY_HPP
#define NDN_SVS_EXAMPLES_BENCHMARK_SECURITY_HPP

#include <ndn-svs/security-options.hpp>
#include <ndn-cxx/security/validator-config.hpp>

namespace ndn::svs {

/** Use the run's certificate policy for every SVS validation boundary. */
class BenchmarkValidator final : public BaseValidator
{
public:
  BenchmarkValidator(Face& face, const std::string& schema)
    : m_validator(face)
  {
    m_validator.load(schema);
  }

  void
  validate(const Data& data, const security::DataValidationSuccessCallback& success,
           const security::DataValidationFailureCallback& failure) override
  {
    m_validator.validate(data, success, failure);
  }

  void
  validate(const Interest& interest, const security::InterestValidationSuccessCallback& success,
           const security::InterestValidationFailureCallback& failure) override
  {
    m_validator.validate(interest, success, failure);
  }

private:
  security::ValidatorConfig m_validator;
};

inline SecurityOptions
makeBenchmarkSecurity(Face& face, KeyChain& keyChain, const Name& identity,
                      const std::string& schema)
{
  const auto key = keyChain.getPib().getIdentity(identity).getDefaultKey();
  if (key.getKeyType() != KeyType::EC) {
    throw std::invalid_argument("benchmark requires an EC identity");
  }
  const auto certificate = key.getDefaultCertificate();
  SecurityOptions options(keyChain);
  for (const auto& signer : {options.interestSigner, options.dataSigner, options.pubSigner}) {
    signer->signingInfo.setSigningCertName(certificate.getName());
    signer->signingInfo.setSignedInterestFormat(security::SignedInterestFormat::V03);
  }
  options.validator = std::make_shared<BenchmarkValidator>(face, schema);
  options.encapsulatedDataValidator = options.validator;
  return options;
}

} // namespace ndn::svs

#endif // NDN_SVS_EXAMPLES_BENCHMARK_SECURITY_HPP
