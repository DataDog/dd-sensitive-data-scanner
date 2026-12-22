mod aba_rtn_checksum;
mod atlassian_token_checksum;
mod australian_medicare_checksum;
mod australian_tfn_checksum;
mod austrian_ssn_checksum;
mod belgium_national_register_checksum;
mod brazilian_cnpj_checksum;
mod brazilian_cpf_checksum;
mod btc_checksum;
mod bulgarian_egn_checksum;
pub(crate) mod chained_step;
mod chinese_id_checksum;
mod coordination_number_checksum;
mod czech_tin_checksum;
mod dutch_bsn_checksum;
mod dutch_passport_checksum;
mod entropy;
mod estonia_personal_code_checksum;
mod ethereum_checksum;
mod finnish_hetu_checksum;
mod france_nif_checksum;
mod france_ssn_checksum;
mod german_ids_checksum;
mod german_svnr_checksum;
mod github_token_checksum;
mod greece_amka_checksum;
mod greece_tin_checksum;
mod hungarian_tin_checksum;
mod iban_checker;
mod irish_pps_checksum;
mod iso_7064_checksum;
mod italian_national_id_checksum;
mod japan_corporate_number_checksum;
mod japan_driving_license_checksum;
mod japan_my_number_checksum;
pub mod jwt_claims_validator;
mod jwt_expiration_checker;
mod latvia_national_id_checksum;
mod lithuanian_personal_identification_number_checksum;
mod luhn_checksum;
mod luxembourg_individual_nin_checksum;
mod monero_address;
mod nano_address_checksum;
mod nhs_check_digit;
mod nir_checksum;
mod non_hex_checker;
#[cfg(feature = "token-efficiency-checker")]
mod non_hex_plus_token_efficiency_checker;
mod polish_national_id_checksum;
mod polish_nip_checksum;
mod portuguese_tax_id_checksum;
mod rodne_cislo_checksum;
mod romanian_personal_numeric_code;
mod singapore_nric_checksum;
mod slovenia_tin_checksum;
mod slovenian_pin_checksum;
mod spain_dni_checksum;
mod spanish_nuss_checksum;
mod sweden_pin_checksum;
mod thai_national_id_checksum;
#[cfg(feature = "token-efficiency-checker")]
mod token_efficiency;
mod uk_nino_format_check;
mod uk_trn_checksum;
mod us_dea_checksum;
mod us_npi_checksum;
mod verhoeff_checksum;
mod vin_checksum;

#[cfg(test)]
pub use jwt_expiration_checker::generate_jwt;

use crate::scanner::regex_rule::config::{
    DefaultResponse, SecondaryValidator, ValidatorConfig, ValidatorKind,
};
pub use crate::secondary_validation::aba_rtn_checksum::AbaRtnChecksum;
pub use crate::secondary_validation::atlassian_token_checksum::AtlassianTokenChecksum;
pub use crate::secondary_validation::australian_medicare_checksum::AustralianMedicareChecksum;
pub use crate::secondary_validation::australian_tfn_checksum::AustralianTfnChecksum;
pub use crate::secondary_validation::austrian_ssn_checksum::AustrianSSNChecksum;
pub use crate::secondary_validation::belgium_national_register_checksum::BelgiumNationalRegisterChecksum;
pub use crate::secondary_validation::brazilian_cnpj_checksum::BrazilianCnpjChecksum;
pub use crate::secondary_validation::brazilian_cpf_checksum::BrazilianCpfChecksum;
pub use crate::secondary_validation::btc_checksum::BtcChecksum;
pub use crate::secondary_validation::bulgarian_egn_checksum::BulgarianEGNChecksum;
use crate::secondary_validation::chained_step::{
    ChainCompileError, ChainOutcome, CompiledChain, compile_chain,
};
pub use crate::secondary_validation::chinese_id_checksum::ChineseIdChecksum;
pub use crate::secondary_validation::coordination_number_checksum::CoordinationNumberChecksum;
pub use crate::secondary_validation::czech_tin_checksum::CzechTaxIdentificationNumberChecksum;
pub use crate::secondary_validation::dutch_bsn_checksum::DutchBsnChecksum;
pub use crate::secondary_validation::dutch_passport_checksum::DutchPassportChecksum;
pub use crate::secondary_validation::entropy::EntropyCheck;
pub use crate::secondary_validation::estonia_personal_code_checksum::EstoniaPersonalCodeChecksum;
pub use crate::secondary_validation::ethereum_checksum::EthereumChecksum;
pub use crate::secondary_validation::finnish_hetu_checksum::FinnishHetuChecksum;
use crate::secondary_validation::france_nif_checksum::FranceNifChecksum;
pub use crate::secondary_validation::france_ssn_checksum::FranceSsnChecksum;
pub use crate::secondary_validation::german_ids_checksum::GermanIdsChecksum;
pub use crate::secondary_validation::german_svnr_checksum::GermanSvnrChecksum;
pub use crate::secondary_validation::github_token_checksum::GithubTokenChecksum;
pub use crate::secondary_validation::greece_amka_checksum::GreeceAmkaChecksum;
pub use crate::secondary_validation::greece_tin_checksum::GreekTinChecksum;
pub use crate::secondary_validation::hungarian_tin_checksum::HungarianTinChecksum;
pub use crate::secondary_validation::iban_checker::IbanChecker;
pub use crate::secondary_validation::irish_pps_checksum::IrishPpsChecksum;
pub use crate::secondary_validation::iso_7064_checksum::{
    Mod11_2checksum, Mod11_10checksum, Mod27_26checksum, Mod37_2checksum, Mod37_36checksum,
    Mod97_10checksum, Mod661_26checksum, Mod1271_36Checksum,
};
pub use crate::secondary_validation::italian_national_id_checksum::ItalianNationalIdChecksum;
pub use crate::secondary_validation::japan_corporate_number_checksum::JapanCorporateNumberChecksum;
pub use crate::secondary_validation::japan_driving_license_checksum::JapanDrivingLicenseChecksum;
pub use crate::secondary_validation::japan_my_number_checksum::JapanMyNumberChecksum;
pub use crate::secondary_validation::jwt_claims_validator::JwtClaimsValidator;
pub use crate::secondary_validation::jwt_expiration_checker::JwtExpirationChecker;
pub use crate::secondary_validation::latvia_national_id_checksum::LatviaNationalIdChecksum;
use crate::secondary_validation::lithuanian_personal_identification_number_checksum::LithuanianPersonalIdentificationNumberChecksum;
pub use crate::secondary_validation::luhn_checksum::LuhnChecksum;
pub use crate::secondary_validation::luxembourg_individual_nin_checksum::LuxembourgIndividualNINChecksum;
pub use crate::secondary_validation::monero_address::MoneroAddress;
pub use crate::secondary_validation::nano_address_checksum::NanoAddressChecksum;
pub use crate::secondary_validation::nhs_check_digit::NhsCheckDigit;
pub use crate::secondary_validation::nir_checksum::NirChecksum;
pub use crate::secondary_validation::non_hex_checker::NonHexChecker;
#[cfg(feature = "token-efficiency-checker")]
pub use crate::secondary_validation::non_hex_plus_token_efficiency_checker::NonHexPlusTokenEfficiencyChecker;
pub use crate::secondary_validation::polish_national_id_checksum::PolishNationalIdChecksum;
pub use crate::secondary_validation::polish_nip_checksum::PolishNipChecksum;
pub use crate::secondary_validation::portuguese_tax_id_checksum::PortugueseTaxIdChecksum;
pub use crate::secondary_validation::rodne_cislo_checksum::RodneCisloNumberChecksum;
pub use crate::secondary_validation::romanian_personal_numeric_code::RomanianPersonalNumericCode;
pub use crate::secondary_validation::singapore_nric_checksum::SingaporeNricChecksum;
pub use crate::secondary_validation::slovenia_tin_checksum::SloveniaTinChecksum;
pub use crate::secondary_validation::slovenian_pin_checksum::SlovenianPINChecksum;
pub use crate::secondary_validation::spain_dni_checksum::SpanishDniChecksum;
pub use crate::secondary_validation::spanish_nuss_checksum::SpanishNussChecksum;
pub use crate::secondary_validation::sweden_pin_checksum::SwedenPINChecksum;
pub use crate::secondary_validation::thai_national_id_checksum::ThaiNationalIdChecksum;
#[cfg(feature = "token-efficiency-checker")]
pub use crate::secondary_validation::token_efficiency::TokenEfficiencyCheck;
pub use crate::secondary_validation::uk_nino_format_check::UkNinoFormatCheck;
pub use crate::secondary_validation::uk_trn_checksum::UkTrnChecksum;
pub use crate::secondary_validation::us_dea_checksum::UsDeaChecksum;
pub use crate::secondary_validation::us_npi_checksum::UsNpiChecksum;
pub use crate::secondary_validation::verhoeff_checksum::VerhoeffChecksum;
pub use crate::secondary_validation::vin_checksum::VinChecksum;

use std::str::Chars;
use std::sync::Arc;

pub trait Validator: Send + Sync {
    fn is_valid_match(&self, regex_match: &str) -> bool;
}

fn get_previous_digit(chars: &mut Chars<'_>) -> Option<u32> {
    while let Some(char) = chars.next_back() {
        if let Some(digit) = char.to_digit(10) {
            return Some(digit);
        }
    }
    None
}
fn get_next_digit(chars: &mut Chars<'_>) -> Option<u32> {
    for char in chars.by_ref() {
        if let Some(digit) = char.to_digit(10) {
            return Some(digit);
        }
    }
    None
}

/// Sum all the digits from a number
#[inline]
fn sum_all_digits(digits: u32) -> u32 {
    let mut sum = 0;
    let mut num = digits;
    while num > 0 {
        sum += num % 10;
        num /= 10;
    }
    sum
}

/// Validates a checksum using modulo 11 algorithm with configurable weights and edge case handling
pub(crate) fn validate_mod11_weighted_checksum<F>(
    regex_match: &str,
    weights: &[u32],
    edge_case_handler: F,
) -> bool
where
    F: Fn(u32) -> Option<u32>,
{
    let mut chars = regex_match.chars();
    let mut sum: u32 = 0;

    for &weight in weights {
        let digit = match get_next_digit(&mut chars) {
            Some(d) => d,
            None => return false,
        };
        sum += digit * weight;
    }

    let actual_checksum = match get_next_digit(&mut chars) {
        Some(d) => d,
        None => return false,
    };

    if get_next_digit(&mut chars).is_some() {
        return false; // too many digits
    }

    let remainder = sum % 11;
    match edge_case_handler(remainder) {
        Some(expected_checksum) => expected_checksum == actual_checksum,
        None => false,
    }
}

struct ConstantValidator(bool);

impl Validator for ConstantValidator {
    fn is_valid_match(&self, _regex_match: &str) -> bool {
        self.0
    }
}

fn constant_validator(default_response: DefaultResponse) -> Arc<dyn Validator> {
    Arc::new(ConstantValidator(default_response.is_valid_match()))
}

struct ChainedStepValidator {
    chain: CompiledChain,
    default_response: DefaultResponse,
}

impl Validator for ChainedStepValidator {
    fn is_valid_match(&self, regex_match: &str) -> bool {
        match self.chain.evaluate(regex_match) {
            ChainOutcome::Valid => true,
            ChainOutcome::Invalid => false,
            ChainOutcome::Error => self.default_response.is_valid_match(),
        }
    }
}

/// A chain is the only validator that can fail to parse, so it can't be loaded without a
/// `default_response`. A chain this runtime can't interpret, including one written for a newer
/// version, follows its `default_response`, like an unknown validator type. A chain without a
/// usable version is a broken format rather than a newer one, so it disables the rule.
fn compile_chained_step_validator(
    config: &serde_json::Value,
    default_response: Option<DefaultResponse>,
) -> Option<Arc<dyn Validator>> {
    let default_response = default_response?;
    match compile_chain(config) {
        Ok(chain) => Some(Arc::new(ChainedStepValidator {
            chain,
            default_response,
        })),
        Err(ChainCompileError::Fallback { .. } | ChainCompileError::FutureVersion { .. }) => {
            Some(constant_validator(default_response))
        }
        Err(ChainCompileError::MissingVersion | ChainCompileError::InvalidVersion) => None,
    }
}

impl ValidatorConfig {
    /// `None` when this runtime can't evaluate the validator and there is no `default_response` to
    /// stand in for it: the rule must then be disabled.
    pub fn compile(&self) -> Option<Arc<dyn Validator>> {
        match &self.validator {
            ValidatorKind::Known(validator) => validator.compile(self.default_response),
            ValidatorKind::Unsupported { .. } => self.default_response.map(constant_validator),
        }
    }
}

impl SecondaryValidator {
    /// `default_response` is only consulted by validators that can fail to load (see
    /// [`ValidatorConfig::compile`]); `None` means the rule must be disabled.
    pub fn compile(&self, default_response: Option<DefaultResponse>) -> Option<Arc<dyn Validator>> {
        let validator: Arc<dyn Validator> = match self {
            SecondaryValidator::AbaRtnChecksum => Arc::new(AbaRtnChecksum),
            SecondaryValidator::AtlassianTokenChecksum => Arc::new(AtlassianTokenChecksum),
            SecondaryValidator::AustralianMedicareChecksum => Arc::new(AustralianMedicareChecksum),
            SecondaryValidator::AustralianTfnChecksum => Arc::new(AustralianTfnChecksum),
            SecondaryValidator::AustrianSSNChecksum => Arc::new(AustrianSSNChecksum),
            SecondaryValidator::BelgiumNationalRegisterChecksum => {
                Arc::new(BelgiumNationalRegisterChecksum)
            }
            SecondaryValidator::BrazilianCnpjChecksum => Arc::new(BrazilianCnpjChecksum),
            SecondaryValidator::BrazilianCpfChecksum => Arc::new(BrazilianCpfChecksum),
            SecondaryValidator::BtcChecksum => Arc::new(BtcChecksum),
            SecondaryValidator::BulgarianEGNChecksum => Arc::new(BulgarianEGNChecksum),
            SecondaryValidator::ChainedStepValidator { config } => {
                return compile_chained_step_validator(config, default_response);
            }
            SecondaryValidator::ChineseIdChecksum => Arc::new(ChineseIdChecksum),
            SecondaryValidator::CoordinationNumberChecksum => Arc::new(CoordinationNumberChecksum),
            SecondaryValidator::CzechPersonalIdentificationNumberChecksum => {
                Arc::new(RodneCisloNumberChecksum)
            }
            SecondaryValidator::CzechTaxIdentificationNumberChecksum => {
                Arc::new(CzechTaxIdentificationNumberChecksum)
            }
            SecondaryValidator::DutchBsnChecksum => Arc::new(DutchBsnChecksum),
            SecondaryValidator::DutchPassportChecksum => Arc::new(DutchPassportChecksum),
            SecondaryValidator::EntropyCheck => Arc::new(EntropyCheck),
            SecondaryValidator::EstoniaPersonalCodeChecksum => {
                Arc::new(EstoniaPersonalCodeChecksum)
            }
            SecondaryValidator::EthereumChecksum => Arc::new(EthereumChecksum),
            SecondaryValidator::FinnishHetuChecksum => Arc::new(FinnishHetuChecksum),
            SecondaryValidator::FranceNifChecksum => Arc::new(FranceNifChecksum),
            SecondaryValidator::FranceSsnChecksum => Arc::new(FranceSsnChecksum),
            SecondaryValidator::GermanIdsChecksum => Arc::new(GermanIdsChecksum),
            SecondaryValidator::GermanSvnrChecksum => Arc::new(GermanSvnrChecksum),
            SecondaryValidator::GithubTokenChecksum => Arc::new(GithubTokenChecksum),
            SecondaryValidator::GreeceAmkaChecksum => Arc::new(GreeceAmkaChecksum),
            SecondaryValidator::GreekTinChecksum => Arc::new(GreekTinChecksum),
            SecondaryValidator::HungarianTinChecksum => Arc::new(HungarianTinChecksum),
            SecondaryValidator::IbanChecker => Arc::new(IbanChecker),
            SecondaryValidator::IrishPpsChecksum => Arc::new(IrishPpsChecksum),
            SecondaryValidator::ItalianNationalIdChecksum => Arc::new(ItalianNationalIdChecksum),
            SecondaryValidator::JapanMyNumberChecksum => Arc::new(JapanMyNumberChecksum),
            SecondaryValidator::JapanCorporateNumberChecksum => {
                Arc::new(JapanCorporateNumberChecksum)
            }
            SecondaryValidator::JapanDrivingLicenseChecksum => {
                Arc::new(JapanDrivingLicenseChecksum)
            }
            SecondaryValidator::JwtClaimsValidator { config } => {
                Arc::new(JwtClaimsValidator::new(config.clone()))
            }
            SecondaryValidator::JwtExpirationChecker => Arc::new(JwtExpirationChecker),
            SecondaryValidator::LatviaNationalIdChecksum => Arc::new(LatviaNationalIdChecksum),
            SecondaryValidator::LithuanianPersonalIdentificationNumberChecksum => {
                Arc::new(LithuanianPersonalIdentificationNumberChecksum)
            }
            SecondaryValidator::LuhnChecksum => Arc::new(LuhnChecksum),
            SecondaryValidator::LuxembourgIndividualNINChecksum => {
                Arc::new(LuxembourgIndividualNINChecksum)
            }
            SecondaryValidator::Mod11_10checksum => Arc::new(Mod11_10checksum),
            SecondaryValidator::Mod11_2checksum => Arc::new(Mod11_2checksum),
            SecondaryValidator::Mod1271_36Checksum => Arc::new(Mod1271_36Checksum),
            SecondaryValidator::Mod27_26checksum => Arc::new(Mod27_26checksum),
            SecondaryValidator::Mod37_2checksum => Arc::new(Mod37_2checksum),
            SecondaryValidator::Mod37_36checksum => Arc::new(Mod37_36checksum),
            SecondaryValidator::Mod661_26checksum => Arc::new(Mod661_26checksum),
            SecondaryValidator::Mod97_10checksum => Arc::new(Mod97_10checksum),
            SecondaryValidator::MoneroAddress => Arc::new(MoneroAddress),
            SecondaryValidator::NanoAddressChecksum => Arc::new(NanoAddressChecksum),
            SecondaryValidator::NhsCheckDigit => Arc::new(NhsCheckDigit),
            SecondaryValidator::NirChecksum => Arc::new(NirChecksum),
            SecondaryValidator::NonHexChecker => Arc::new(NonHexChecker),
            #[cfg(feature = "token-efficiency-checker")]
            SecondaryValidator::NonHexPlusTokenEfficiencyChecker => {
                Arc::new(NonHexPlusTokenEfficiencyChecker::new())
            }
            SecondaryValidator::PolishNationalIdChecksum => Arc::new(PolishNationalIdChecksum),
            SecondaryValidator::PolishNipChecksum => Arc::new(PolishNipChecksum),
            SecondaryValidator::PortugueseTaxIdChecksum => Arc::new(PortugueseTaxIdChecksum),
            SecondaryValidator::RodneCisloNumberChecksum => Arc::new(RodneCisloNumberChecksum),
            SecondaryValidator::RomanianPersonalNumericCode => {
                Arc::new(RomanianPersonalNumericCode)
            }
            SecondaryValidator::SingaporeNricChecksum => Arc::new(SingaporeNricChecksum),
            SecondaryValidator::SlovenianPINChecksum => Arc::new(SlovenianPINChecksum),
            SecondaryValidator::SloveniaTinChecksum => Arc::new(SloveniaTinChecksum),
            SecondaryValidator::SpanishDniChecksum => Arc::new(SpanishDniChecksum),
            SecondaryValidator::SpanishNussChecksum => Arc::new(SpanishNussChecksum),
            SecondaryValidator::SwedenPINChecksum => Arc::new(SwedenPINChecksum),
            SecondaryValidator::ThaiNationalIdChecksum => Arc::new(ThaiNationalIdChecksum),
            #[cfg(feature = "token-efficiency-checker")]
            SecondaryValidator::TokenEfficiencyCheck => Arc::new(TokenEfficiencyCheck::new()),
            SecondaryValidator::UkNinoFormatCheck => Arc::new(UkNinoFormatCheck),
            SecondaryValidator::UkTrnChecksum => Arc::new(UkTrnChecksum),
            SecondaryValidator::UsDeaChecksum => Arc::new(UsDeaChecksum),
            SecondaryValidator::UsNpiChecksum => Arc::new(UsNpiChecksum),
            SecondaryValidator::VerhoeffChecksum => Arc::new(VerhoeffChecksum),
            SecondaryValidator::VinChecksum => Arc::new(VinChecksum),
        };
        Some(validator)
    }
}
