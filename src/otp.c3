/*
 *   SPDX-License-Identifier: Apache-2.0
 *   Copyright 2026-2027 Judah Jeevan Legy (JudahJL)
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 */
module otp;
import std::encoding;
import std::hash;
import std::time;
import std::net::url;

excuse {
  NOT_OTPAUTH_URI,
  INCORRECT_DIGITS_RECEIVED,
  INVALID_HASH_ALGORITHM,
  INVALID_OTP_TYPE,
  DUPLICATE_PARAMS,
  MISSING_SECRET,
  INVALID_SECRET,
  MISSING_COUNTER,
  INVALID_COUNTER,
  INVALID_PERIOD,
  INVALID_DIGITS,
  INVALID_TIMESTAMP,
}

struct OtpResult {
  uint otp;
  uint digits;
}

fn OtpResult? get_otp_from_uri(Allocator allocator, String uri) {
  if (uri.len <= 0) return NOT_OTPAUTH_URI~;

  Url? otp = url::parse(allocator, uri);
  if (catch err = otp) return NOT_OTPAUTH_URI~;
  defer {
    if (otp.query.ptr != null && otp.query.len > 0) {
      mem::clear(otp.query.ptr, otp.query.len, $is_volatile: true);
    }
    otp.free();
  }

  if (otp.scheme.compare_to_ignore_case(
    "otpauth"
  ) != 0) return NOT_OTPAUTH_URI~;

  UrlQueryValues params = url::parse_query(allocator, otp.query);
  defer {
    params.@each_entry(; entry) {
      foreach (&secret : entry.value) {
        if (secret.ptr != null && secret.len > 0) {
          mem::clear(secret.ptr, secret.len, $is_volatile: true);
        }
      };
    };
    params.free();
  }

  String[*] keys = {
    "algorithm",
    "digits",
    "counter",
    "period",
    "issuer",
    "secret"
  };
  params.@each_entry(; entry) {
    if (array::contains(keys, entry.key)) {
      if (entry.value.len() != 1) return DUPLICATE_PARAMS~;
    }
  };

  UrlQueryValueList p_secret = params.get("secret") ?? MISSING_SECRET~!;

  String secret = decode_secret(allocator, p_secret[0])!;
  defer {
    if (secret.ptr != null && secret.len > 0) {
      mem::clear(secret.ptr, secret.len, $is_volatile: true);
    }
    secret.free(allocator);
  }
  if (secret.len == 0) return INVALID_SECRET~;

  UrlQueryValueList? p_digits = params.get("digits");
  String s_digits             = p_digits[0] ?? "6";
  uint digits                 = s_digits.to_uint() ?? INVALID_DIGITS~!;

  if (digits != 6 && digits != 8) return INCORRECT_DIGITS_RECEIVED~;

  UrlQueryValueList? p_algorithm = params.get("algorithm");
  String algo                    = p_algorithm[0] ?? "sha1";

  switch {
    case otp.host.compare_to_ignore_case("totp") == 0:
      UrlQueryValueList? p_period = params.get("period");
      String period_s             = p_period[0] ?? "30";
      return get_totp(
        algo,
        secret,
        period_s.to_uint() ?? INVALID_PERIOD~!,
        digits
      );

    case otp.host.compare_to_ignore_case("hotp") == 0:
      UrlQueryValueList p_counter = params.get("counter") ?? MISSING_COUNTER~!;
      return get_hotp(
        algo,
        secret,
        p_counter[0].to_ulong() ?? INVALID_COUNTER~!,
        digits
      );

    default:
      return INVALID_OTP_TYPE~;
  }
}

fn String? decode_secret(Allocator allocator, String secret_to_decode) {
  base32::Base32Alphabet alphabet = base32::STANDARD;

  for (uint i = 0; i < 26; i++) {
    alphabet.reverse['a' + i] = alphabet.reverse['A' + i];
  }

  String secret;
  if (try decoded = base32::decode(
    allocator,
    secret_to_decode,
    base32::NO_PAD,
    &alphabet
  )) {
    secret = (String)decoded;
  } else if (try decoded = base32::decode(
    allocator,
    secret_to_decode,
    base32::DEFAULT_PAD,
    &alphabet
  )) {
    secret = (String)decoded;
  } else {
    return INVALID_SECRET~;
  }
  return secret;
}

fn OtpResult? get_hotp(String algo, String secret, ulong counter, uint digits) {
  char[8] counter_bytes @noinit;

  foreach_r (&b : counter_bytes) {
    *b = (char)(counter & 0xFF);
    counter >>= 8;
  }

  uint modulo @noinit;
  switch (digits) {
    case 6:  modulo = 1_000_000;
    case 8:  modulo = 100_000_000;
    default: return INCORRECT_DIGITS_RECEIVED~;
  }

  char[sha512::HASH_SIZE] h @noinit;
  int len @noinit;
  defer mem::clear(&h[0], sha512::HASH_SIZE, $is_volatile: true);

  switch {
    case algo.compare_to_ignore_case("sha1") == 0:
      len = sha1::HASH_BYTES;
      h[:len] = sha1::hmac(secret, &counter_bytes)[:len];

    case algo.compare_to_ignore_case("sha256") == 0:
      len = sha256::HASH_SIZE;
      h[:len] = sha256::hmac(secret, &counter_bytes)[:len];

    case algo.compare_to_ignore_case("sha512") == 0:
      len = sha512::HASH_SIZE;
      h[:len] = sha512::hmac(secret, &counter_bytes)[:len];

    default:
      return INVALID_HASH_ALGORITHM~;
  }

  return { dynamic_truncation(h[:len]) % modulo, digits };
}

<*
 @require h.len == hash::sha1::HASH_BYTES || h.len == hash::sha256::HASH_SIZE || h.len == hash::sha512::HASH_SIZE
*>
fn uint dynamic_truncation(char[] h) {
  int offset    = h[h.len - 1] & 0xF;
  uint bin_code = ((uint)(h[offset] & 0x7F) << 24) | ((uint)h[offset + 1] << 16)
    | ((uint)h[offset + 2] << 8)
    | (uint)h[offset + 3];
  return bin_code;
}

fn OtpResult? get_totp_at(
  String algo,
  String secret,
  Time timestamp,
  uint period,
  uint digits
) {
  if (period == 0) return INVALID_PERIOD~;

  double time_sec = timestamp.to_seconds();
  if (time_sec < 0) return INVALID_TIMESTAMP~;

  ulong frame = (ulong)time_sec / period;
  return get_hotp(algo, secret, frame, digits);
}

fn OtpResult? get_totp(String algo, String secret, uint period, uint digits) {
  Time timestamp = time::now();
  return get_totp_at(algo, secret, timestamp, period, digits);
}
