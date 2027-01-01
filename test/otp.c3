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
module otp_test;
import std::encoding::base32;
import std::time;

import otp;


fn void test_decode_secret() @test => @pool() {
  String secret = otp::decode_secret(
    tmem,
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  )!!;
  test::eq(secret, "12345678901234567890");
}

fn void test_hotp() @test => @pool() {
  TestOtp[*] data = {
    { 0, { 755224, 6 }, "sha1" },
    { 0, { 287082, 6 }, "sha1" },
    { 0, { 359152, 6 }, "sha1" },
    { 0, { 969429, 6 }, "sha1" },
    { 0, { 338314, 6 }, "sha1" },
    { 0, { 254676, 6 }, "sha1" },
    { 0, { 287922, 6 }, "sha1" },
    { 0, { 162583, 6 }, "sha1" },
    { 0, { 399871, 6 }, "sha1" },
    { 0, { 520489, 6 }, "sha1" },
  };

  foreach (idx, d : data) {
    test::eq(
      otp::get_hotp(
        d.algo,
        get_secret_from_algo(d.algo),
        (ulong)idx,
        d.expected.digits
      )!!.otp,
      d.expected.otp
    );
  }
}

struct TestOtp {
  long time_in_sec;
  otp::OtpResult expected;
  String algo;
}

fn String get_secret_from_algo(String algo) {
  switch (algo) {
    case "sha1":
      return HMAC_SHA1;
    case "sha256":
      return HMAC_SHA256;

    case "sha512":
      return HMAC_SHA512;

    default:
      unreachable();
  }
}

// https://ftp.csc.fi/pub/doc/rfc/beta/errata/rfc6238.html
const String HMAC_SHA1   = "12345678901234567890";
const String HMAC_SHA256 = "12345678901234567890123456789012";
const String HMAC_SHA512 = "1234567890123456789012345678901234567890123456789012345678901234";

fn void test_totp() @test => @pool() {
  // c3fmt off
  TestOtp[*] data = {
    {          59, { 94287082, 8 }, "sha1" },
    {          59, { 46119246, 8 }, "sha256" },
    {          59, { 90693936, 8 }, "sha512" },
    {  1111111109, {  7081804, 8 }, "sha1" },
    {  1111111109, { 68084774, 8 }, "sha256" },
    {  1111111109, { 25091201, 8 }, "sha512" },
    {  1111111111, { 14050471, 8 }, "sha1" },
    {  1111111111, { 67062674, 8 }, "sha256" },
    {  1111111111, { 99943326, 8 }, "sha512" },
    {  1234567890, { 89005924, 8 }, "sha1" },
    {  1234567890, { 91819424, 8 }, "sha256" },
    {  1234567890, { 93441116, 8 }, "sha512" },
    {  2000000000, { 69279037, 8 }, "sha1" },
    {  2000000000, { 90698825, 8 }, "sha256" },
    {  2000000000, { 38618901, 8 }, "sha512" },
    { 20000000000, { 65353130, 8 }, "sha1" },
    { 20000000000, { 77737706, 8 }, "sha256" },
    { 20000000000, { 47863826, 8 }, "sha512" },
  };
  // c3fmt on

  foreach (d : data) {
    test::eq(
      otp::get_totp_at(
        d.algo,
        get_secret_from_algo(d.algo),
        ((Time)0).add_seconds(d.time_in_sec),
        30,
        d.expected.digits
      )!!.otp,
      d.expected.otp
    );
  }
}

struct TestOtpauthUriParsing {
  String fmt;
  String secret;
}

fn void test_otpauth_uri_parsing() @test => @pool() {
  String s1_nopad = base32::tencode(HMAC_SHA1, base32::NO_PAD)!!;
  String s1_lower = s1_nopad.to_lower_tcopy();
  String s256_pad = base32::tencode(HMAC_SHA256)!!;
  String s256_no  = base32::tencode(HMAC_SHA256, base32::NO_PAD)!!;
  String s512_pad = base32::tencode(HMAC_SHA512)!!;
  String s512_no  = base32::tencode(HMAC_SHA512, base32::NO_PAD)!!;

  TestOtpauthUriParsing[*] data = {
    // Minimal TOTP URI: defaults (sha1, 6 digits, 30s period) -> catches default-literal bugs
    { "otpauth://totp/Dummy?secret=%s", s1_nopad },
    // Lowercase Base32 + mixed-case scheme/host/algorithm + percent-encoded label + extra params
    {
      "OTPAUTH://ToTp/GitHub:alice%%40example.com?secret=%s&issuer=GitHub&algorithm=ShA1&digits=8&period=30",
      s1_lower
    },
    // Custom period: t=120 / period=60 => frame 2 (RFC 4226 counter 2 = 359152)
    { "otpauth://totp/CustomPeriod?secret=%s&period=60", s1_nopad },
    // SHA-256 with and without '=' padding
    {
      "otpauth://totp/Sha256Pad?secret=%s&algorithm=SHA256&digits=8",
      s256_pad
    },
    {
      "otpauth://totp/Sha256NoPad?secret=%s&algorithm=sha256&digits=6",
      s256_no
    },
    // SHA-512 with and without '=' padding
    {
      "otpauth://totp/Sha512Pad?secret=%s&algorithm=SHA512&digits=8",
      s512_pad
    },
    {
      "otpauth://totp/Sha512NoPad?secret=%s&algorithm=sha512&digits=6",
      s512_no
    },
  };

  DString temp;
  foreach (&d : data) {
    temp.clear();
    temp.appendf(d.fmt, d.secret);
    otp::get_otp_from_uri(tmem, temp.str_view())!!;
  }
}

struct TestUriError {
  String uri;
  fault expected;
}

fn void test_otpauth_uri_errors() @test => @pool() {
  String valid = base32::encode(tmem, HMAC_SHA1, base32::NO_PAD)!!;

  TestUriError[*] cases = {
    { "", otp::NOT_OTPAUTH_URI },
    { "https://example.com/totp?secret=GEZDGNBV", otp::NOT_OTPAUTH_URI },
    { "otpauth://totp/NoQuery", otp::MISSING_SECRET },
    { "otpauth://totp/MissingSecret?issuer=Acme", otp::MISSING_SECRET },
    { "otpauth://totp/EmptySecret?secret=", otp::INVALID_SECRET },
    { "otpauth://totp/BadBase32?secret=!!!NOTBASE32!!!", otp::INVALID_SECRET },
    {
      string::tformat("otpauth://totp/Dup?secret=%s&secret=%s", valid, valid),
      otp::DUPLICATE_PARAMS
    },
    {
      string::tformat(
        "otpauth://totp/DupDigits?secret=%s&digits=6&digits=6",
        valid
      ),
      otp::DUPLICATE_PARAMS
    },
    {
      string::tformat("otpauth://totp/BadDigits?secret=%s&digits=abc", valid),
      otp::INVALID_DIGITS
    },
    {
      string::tformat("otpauth://totp/NegDigits?secret=%s&digits=-6", valid),
      otp::INVALID_DIGITS
    },
    {
      string::tformat("otpauth://totp/Digits5?secret=%s&digits=5", valid),
      otp::INCORRECT_DIGITS_RECEIVED
    },
    {
      string::tformat("otpauth://totp/Digits7?secret=%s&digits=7", valid),
      otp::INCORRECT_DIGITS_RECEIVED
    },
    {
      string::tformat("otpauth://totp/BadAlgo?secret=%s&algorithm=md5", valid),
      otp::INVALID_HASH_ALGORITHM
    },
    {
      string::tformat("otpauth://steam/BadType?secret=%s", valid),
      otp::INVALID_OTP_TYPE
    },
    {
      string::tformat("otpauth://totp/ZeroPeriod?secret=%s&period=0", valid),
      otp::INVALID_PERIOD
    },
    {
      string::tformat("otpauth://totp/BadPeriod?secret=%s&period=abc", valid),
      otp::INVALID_PERIOD
    },
    {
      string::tformat("otpauth://hotp/NoCounter?secret=%s", valid),
      otp::MISSING_COUNTER
    },
    {
      string::tformat("otpauth://hotp/BadCounter?secret=%s&counter=abc", valid),
      otp::INVALID_COUNTER
    },
    {
      string::tformat("otpauth://hotp/NegCounter?secret=%s&counter=-1", valid),
      otp::INVALID_COUNTER
    },
  };

  foreach (c : cases) {
    fault err = @catch(otp::get_otp_from_uri(tmem, c.uri));
    test::eq(err, c.expected);
  }
}
