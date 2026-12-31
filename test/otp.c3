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
