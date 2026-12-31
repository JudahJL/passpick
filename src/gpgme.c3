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
module gpgme;

constset GpgmeSigsumT : int {
  VALID         = 1,
  GREEN         = 2,
  RED           = 4,
  KEY_REVOKED   = 16,
  KEY_EXPIRED   = 32,
  SIG_EXPIRED   = 64,
  KEY_MISSING   = 128,
  CRL_MISSING   = 256,
  CRL_TOO_OLD   = 512,
  BAD_POLICY    = 1024,
  SYS_ERROR     = 2048,
  TOFU_CONFLICT = 4096
}

extern fn ZString strerror(uint err) @cname("gpgme_strerror");
