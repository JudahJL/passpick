/*
 *   SPDX-License-Identifier: Apache-2.0
 *   Copyright 2026 Judah Jeevan Legy (JudahJL)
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
module get_pass;
import gpgme;

enum GetPassErrorCode {
  NONE,
  ARGUMENT,
  GPGME,
  NO_MEMORY,
  IO,
  TOO_LARGE,
  INVALID_TEXT
}

enum GetPassSignatureState {
  NOT_CHECKED,
  ABSENT,
  VALID,
  NOT_FULLY_VALID,
  UNKNOWN
}

struct GetPassError {
  GetPassErrorCode code;
  uint gpgme_code;
  GetPassSignatureState signature_state;
  uint signature_status;
  GpgmeSigsumT signature_summary;
}

struct GetPassSecretTFields {
  char* pass;
  char* oauth_url;
}

union GetPassSecretT {
  GetPassSecretTFields fields;
  char*[2] secret;
}

// Functions
extern fn bool init() @cname("get_pass_init");
extern fn GetPassSecretT from_file(
  ZString fname,
  GetPassError* error_out
) @cname("get_pass_from_file");
extern fn void free(GetPassSecretT* secret) @cname("get_pass_free");
