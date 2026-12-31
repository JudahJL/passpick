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
#include <stdio.h>

#define GET_PASS_IMPLEMENTATION
#include "include/get_pass.h"

int main(int argc, char** argv) {
  if (argc != 2) {
    fprintf(stderr, "Usage: %s <gpg-file>\n", argv[0]);
    return 1;
  }

  if (!get_pass_init()) return 1;

  get_pass_error err = {0};
  get_pass_secret_t pass = get_pass_from_file(argv[1], &err);

  if (err.code != GET_PASS_ERROR_NONE) {
    fprintf(stderr, "Decryption failed\n");
    return 1;
  }

  switch (err.signature_state) {
    case GET_PASS_SIGNATURE_VALID:
      printf("Signature is valid.\n");
      break;

    case GET_PASS_SIGNATURE_ABSENT:
      printf("File is not signed.\n");
      break;

    case GET_PASS_SIGNATURE_NOT_FULLY_VALID:
      printf("Signature is not fully valid.\n");
      break;

    case GET_PASS_SIGNATURE_UNKNOWN:
      printf("Signature information unavailable.\n");
      break;

    default:
      printf("Signature was not checked.\n");
      break;
  }

  printf("'%s', '%s'\n", pass.pass ? pass.pass : "(null)",
         pass.oauth_url ? pass.oauth_url : "(null)");
  get_pass_free(&pass);
}
