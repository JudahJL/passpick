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
#ifndef GET_PASS_H
#define GET_PASS_H
#include <gpg-error.h>
#include <gpgme.h>
#include <stdbool.h>


typedef enum {
  GET_PASS_ERROR_NONE = 0,
  GET_PASS_ERROR_ARGUMENT,
  GET_PASS_ERROR_GPGME,
  GET_PASS_ERROR_NO_MEMORY,
  GET_PASS_ERROR_IO,
  GET_PASS_ERROR_TOO_LARGE,
  GET_PASS_ERROR_INVALID_TEXT
} get_pass_error_code;


typedef enum {
  GET_PASS_SIGNATURE_NOT_CHECKED = 0,
  GET_PASS_SIGNATURE_ABSENT,
  GET_PASS_SIGNATURE_VALID,
  GET_PASS_SIGNATURE_NOT_FULLY_VALID,
  GET_PASS_SIGNATURE_UNKNOWN
} get_pass_signature_state;


typedef struct {
  get_pass_error_code code;
  gpgme_error_t gpgme_code;

  get_pass_signature_state signature_state;
  gpgme_error_t signature_status;
  gpgme_sigsum_t signature_summary;

} get_pass_error;

bool get_pass_init(void);

typedef union {
  struct {
    char *pass;
    char *oauth_url;
  } fields;
  char *secret[2];
} get_pass_secret_t;

/*
 * Returns malloc-allocated, null-terminated plaintext strings.
 *
 * The caller must release it using get_pass_free().
 */
get_pass_secret_t get_pass_from_file(const char *fname, get_pass_error *error_out);

/* Securely clears and frees a returned password. */
void get_pass_free(get_pass_secret_t* secret);

#ifdef GET_PASS_IMPLEMENTATION
#include <errno.h>
#include <locale.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static char *get_pass_strndup(const char *s, size_t n) {
  size_t len = 0;

  while (len < n && s[len]) len++;

  char *p = (char*)malloc(len + 1);

  if (!p) return NULL;

  memcpy(p, s, len);
  p[len] = '\0';

  return p;
}

#ifdef _WIN32
  typedef int64_t get_pass_ssize_t;
#else
  typedef ssize_t get_pass_ssize_t;
#endif // _WIN32

bool get_pass_init(void) {
  gpgme_error_t err;

  if (setlocale(LC_ALL, "") == NULL) return false;
  if (gpgme_check_version("1.16.0") == NULL) return false;

  const char *ctype = setlocale(LC_CTYPE, NULL);
  if (ctype == NULL) return false;

  err = gpgme_set_locale(NULL, LC_CTYPE, ctype);

  if (err != GPG_ERR_NO_ERROR) return false;

#ifdef LC_MESSAGES
  const char *messages = setlocale(LC_MESSAGES, NULL);

  if (messages == NULL) return false;
  err = gpgme_set_locale(NULL, LC_MESSAGES, messages);

  if (err != GPG_ERR_NO_ERROR) return false;
#endif

  return true;
}

static void get_pass_secure_clear(void *ptr, size_t len) {
  volatile unsigned char *p = (volatile unsigned char *)ptr;

  while (len--)
    *p++ = 0;
}

static void get_pass_verify_signatures(gpgme_ctx_t ctx, get_pass_error *error_out) {
  if (error_out == NULL) return;

  gpgme_verify_result_t result = gpgme_op_verify_result(ctx);

  if (result == NULL) {
    error_out->signature_state = GET_PASS_SIGNATURE_UNKNOWN;
    return;
  }

  if (result->signatures == NULL) {
    error_out->signature_state = GET_PASS_SIGNATURE_ABSENT;
    return;
  }

  error_out->signature_state = GET_PASS_SIGNATURE_VALID;

  for (gpgme_signature_t sig = result->signatures;
       sig != NULL;
       sig = sig->next) {
    error_out->signature_summary |= sig->summary;

    if (sig->status != GPG_ERR_NO_ERROR && error_out->signature_status == GPG_ERR_NO_ERROR) {
      error_out->signature_status = sig->status;
    }

    if (sig->status != GPG_ERR_NO_ERROR || !(sig->summary & GPGME_SIGSUM_VALID)) {
      error_out->signature_state = GET_PASS_SIGNATURE_NOT_FULLY_VALID;
    }
  }
}

static void get_pass_set_error(get_pass_error *out, get_pass_error_code code, gpgme_error_t gpgme_code) {
  if (out == NULL) return;
  out->code = code;
  out->gpgme_code = gpgme_code;
}

#define CHUNK (4096)

typedef struct {
    char  *line;
    size_t len;
    size_t capacity;
} get_pass_line;

get_pass_secret_t get_pass_from_file(const char* fname, get_pass_error *error_out) {
  gpgme_error_t     err    = {0};
  get_pass_secret_t result = {0};
  gpgme_ctx_t       ctx    = NULL;
  gpgme_data_t      cipher = NULL;
  gpgme_data_t      plain  = NULL;
  char buff[CHUNK];
  memset(buff, 0, CHUNK);
  get_pass_line line = {0};
  bool result_cleanup = false;

  if (error_out != NULL) {
    *error_out = (get_pass_error) {
      .code = GET_PASS_ERROR_NONE,
      .gpgme_code = GPG_ERR_NO_ERROR,
      .signature_state = GET_PASS_SIGNATURE_NOT_CHECKED,
      .signature_status = GPG_ERR_NO_ERROR,
    };
  }


  if (fname == NULL || fname[0] == '\0') {
    get_pass_set_error(error_out, GET_PASS_ERROR_ARGUMENT, GPG_ERR_NO_ERROR);
    return (get_pass_secret_t){0};
  }

#define GET_PASS_GPGME_CHECK(expr)                                             \
  do {                                                                         \
    err = (expr);                                                              \
    if (err != GPG_ERR_NO_ERROR) {                                             \
      get_pass_set_error(error_out, GET_PASS_ERROR_GPGME, err);                \
      goto cleanup;                                                            \
    }                                                                          \
  } while (0)


  GET_PASS_GPGME_CHECK(gpgme_engine_check_version(GPGME_PROTOCOL_OpenPGP));

  GET_PASS_GPGME_CHECK(gpgme_new(&ctx));

  GET_PASS_GPGME_CHECK(gpgme_set_protocol(ctx,GPGME_PROTOCOL_OpenPGP));

  GET_PASS_GPGME_CHECK(gpgme_data_new_from_file(&cipher, fname, 1));

  GET_PASS_GPGME_CHECK(gpgme_data_new(&plain));

  GET_PASS_GPGME_CHECK(gpgme_data_set_flag(plain, "sensitive", "1"));
  GET_PASS_GPGME_CHECK(gpgme_data_set_flag(cipher, "sensitive", "1"));

  GET_PASS_GPGME_CHECK(gpgme_op_decrypt_verify(ctx, cipher, plain));

#undef GET_PASS_GPGME_CHECK

  get_pass_verify_signatures(ctx, error_out);

  errno = 0;
  if (gpgme_data_seek(plain, 0, SEEK_SET) < 0) {
    get_pass_set_error(error_out, GET_PASS_ERROR_GPGME,
                       gpgme_error_from_syserror());
    goto cleanup;
  }

  {
    get_pass_ssize_t n;

    size_t lines = 0;
    line.line = (char *)malloc(line.capacity = 128);
    if (line.line == NULL) {
      get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY, GPG_ERR_NO_ERROR);
      goto cleanup;
    }

    while (true) {
      errno = 0;
      n = gpgme_data_read(plain, buff, CHUNK);

      if (n == 0) {
        break;
      }

      if (n < 0) {
        get_pass_set_error(error_out, GET_PASS_ERROR_GPGME, gpgme_error_from_syserror());
        result_cleanup = true;
        goto cleanup;
      }

      for (gpgme_ssize_t i = 0; i < n; i++) {
        if (buff[i] == '\n') {
          line.line[line.len] = '\0';
          lines++;
          if(line.len > 1 && line.line[line.len - 1] == '\r') {
            line.len--;
          }
          if(memchr(line.line, 0, line.len) != NULL) {
            get_pass_set_error(error_out, GET_PASS_ERROR_INVALID_TEXT, GPG_ERR_NO_ERROR);
            result_cleanup = true;
            goto cleanup;
          }
          if (lines == 1) {
            result.fields.pass = get_pass_strndup(line.line, line.len);
            if (result.fields.pass == NULL) {
              get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY, GPG_ERR_NO_ERROR);
              result_cleanup = true;
              goto cleanup;
            }
          } else {
            char* found = strstr(line.line, "otpauth://");
            if (found) {
              size_t len_to_dup = line.len - (found - line.line);
              result.fields.oauth_url = get_pass_strndup(found, len_to_dup);
              if (result.fields.oauth_url == NULL) {
                get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY, GPG_ERR_NO_ERROR);
                result_cleanup = true;
              }
              goto cleanup;
            }
          }
          line.len = 0;
        } else {
          if (line.len + 1 >= line.capacity) {
            char *temp = (char *)malloc(line.capacity *= 2);
            if (temp == NULL) {
              get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY, GPG_ERR_NO_ERROR);
              line.capacity /= 2;
              result_cleanup = true;
              goto cleanup;
            }
            memcpy(temp, line.line, line.len);
            get_pass_secure_clear(line.line, line.len);
            free(line.line);
            line.line = temp;
          }
          line.line[line.len++] = buff[i];
        }
      }
    }
  }

 cleanup:
  if(result_cleanup) {
    get_pass_free(&result);
  }
  if(line.line) {
    get_pass_secure_clear(line.line, line.capacity);
    free(line.line);
  }
  get_pass_secure_clear(buff, CHUNK);

  if (plain != NULL)
    gpgme_data_release(plain);

  if (cipher != NULL)
    gpgme_data_release(cipher);

  if (ctx != NULL)
    gpgme_release(ctx);

  return result;
}


void get_pass_free(get_pass_secret_t* secret)
{
  if (secret == NULL) return;

  for (int i = 0; i < 2; i++) {
    if (secret->secret[i] == NULL) continue;

    get_pass_secure_clear(secret->secret[i], strlen(secret->secret[i]));
    free(secret->secret[i]);
    secret->secret[i] = NULL;
  }
}
#endif // GET_PASS_IMPLEMENTATION
#endif // GET_PASS_H
