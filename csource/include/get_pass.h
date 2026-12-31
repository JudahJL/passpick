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

/* Initializes locale based on gpgme. */
bool get_pass_init(void);

typedef struct {
  char* pass;
  char* oauth_url;
} get_pass_secret_t;

/*
 * Returns malloc-allocated, null-terminated plaintext strings.
 *
 * The caller must release it using get_pass_free().
 */
get_pass_secret_t get_pass_from_file(const char* fname,
                                     get_pass_error* error_out);

/* Securely clears and frees a secret. */
void get_pass_free(get_pass_secret_t* secret);

#ifdef GET_PASS_IMPLEMENTATION
#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static char* get_pass_strndup(const char* s, size_t n) {
  size_t len = 0;

  while (len < n && s[len]) len++;

  char* p = (char*)malloc(len + 1);

  if (!p) return NULL;

  memcpy(p, s, len);
  p[len] = '\0';

  return p;
}

static char* get_pass_strcasestr(char* str, const char* substr) {
  if (str == NULL || substr == NULL) return NULL;

  if (*substr == '\0') return str;

  for (char* p = str; *p != '\0'; p++) {
    const char* s = substr;
    char* q = p;

    while (*q != '\0' && *s != '\0' &&
           tolower((unsigned char)*q) == tolower((unsigned char)*s)) {
      q++;
      s++;
    }

    if (*s == '\0') return p;
  }

  return NULL;
}

bool get_pass_init(void) {
  gpgme_error_t err;

  if (setlocale(LC_ALL, "") == NULL) return false;
  if (gpgme_check_version("1.16.0") == NULL) return false;

  const char* ctype = setlocale(LC_CTYPE, NULL);
  if (ctype == NULL) return false;

  err = gpgme_set_locale(NULL, LC_CTYPE, ctype);

  if (err != GPG_ERR_NO_ERROR) return false;

#ifdef LC_MESSAGES
  const char* messages = setlocale(LC_MESSAGES, NULL);

  if (messages == NULL) return false;
  err = gpgme_set_locale(NULL, LC_MESSAGES, messages);

  if (err != GPG_ERR_NO_ERROR) return false;
#endif

  err = gpgme_engine_check_version(GPGME_PROTOCOL_OpenPGP);
  if (err != GPG_ERR_NO_ERROR) return false;

  return true;
}

static void get_pass_secure_clear(void* ptr, size_t len) {
  volatile unsigned char* p = (volatile unsigned char*)ptr;

  while (len--) *p++ = 0;
}

static void get_pass_verify_signatures(gpgme_ctx_t ctx,
                                       get_pass_error* error_out) {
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

  for (gpgme_signature_t sig = result->signatures; sig != NULL;
       sig = sig->next) {
    error_out->signature_summary |= sig->summary;

    if (sig->status != GPG_ERR_NO_ERROR &&
        error_out->signature_status == GPG_ERR_NO_ERROR) {
      error_out->signature_status = sig->status;
    }

    if (sig->status != GPG_ERR_NO_ERROR ||
        !(sig->summary & GPGME_SIGSUM_VALID)) {
      error_out->signature_state = GET_PASS_SIGNATURE_NOT_FULLY_VALID;
    }
  }
}

static void get_pass_set_error(get_pass_error* out, get_pass_error_code code,
                               gpgme_error_t gpgme_code) {
  if (out == NULL) return;
  out->code = code;
  out->gpgme_code = gpgme_code;
}

#define GET_PASS_CHUNK (4 * 1024)
#define GET_PASS_LINE_LIMIT (8 * 1024)

typedef struct {
  char line[GET_PASS_LINE_LIMIT];
  size_t len;
} get_pass_line;

// returns false when error occurs.
static bool extract_otpauth_url(get_pass_line* line, get_pass_secret_t* result,
                                bool yaml_mode, get_pass_error* error_out,
                                bool* url_found) {
  (void)(yaml_mode);
  // ignore comments
  if (line->line[0] == '#') return true;

  char* found = get_pass_strcasestr(line->line, "otpauth://");

  if (found) {
    size_t offset = (size_t)(found - line->line);
    size_t url_len = line->len - offset;

    // if otpauth:// exists after a comment, ignore it
    if (memchr(line->line, '#', offset) != NULL) {
      return true;
    }

    for (size_t i = 0; i < url_len; i++) {
      unsigned char c = (unsigned char)found[i];

      if (isspace(c) || c == '"' || c == '\'') {
        url_len = i;
        break;
      }
    }

    result->oauth_url = get_pass_strndup(found, url_len);

    if (result->oauth_url == NULL) {
      get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY, GPG_ERR_NO_ERROR);
      return false;
    }

    *url_found = true;
  }
  return true;
}

// returns false when error occurs.
static bool get_pass_process_line(get_pass_line* line, size_t* lines,
                                  bool* yaml_mode, get_pass_secret_t* result,
                                  get_pass_error* error_out, bool* url_found) {
  *url_found = false;

  if (line->len > 0 && line->line[line->len - 1] == '\r') {
    line->len--;
  }

  line->line[line->len] = '\0';

  if (memchr(line->line, '\0', line->len) != NULL) {
    get_pass_set_error(error_out, GET_PASS_ERROR_INVALID_TEXT,
                       GPG_ERR_NO_ERROR);
    return false;
  }

  (*lines)++;

  if (*lines == 1) {
    // check if url exists in first line which should have the secret
    if (!extract_otpauth_url(line, result, *yaml_mode, error_out, url_found)) {
      return false;
    }

    // if url is not found, the first line is a proper secret
    if (!(*url_found)) {
      result->pass = get_pass_strndup(line->line, line->len);

      if (result->pass == NULL) {
        get_pass_set_error(error_out, GET_PASS_ERROR_NO_MEMORY,
                           GPG_ERR_NO_ERROR);
        return false;
      }
    }

    return true;
  }

  if (strcmp(line->line, "---") == 0) {
    *yaml_mode = true;
    return true;
  }

  return extract_otpauth_url(line, result, *yaml_mode, error_out, url_found);
}

get_pass_secret_t get_pass_from_file(const char* fname,
                                     get_pass_error* error_out) {
  gpgme_error_t err = {0};
  get_pass_secret_t result = {0};
  gpgme_ctx_t ctx = NULL;
  gpgme_data_t cipher = NULL;
  gpgme_data_t plain = NULL;
  char buff[GET_PASS_CHUNK];
  memset(buff, 0, GET_PASS_CHUNK);
  get_pass_line line = {0};
  bool result_cleanup = false;

  if (error_out != NULL) {
    *error_out = (get_pass_error){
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

#define GET_PASS_GPGME_CHECK(expr)                              \
  do {                                                          \
    err = (expr);                                               \
    if (err != GPG_ERR_NO_ERROR) {                              \
      get_pass_set_error(error_out, GET_PASS_ERROR_GPGME, err); \
      goto cleanup;                                             \
    }                                                           \
  } while (0)

  GET_PASS_GPGME_CHECK(gpgme_new(&ctx));

  GET_PASS_GPGME_CHECK(gpgme_set_protocol(ctx, GPGME_PROTOCOL_OpenPGP));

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
    gpgme_ssize_t n;

    size_t lines = 0;
    bool yaml_mode = 0;

    while (true) {
      errno = 0;
      n = gpgme_data_read(plain, buff, GET_PASS_CHUNK);

      if (n == 0) {
        break;
      }

      if (n < 0) {
        get_pass_set_error(error_out, GET_PASS_ERROR_GPGME,
                           gpgme_error_from_syserror());
        result_cleanup = true;
        goto cleanup;
      }

      for (gpgme_ssize_t i = 0; i < n; i++) {
        if (buff[i] == '\n') {
          bool url_found = false;
          if (!get_pass_process_line(&line, &lines, &yaml_mode, &result,
                                     error_out, &url_found)) {
            result_cleanup = true;
            goto cleanup;
          }
          line.len = 0;
          if (url_found) {
            goto cleanup;
          }
        } else {
          if (line.len + 1 >= GET_PASS_LINE_LIMIT) {
            get_pass_set_error(error_out, GET_PASS_ERROR_TOO_LARGE,
                               GPG_ERR_NO_ERROR);
            result_cleanup = true;
            goto cleanup;
          }
          line.line[line.len++] = buff[i];
        }
      }
    }
    if (line.len > 0 || lines == 0) {
      bool url_found = false;

      if (!get_pass_process_line(&line, &lines, &yaml_mode, &result, error_out,
                                 &url_found)) {
        result_cleanup = true;
        goto cleanup;
      }

      if (url_found) {
        goto cleanup;
      }
    }
  }

cleanup:
  if (result_cleanup) {
    get_pass_free(&result);
  }
  get_pass_secure_clear(line.line, sizeof line.line);
  get_pass_secure_clear(buff, sizeof buff);

  if (plain != NULL) gpgme_data_release(plain);

  if (cipher != NULL) gpgme_data_release(cipher);

  if (ctx != NULL) gpgme_release(ctx);

  return result;
}

void get_pass_free(get_pass_secret_t* secret) {
  if (secret == NULL) return;

  if (secret->pass != NULL) {
    get_pass_secure_clear(secret->pass, strlen(secret->pass));
    free(secret->pass);
    secret->pass = NULL;
  }

  if (secret->oauth_url != NULL) {
    get_pass_secure_clear(secret->oauth_url, strlen(secret->oauth_url));
    free(secret->oauth_url);
    secret->oauth_url = NULL;
  }
}

#undef GET_PASS_CHUNK
#undef GET_PASS_LINE_LIMIT
#endif  // GET_PASS_IMPLEMENTATION
#endif  // GET_PASS_H
