# PassPick
A C3 GUI password and OTP picker for pass/gopass stores.

## Overview & Usage

A Small 400×200 raylib/raygui picker with incremental substring filter
- in PICKING mode
  - Up/Down navigation, and Enter to decrypt and copy password or OTP.
- in CHOOSE_SECRET mode
  - "Password [1]" (1/P/Enter), "OTP [2]" (2/O), and Backspace to return when both exist
Intended to look like a small dmenu like popup window with the simple job of
- Automatically finding pass-store (or) gopass-store (supports the env var PASSWORD_STORE_DIR)
- Decrypt the password from GnuPG using gpgme
- Automatically detect existance of otp(hotp/totp)
- Copy password or otp to clipboard

### Note
- If hotp is used, the counter field is NOT updated. Responsibility falls upon you to update it.
  - gopass users should use `gopass edit myhotpsecret` to manually increment it. [details](https://github.com/gopasspw/gopass/blob/a8063f381e9210cabd856142063386e815a5d0eb/docs/features.md?plain=1#L223)
  - pass-otp auto increments the counter and creates a commit. Remember to use that too. [details](https://github.com/pass-extension/pass-otp/blob/f944169bc6de69bffb3d713d329d22ba16975299/README.md?plain=1#L19)
- Passpick's logger can be configured via the PASSPICK_LOGGER environment variable.
  - Accepted values: CANCER or NULL. Any other value is ignored.
  - This configuration does not affect Raylib's logger.
  - By default, Passpick logs messages to stdout/stderr using the plain "{file}:{line}:[LEVEL]: " format.
- passpick does not follow or list symlinks in the store directory it discovers

## Toolchain & Compiler Prerequisites

- c3c >= 0.8.7 (for c3lang/raylib6@1.0.0 registry syntax and HMAC state zeroing)
- A C compiler (cc on linux / clang.exe on windows)
- GPGME dev files (>= 1.16.0 for "sensitive", patched >= 2.3.1 / 1.24.4 for CVE-2026-129975)
- Gpg4win on Windows.

## Building

### Fetch Dependencies from c3lang/vendor from project root
```sh
c3c project fetch raylib6
```

### Build in windows
```pwsh
c3c build passpick_win # or `c3c run passpick_win`
```

### Build in other Operating Systems
```sh
c3c build # or `c3c run`
```
or
```sh
c3c build passpick # or `c3c run passpick`
```

## License

PassPick's original source code is licensed under the Apache License, Version 2.0.

See [LICENSE](LICENSE) for the full license text.

## External Dependencies

PassPick uses the following third-party dependencies.
They are not bundled with this repository or relicensed by PassPick.
Each component remains subject to its own license terms.

- [C3 raylib6 bindings](https://github.com/c3lang/vendor/blob/main/libraries/raylib6.c3l/raylib.c3i) (`c3lang/raylib6@1.0.0:d96a68af8dc785ebbc2d7b9f90b024bb5f67829e1d7e890bf1aa5e3f5d794e5b`)
  - [MIT](https://github.com/c3lang/vendor/blob/main/LICENSE)
- [C3 raygui bindings](https://github.com/c3lang/vendor/blob/main/libraries/raylib6.c3l/raygui.c3i) (`c3lang/raylib6@1.0.0:d96a68af8dc785ebbc2d7b9f90b024bb5f67829e1d7e890bf1aa5e3f5d794e5b`)
  - [MIT](https://github.com/c3lang/vendor/blob/main/LICENSE)
- [stdlib of c3](https://github.com/c3lang/c3c/tree/master/lib/std)
  - [licensing](https://github.com/c3lang/c3c#licensing)
  - [MIT](https://github.com/c3lang/c3c/blob/master/LICENSE)
- [raylib](https://github.com/raysan5/raylib)
  - [licensing](https://github.com/raysan5/raylib?tab=readme-ov-file#license)
  - [Zlib](https://github.com/raysan5/raylib/blob/master/LICENSE) (bundled third-party libraries in `src/external` retain their own licenses)
- [raygui](https://github.com/raysan5/raygui)
  - [licensing](https://github.com/raysan5/raygui#license)
  - [Zlib](https://github.com/raysan5/raygui/blob/master/LICENSE)
- [GPGME](https://git.gnupg.org/cgi-bin/gitweb.cgi?p=gpgme.git) or [Mirror](https://github.com/gpg/gpgme)
  - Library: [LGPL-2.1-or-later](https://github.com/gpg/gpgme/blob/master/COPYING.LESSER)
  - Companion/tools: [GPL-2.0-or-later](https://github.com/gpg/gpgme/blob/master/COPYING)
  - Additional notices: [MIT License](https://github.com/gpg/gpgme/blob/master/LICENSES) (bundled `cJSON.c` and `cJSON.h`)
  - Transitive dependencies include `libgpg-error` and `libassuan` (`LGPL-2.1-or-later`). GPGME `>= 2.3.1` or `>= 1.24.4` is recommended (CVE-2026-129975).
- [Gpg4win](https://www.gpg4win.org/) (Windows only; `>= 5.1.2` recommended for CVE-2026-129975)
  - [Licensing](https://www.gpg4win.org/license.html) (aggregate installer containing multiple packages, primarily GNU GPL and LGPL)
  
GPGME uses GnuPG as its OpenPGP backend. GnuPG is a separate dependency and retains its own license terms.

Third-party dependencies must be obtained and installed separately.
