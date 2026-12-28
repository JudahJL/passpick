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
module passpick;
import std::collections::list;
import std::collections::object;
import std::encoding::ini;
import std::io;
import std::os::env;

import raylib6::rl;
import raygui::rg;
import get_pass;
import gpgme;
import logger;
import otp;


const int WINDOW_WIDTH  = 400;
const int WINDOW_HEIGHT = 200;
const int FPS           = 60;

enum PassPickMode {
  PICKING,
  CHOOSE_SECRET,
}

fn int main() {
  log::set_logger(
    &&(CancerLogger){
      .out = (OutStream)io::stdout(),
      .err = (OutStream)io::stderr()
    }
  );

  Path? store = get_store_path(mem);
  if (catch err = store) {
    log::error("unable to get password-store path: %s", err);
    return 1;
  }
  defer store.free(mem);

  List{Path} secrets;
  secrets.init(mem);
  defer {
    foreach (&secret : secrets) {
      secret.free(mem);
    }
    secrets.free();
  }

  if (catch err = store.better_walk(&walker, &secrets)) {
    log::error("Failed to walk the directory: %s -> %s", store, err);
    return 1;
  }

  ZString[] secrets_copy = mem::new_array(ZString, secrets.len());
  defer {
    foreach (&s : secrets_copy) {
      mem::free(*s);
    }
    mem::free(secrets_copy);
  }
  foreach (i, &s : secrets_copy) {
    *s = secrets[i].strip_prefix(store)
      .strip_prefix("" +++ path::PREFERRED_SEPARATOR)
      .strip_suffix(".gpg")
      .zstr_copy(mem);
  }
  String[] search_keys = mem::new_array(String, secrets_copy.len);
  defer {
    foreach (&key : search_keys) {
      key.free(mem);
    }
    mem::free(search_keys);
  }

  foreach (i, &key : search_keys) {
    *key = secrets_copy[i].str_view().to_lower_copy(mem);
  }
  ZString[] filtered = mem::new_array(ZString, secrets.len());
  defer mem::free(filtered);

  int filtered_count = (int)secrets_copy.len;

  foreach (i, &entry : filtered) {
    *entry = secrets_copy[i];
  }

  if (!get_pass::init()) {
    log::error("Failed to init or setup environment for gpgme.");
    return 1;
  }

  int res = 0;

  rl::init_window(WINDOW_WIDTH, WINDOW_HEIGHT, "PassPick");
  defer rl::close_window();
  rl::set_target_fps(FPS);

  DString d_pass_file;
  d_pass_file.init(mem);
  defer d_pass_file.free();

  const int TEXT_LEN = 64;
  char[] data        = mem::new_array(char, TEXT_LEN);
  defer mem::free(data);
  ZString text = (ZString)data.ptr;

  int scroll_index =  0;
  int active       =  secrets.len() > 0 ? 0 : -1;
  int focus        = -1;

  GetPassSecretT secrets_from_c;
  defer get_pass::free(&secrets_from_c);

  String pass;
  String otpauth;

  PassPickMode state = PICKING;
  bool done;

  String previous_query = text.str_view().copy(mem);
  defer previous_query.free(mem);
  while (!rl::window_should_close() && !done) {
    rl::@drawing() {
      rl::clear_background(
        rl::get_color((uint)rg::get_style(DEFAULT, BACKGROUND_COLOR))
      );
      switch (state) {
        case PICKING:
          int textbox_result = rg::text_box(
            { 0, 0, WINDOW_WIDTH, WINDOW_HEIGHT * 0.25 },
            text,
            data.len,
            true
          );

          String current_query = text.str_view();

          if (current_query != previous_query) {
            previous_query.free(mem);
            previous_query = current_query.copy(mem);

            filtered_count = 0;

            if (!current_query.len) {
              foreach (i, &entry : filtered) {
                *entry = secrets_copy[i];
              }
              filtered_count = secrets_copy.len;
            } else {
              @stack_mem(TEXT_LEN; needle_mem) {
                String needle = current_query.copy(needle_mem);
                needle.convert_to_lower();

                foreach (i, key : search_keys) {
                  if (key.contains(needle)) {
                    filtered[filtered_count++] = secrets_copy[i];
                  }
                }
              };
            }

            active = filtered_count > 0 ? 0 : -1;
            focus = -1;
            scroll_index = 0;
          }

          if (active < -1 || active >= filtered_count) active = -1;
          if (focus < -1 || focus >= filtered_count) focus = -1;

          int row_height = rg::get_style(
            LISTVIEW,
            LIST_ITEMS_HEIGHT
          ) + rg::get_style(LISTVIEW, LIST_ITEMS_SPACING);

          int visible_items = (int)(WINDOW_HEIGHT * 0.75) / row_height;

          if (visible_items > filtered_count) {
            visible_items = filtered_count;
          }

          int max_scroll = filtered_count - visible_items;

          if (scroll_index > max_scroll) scroll_index = max_scroll;
          if (scroll_index < 0) scroll_index = 0;

          bool keyboard_moved = false;

          if (filtered_count > 0 && visible_items > 0) {
            if (rl::is_key_pressed(UP)) {
              if (active < scroll_index
                || active >= scroll_index + visible_items) {
                active = scroll_index + visible_items - 1;
                keyboard_moved = true;
              } else if (active > 0) {
                active--;
                keyboard_moved = true;
              }
            }

            if (rl::is_key_pressed(DOWN)) {
              if (active < scroll_index
                || active >= scroll_index + visible_items) {
                active = scroll_index;
                keyboard_moved = true;
              } else if (active + 1 < filtered_count) {
                active++;
                keyboard_moved = true;
              }
            }
          }

          if (keyboard_moved) {
            if (active < scroll_index) {
              scroll_index = active;
            } else if (active >= scroll_index + visible_items) {
              scroll_index = active - visible_items + 1;
            }
          }

          if (textbox_result != 0 && active >= 0 && active < filtered_count) {
            d_pass_file.appendf(
              "%s" +++ path::PREFERRED_SEPARATOR +++ "%s.gpg",
              store,
              filtered[active]
            );
            ZString z_pass = d_pass_file.zstr_view();

            get_pass::GetPassError error;
            secrets_from_c = get_pass::from_file(z_pass, &error);

            if (error.code != NONE) {
              log::error("Decryption failed: %s", error.code);
              res = 1;
              done = true;
            }

            switch (error.signature_state) {
              case VALID:
                log::info("Signature is valid.");

              case ABSENT:
                log::info("File is not signed.");

              case NOT_FULLY_VALID:
                log::info("Signature is not fully valid.");

              case UNKNOWN:
                log::info("Signature information unavailable.");

              case NOT_CHECKED:
                log::info("Signature was not checked.");
            }

            pass = secrets_from_c.fields.pass != null
              ? ((ZString)secrets_from_c.fields.pass).str_view()
              .trim() : "";
            otpauth = secrets_from_c.fields.oauth_url != null
              ? ((ZString)secrets_from_c.fields.oauth_url).str_view()
              .trim() : "";

            if (pass.len > 0 && otpauth.len > 0) {
              state = CHOOSE_SECRET;
            } else if (otpauth.len > 0) {
              copy_otp(otpauth);
              done = true;
            } else if (pass.len > 0) {
              copy_password((ZString)secrets_from_c.fields.pass);
              done = true;
            } else {
              log::error("Decrypted file contained no password or OTP.");
              res = 1;
              done = true;
            }
          }
          rg::list_view_ex(
            { 0, WINDOW_HEIGHT * 0.25, WINDOW_WIDTH, WINDOW_HEIGHT * 0.75 },
            filtered[:filtered_count],
            &scroll_index,
            &active,
            &focus
          );

        case CHOOSE_SECRET:
          bool pick_pass = rg::button(
            { 20, 60, 170, 80 },
            "Password [1]"
          ) || rl::is_key_pressed(
            ONE
          ) || rl::is_key_pressed(P) || rl::is_key_pressed(ENTER);

          bool pick_otp = rg::button(
            { 210, 60, 170, 80 },
            "OTP [2]"
          ) || rl::is_key_pressed(TWO) || rl::is_key_pressed(O);

          if (pick_pass) {
            copy_password((ZString)secrets_from_c.fields.pass);
            done = true;
          } else if (pick_otp) {
            copy_otp(otpauth);
            done = true;
          } else if (rl::is_key_pressed(BACKSPACE)) {
            get_pass::free(&secrets_from_c);
            pass = "";
            otpauth = "";
            d_pass_file.clear();
            state = PICKING;
          }
      }
    };
  }
  return res;
}


// TODO: find a way to mark copied secrets as sensitive, delete after 45 sec in a cross platform way
fn void copy_password(ZString pass) {
  rl::set_clipboard_text(pass);
}

fn void copy_otp(String otpauth) {
  OtpResult? code = otp::get_otp_from_uri(mem, otpauth);
  if (catch err = code) {
    log::error("Failed to generate OTP: %s", err);
    return;
  }
  DString d;
  d.init(mem);
  defer d.free();
  d.appendf("%0*d", code.digits, code.otp);
  rl::set_clipboard_text(d.zstr_view());
}


alias BetterPathWalker = fn bool?(Path, bool is_dir, bool* skip_dir, void*);

<*
 Walk the path recursively. BetterPathWalker is run on every file and
 directory found. Return true to abort the walk.
 set skip_dir in BetterPathWalker to skip the dir.
*>
fn bool? Path.better_walk(self, BetterPathWalker w, void* data) {
  const PATH_MAX = 512;
  @stack_mem(PATH_MAX * 2; Allocator allocator) {
    Path abs       = self.absolute(allocator)!;
    PathList files = path::ls(allocator, abs)!;
    foreach (f : files) {
      if (f == "." || f == "..") continue;
      f = abs.append(allocator, f)!;
      bool skip_dir;
      bool is_directory = path::is_dir(f);
      if (w(f, is_directory, &skip_dir, data)!) return true;
      if (!skip_dir && is_directory && f.better_walk(w, data)!) return true;
    }
  };
  return false;
}

fn bool? walker(Path self, bool is_dir, bool* skip_dir, void* data) {
  String basename = self.basename();
  if (is_dir) {
    if (basename == ".git") *skip_dir = true;
    if (basename == ".public-keys") *skip_dir = true; // gopass
    return false;
  }

  if (basename == ".gpg-id") return false; // pass
  if (!self.has_extension("gpg")) return false;

  List{Path}* paths = data;
  paths.push(self.copy(mem));
  return false;
}

fn Path? get_store_path(Allocator allocator) {
  if (try password_store_dir_s = env::get_var(
    allocator,
    "PASSWORD_STORE_DIR"
  )) {
    defer password_store_dir_s.free(allocator);

    if (try password_store_dir = password_store_dir_s.to_absolute_path(
      allocator
    )) {
      if (path::exists(password_store_dir)) {
        return password_store_dir;
      }
    }
  }

  Path home = path::home_directory(allocator)!;
  defer home.free(allocator);

  if (try config_dir = env::get_config_dir(allocator)) {
    defer config_dir.free(allocator);

    if (try config = config_dir.append(allocator, "gopass", "config")) {
      defer config.free(allocator);

      if (try f_gopass_config = file::open(config, "r")) {
        defer f_gopass_config.close();

        Object* gopass_config = ini::load(allocator, &f_gopass_config)!;
        defer gopass_config.free();

        if (try mounts = gopass_config.get("mounts")) {
          if (try path = mounts.get("path").s.expand_user_to_absolute_path(
            allocator
          )) {
            if (path::exists(path)) {
              return path;
            }
          }
        }
      }
    }
  }

  if (try default_store = home.append(allocator, ".password-store")) {
    if (path::exists(default_store)) {
      return default_store;
    }
  }

  return io::PATH_COULD_NOT_BE_FOUND~;
}

fn Path? String.expand_user_to_absolute_path(
  &self,
  Allocator allocator
) => @pool() {
  if (self.starts_with("~")) {
    DString p;
    p.init(tmem);
    Path home = path::home_directory(tmem)!;
    p.append(home);
    p.append((*self)[1..self.len - 1]);
    return p.str_view().to_absolute_path(allocator);
  }
  return self.to_absolute_path(allocator);
}
