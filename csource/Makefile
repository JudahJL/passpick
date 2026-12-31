#
#   SPDX-License-Identifier: Apache-2.0
#   Copyright 2026-2027 Judah Jeevan Legy (JudahJL)
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

CC := cc
CFLAGS := -g -O2 -Wall -Werror -Wextra
CPPFLAGS := -D_FILE_OFFSET_BITS=64
LDLIBS := -lgpgme

TARGET := ../build/main
SRC := main.c
DEPS := include/get_pass.h

.PHONY: all clean format

all: $(TARGET)

$(TARGET): $(SRC) $(DEPS)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SRC) -o $@ $(LDLIBS)

clean:
	rm -f $(TARGET)

format: $(SRC) $(DEPS) get_pass.c
	clang-format -i $^
