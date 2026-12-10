#!/bin/sh
# The mixed build this fixture's trace records: one host compile through a
# wrapped `clang`, the firmware compiled and linked by a cross compiler that
# `bomwerk observe` does not wrap, so only the first line reaches the trace.
clang -c tools/gen.c -o /tmp/gen.o
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -c third_party/cjson/cJSON.c -o /tmp/cjson.o
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Ithird_party/cjson --specs=nosys.specs main.c /tmp/cjson.o -o /tmp/firmware.elf
