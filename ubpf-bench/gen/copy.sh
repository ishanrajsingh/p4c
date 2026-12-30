#!/bin/bash
# Stands in for p4c-ubpf: copies the code it generated earlier.
p=$(basename "$3" .c)
cp "$(dirname "$0")/$1/$p.c" "$(dirname "$0")/$1/$p.h" .
