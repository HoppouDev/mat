#!/bin/sh
# Builds the C library and runs its C test, and the Python example where Python runs natively.
#
# An argument names the target, such as x86_64-pc-windows-gnu, whose programs run under Wine.
set -e
cd "$(dirname "$0")/.."
target=${1:-}
out=target/${target:+$target/}debug
work=target/${target:+$target/}bindings
mkdir -p "$work"
cargo build -p mat_c ${target:+--target "$target"}
cc=${CC:-cc} cxx=${CXX:-c++} run=
case ${target:-$(rustc -vV | sed -n 's/^host: //p')} in
  x86_64-pc-windows-gnu)
    cc=x86_64-w64-mingw32-gcc cxx=x86_64-w64-mingw32-g++
    if [ "$(uname)" = Linux ]; then run=wine; fi
    shared=mat_c.dll static=libmat_c.a exe=.exe
    system="-lws2_32 -luserenv -lntdll -lbcrypt -lkernel32"
    ;;
  *-windows-msvc)
    # The compiler that Rust uses here needs a set up shell, while MinGW links to the same DLL.
    cc=gcc cxx=g++ shared=mat_c.dll static= exe=.exe system=
    ;;
  *)
    shared=libmat_c.so static=libmat_c.a exe=
    system="-lpthread -ldl -lm"
    ;;
esac
flags="-Wall -Wextra -Wpedantic -Werror -g -Icrates/mat_c/include"
test=crates/mat_c/tests/test.c
cp "$out/$shared" "$work/"
$cc -std=c11 $flags "$test" -o "$work/shared$exe" "$work/$shared" -Wl,-rpath,'$ORIGIN'
$cxx -x c++ -std=c++17 $flags "$test" -x none -o "$work/cpp$exe" "$work/$shared" -Wl,-rpath,'$ORIGIN'
programs="shared cpp"
if [ -n "$static" ]; then
  $cc -std=c11 $flags "$test" -o "$work/static$exe" "$out/$static" $system
  programs="$programs static"
fi
for program in $programs; do
  echo "$program:"
  $run "$work/$program$exe" "$work"
done
# The other example needs a program to look into, so it is only built.
$cc -std=c11 $flags crates/mat_c/examples/value.c -o "$work/value$exe" "$work/$shared"
if [ -z "$run" ]; then
  python=$(command -v python3 || command -v python)
  "$python" crates/mat_c/examples/scan.py "$work/$shared"
fi
