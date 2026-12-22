mode = ScriptMode.Verbose

packageName   = "hdkeys"
version       = "0.1.0"
author        = "Status Research & Development GmbH"
description   = "Mnemonic phrases and hierarchical deterministic keys"
license       = "MIT or Apache License 2.0"
skipDirs      = @["tests", "tools"]
installFiles  = @["LICENSE-MIT", "LICENSE-APACHEv2", "THIRD-PARTY.md"]

requires "nim >= 2.4.4",
         "nimcrypto >= 0.7.2",
         "results >= 0.5.0",
         "stew >= 0.7.0",
         "normalize >= 0.9.0",
         "unicodedb >= 0.14.0"

when not declared(feature):
  # Plain `nim`, which nimbus-build-system uses to run this file, has neither
  template feature(name: string, body: untyped) = discard
  template dev(body: untyped) = discard

# Cryptographic backends, for example `requires "hdkeys[secp256k1]"`. A feature
# only brings in the package. The backend is selected by the imported module.
feature "secp256k1":
  requires "secp256k1 >= 0.7.0"

feature "bls12381":
  requires "blscurve"

feature "ed25519":
  discard # The curve code is included

dev:
  requires "unittest2 >= 0.2.0",
           "secp256k1 >= 0.7.0",
           "blscurve"

from std/os import quoteShell

let nimc = getEnv("NIMC", "nim") # Which nim compiler to use
let lang = getEnv("NIMLANG", "c") # Which backend (c/cpp/js)
let flags = getEnv("NIMFLAGS", "") # Extra flags for the compiler
let verbose = getEnv("V", "") notin ["", "0"]
let platform = getEnv("PLATFORM", "")
let testArguments = [
  # Counts buffers with secrets. BIP-38 takes minutes without the optimizer.
  "--opt:speed -d:hdkeysTestHooks",
  "-d:release",
  "-d:release --threads:off -d:hdkeysTestHooks",
]

let cfg =
  " --styleCheck:usages --styleCheck:error" &
  " --warningAsError:UnusedImport --warningAsError:BareExcept" &
  " --warningAsError:ResultShadowed --warningAsError:ImplicitDefaultValue" &
  " --hintAsError:DuplicateModuleImport --hintAsError:XDeclaredButNotUsed" &
  (if verbose: "" else: " --verbosity:0") &
  " --skipParentCfg --skipUserCfg --outdir:build -f " &
  quoteShell("--nimcache:build/nimcache/$projectName")

proc build(args, path: string) =
  exec nimc & " " & lang & " " & cfg & " " & flags & " " & args & " " & path

proc run(args, path: string) =
  build args & " -r", path

task test, "Run all tests":
  for args in testArguments:
    run args & " --mm:refc", "tests/all_tests"
    run args & " --mm:orc", "tests/all_tests"
  when defined(macosx):
    # Inlining across modules can move secrets to a part of the stack that is not
    # wiped
    run "-d:release -d:lto -d:hdkeysTestHooks --mm:refc", "tests/test_wiping"
    run "-d:release -d:lto -d:hdkeysTestHooks --mm:orc", "tests/test_wiping"

task test_asan, "Run all tests with ASAN":
  if platform != "x86":
    # https://clang.llvm.org/docs/AddressSanitizer.html
    putEnv("ASAN_OPTIONS", "detect_leaks=0:detect_stack_use_after_return=1")
    # https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html
    putEnv("UBSAN_OPTIONS", "print_stacktrace=1")
    run "-d:release --mm:orc -d:useMalloc --cc:clang --debugger:native" &
      " --passC:-fsanitize=address,undefined" &
      " --passL:-fsanitize=address,undefined" &
      " --passC:-fno-sanitize-recover=undefined" &
      " --passC:-fno-sanitize-merge" &
      # In C++, Nim declares the text of a string as an array with one element, so
      # that strings of one character look too small for their type
      # https://github.com/nim-lang/Nim/issues/23913
      (if lang == "cpp": " --passC:-fno-sanitize=object-size" else: "") &
      " --passC:-fno-omit-frame-pointer", "tests/all_tests"

let
  fuzzSeconds = getEnv("FUZZ_SECONDS", "100")
  fuzzTime =
    if fuzzSeconds == "": " "
    else: " --duration=" & fuzzSeconds & " "

task fuzz, "Run fuzzing tests":
  for target in [
      "addresses", "bip38", "core", "hd", "monero", "monero_phrases", "paths",
      "slip39"]:
    for fuzzer in ["libFuzzer", "honggfuzz", "afl"]:
      when defined(macosx):
        if fuzzer == "honggfuzz":
          continue
      exec "ntu fuzz --fuzzer=" & fuzzer & fuzzTime &
        "--corpus=tests/fuzzing/corpus/" & target &
        " tests/fuzzing/fuzz_" & target
