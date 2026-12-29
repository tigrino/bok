"""The make targets for the library, run on copies of the source without network."""
import hashlib
import os
import re
import shutil
import stat

from harness import test

NOT_COPIED = {"build", ".git", "local"}
COMPILERS = {"arm64-v8a": ("arm64", "", "aarch64-linux-android26-clang"), "armeabi-v7a": ("arm", "7", "armv7a-linux-androideabi26-clang"),
             "x86_64": ("amd64", "", "x86_64-linux-android26-clang"), "x86": ("386", "", "i686-linux-android26-clang")}


def copy(t, name):
    """A copy of the source with vendor/, as after make vendor. No history and no results."""
    if not os.path.isdir(f"{t.root}/vendor"):
        t.skip("vendor/ is missing, run make vendor")
    to = t.path(name)
    shutil.copytree(t.root, to, symlinks=True, ignore=lambda d, names: [n for n in names if d == t.root and n in NOT_COPIED])
    return to


def make(t, where, *arguments, path=None, env=None, timeout=240):
    """Runs make with a clean environment."""
    keep = {k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "LANG", "USER", "GOCACHE", "GOMODCACHE", "GOPATH")}
    return t.run("make", "-C", where, *arguments, timeout=timeout, env={**keep, "GOPROXY": "off", **({"PATH": path} if path else {}), **(env or {})})


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def alignments(t, path):
    out = t.run("readelf", "-lW", path).out
    return [int(x.split()[-1], 16) for x in out.splitlines() if x.split()[:1] == ["LOAD"]]


@test(secs=60, timeout=400, cost=6)
def libbok(t):
    """make libbok: identical files from two directories, soname, alignment, exported functions, version"""
    one, two = copy(t, "one"), copy(t, "a/much/longer/directory/name")
    # A cache of its own for one of them, so that the result is not simply the same file. Settings
    # of the user must not matter, neither for the bytes nor for the processor that is needed.
    user = {"CGO_CFLAGS": "-O0 -g", "CGO_LDFLAGS": "-Wl,-z,max-page-size=4096", "GOAMD64": "v3", "GOFIPS140": "latest",
            "GOEXPERIMENT": "nosimd", "GO_LDFLAGS": "-X main.version=other", "GOFLAGS": "-tags=other"}
    for where, env in ((one, {"GOCACHE": t.path("cache")}), (two, user)):
        r = make(t, where, "libbok", "BOK_VERSION=v1.2.3", env=env)
        t.need(r.returncode == 0, f"make libbok: {r.err[-1500:]}")
    shutil.rmtree(t.path("cache"), ignore_errors=True)
    a, b = f"{one}/build/libbok", f"{two}/build/libbok"
    t.equal(sorted(os.listdir(a)), ["bok.h", "libbok.so"], "files in build/libbok")
    t.equal(digest(f"{a}/libbok.so"), digest(f"{b}/libbok.so"), "the two libraries")
    t.equal(digest(f"{a}/bok.h"), digest(f"{b}/bok.h"), "the two headers")
    t.check(min(alignments(t, f"{a}/libbok.so")) >= 0x4000, "alignment of all segments")
    dynamic = t.run("readelf", "-dW", f"{a}/libbok.so").out
    t.check("soname: [libbok.so]" in dynamic, "soname")
    t.check("BUILD_ID" not in t.run("readelf", "-SW", f"{a}/libbok.so").out.upper().replace(".NOTE.GO.BUILDID", ""), "no build ID of the linker")
    with open(f"{a}/libbok.so", "rb") as f:
        content = f.read()
    for name, place in (("the source", one), ("the home directory", os.environ.get("HOME", "/none"))):
        t.check(place.encode() not in content, f"the library does not contain the path of {name}")
    names = {x.split()[-1] for x in t.run("nm", "-D", "--defined-only", f"{a}/libbok.so").out.splitlines()}
    with open(f"{a}/bok.h") as f:
        declared = set(re.findall(r"\b(bok_\w+)\(", f.read()))
    with open(f"{t.root}/doc/DESIGN.md") as f:
        documented = re.search(r"(?ms)^### 12\.1 .*?^```c\n(.*?)^```$", f.read())[1]
    t.equal(declared, set(re.findall(r"\b(bok_\w+)\(", documented)), "functions in bok.h and in section 12.1")
    t.equal(declared - names, set(), "functions of bok.h that are not exported")
    # Go would export its own helpers too, and names like fatalf could collide with other libraries.
    t.equal(sorted(names - declared), [], "other exported symbols")
    import ctypes
    lib = ctypes.CDLL(f"{a}/libbok.so")
    lib.bok_version.restype = ctypes.c_char_p
    t.check(b'"bok":"1.2.3"' in lib.bok_version(), f"version: {lib.bok_version()}")


@test(secs=2)
def android_errors(t):
    """make android: the documented errors, before anything is built"""
    where = copy(t, "source")
    ndk = fake_ndk(t, ["arm64-v8a"])
    for what, arguments, text in (
            ("no NDK", [], "android: set NDK to the directory of the Android NDK"),
            ("empty NDK", ["NDK="], "android: set NDK to the directory of the Android NDK"),
            ("NDK is no directory", ["NDK=/nonexistent"], "android: set NDK to the directory of the Android NDK"),
            ("NDK is a file", [f"NDK={where}/Makefile"], "android: set NDK to the directory of the Android NDK"),
            ("unknown ABI", [f"NDK={ndk}", "ABIS=arm64-v8a mips"], "android: unknown ABI mips"),
            ("no compiler", [f"NDK={ndk}", "ABIS=x86"], "android: no compiler for x86 in NDK"),
            ("no compiler for the second ABI", [f"NDK={ndk}", "ABIS=arm64-v8a x86"], "android: no compiler for x86 in NDK"),
            ("empty NDK directory", [f"NDK={t.path('source/doc')}"], None)):
        os.makedirs(f"{where}/build/android/arm64-v8a", exist_ok=True)
        with open(f"{where}/build/android/arm64-v8a/libbok.so", "w") as f:
            f.write("old")
        r = make(t, where, "android", *arguments)
        t.check(r.returncode != 0, f"{what}: exit code")
        t.check(text is None or text in r.err.splitlines(), f"{what}: expected {text!r} in {r.err!r}")
        t.check("go build" not in r.out, f"{what}: nothing is built")


def fake_ndk(t, abis, alignment="0x4000"):
    """A directory with the structure of an NDK. Its programs only record that they were called."""
    ndk = t.path("ndk-" + "-".join(abis) + alignment)
    folder = f"{ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin"
    for abi in abis:
        script(f"{folder}/{COMPILERS[abi][2]}", f'echo "$0 $*" >>{ndk}/calls\\nexit 1')
    script(f"{folder}/llvm-readelf", f'echo "$0 $*" >>{ndk}/calls\\n'
           f'echo "  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x1ad4a0 0x1ad4a0 R   {alignment}"')
    return ndk


def script(path, body):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("#!/bin/sh\\n".replace("\\n", "\n") + body.replace("\\n", "\n") + "\n")
    os.chmod(path, stat.S_IRWXU)


# Stands for the go command. Everything but the build of the library goes to the real one.
FAKE_GO = r'''case " $* " in
*" -buildmode=c-shared "*)
	{ echo "== CGO_ENABLED=$CGO_ENABLED GOOS=$GOOS GOARCH=$GOARCH GOARM=$GOARM CC=$CC CGO_CFLAGS=$CGO_CFLAGS CGO_LDFLAGS=$CGO_LDFLAGS GOTOOLCHAIN=$GOTOOLCHAIN GOENV=$GOENV GOAMD64=$GOAMD64 GO386=$GO386 GOARM64=$GOARM64 GOEXPERIMENT=$GOEXPERIMENT GOFIPS140=$GOFIPS140"
	for a in "$@"; do echo "arg $a"; done; } >>"$RECORD"
	while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
	mkdir -p "$(dirname "$out")" && cp "$LIBRARY" "$out" && echo "generated" >"${out%.so}.h" ;;
*) exec REAL "$@" ;;
esac'''


def record_builds(t, where, ndk, *arguments, library=None):
    """Runs make android with a go command that records its calls. Returns make's result and the calls."""
    real = shutil.which(os.environ.get("GO", "go"))
    script(t.path("bin/go"), FAKE_GO.replace("REAL", real))
    record = t.path("record")
    if os.path.exists(record):
        os.unlink(record)
    r = make(t, where, "android", f"NDK={ndk}", f"GO={t.path('bin/go')}", "BOK_VERSION=1.2.3", *arguments,
             env={"RECORD": record, "LIBRARY": library or t.libbok})
    calls = []
    if os.path.exists(record):
        with open(record) as f:
            for line in f.read().splitlines():
                if line.startswith("== "):
                    calls.append((dict(x.split("=", 1) for x in re.findall(r"(\w+=\S*)", line)), []))
                else:
                    calls[-1][1].append(line[4:])
    return r, calls


@test(secs=8, library=True)
def android_commands(t):
    """make android with a fake NDK: compiler, architecture and flags for each ABI, files, licences"""
    where = copy(t, "source")
    ndk = fake_ndk(t, list(COMPILERS))
    os.makedirs(f"{where}/build/android/old")
    r, calls = record_builds(t, where, ndk)
    t.need(r.returncode == 0, f"make android: {r.err[-1500:]}")
    t.equal(sorted(c[0]["GOARCH"] for c in calls), ["386", "amd64", "arm", "arm64"], "architectures that were built")
    folder = f"{ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin"
    for env, args in calls:
        abi = next(a for a, (arch, _, _) in COMPILERS.items() if arch == env["GOARCH"])
        _, arm, compiler = COMPILERS[abi]
        want = {"CGO_ENABLED": "1", "GOOS": "android", "CC": f"{folder}/{compiler}", "CGO_CFLAGS": "-O2", "CGO_LDFLAGS": "",
                "GOTOOLCHAIN": "local", "GOENV": "off", "GOAMD64": "v1", "GO386": "sse2", "GOARM64": "v8.0", "GOEXPERIMENT": "", "GOFIPS140": "off"}
        t.equal({k: env[k] for k in want}, want, f"{abi}: environment")
        t.check(not arm or env["GOARM"] == arm, f"{abi}: GOARM is {env['GOARM']}")
        flags = " ".join(args[args.index("-ldflags") + 1].split()) if "-ldflags" in args else ""
        t.check(args[0] == "build" and {"-mod=vendor", "-trimpath", "-buildmode=c-shared", "./cmd/libbok"} <= set(args), f"{abi}: arguments {args}")
        t.equal(flags, "-s -w -buildid= -X main.version=1.2.3 -linkmode=external '-extldflags=-Wl,--build-id=none "
                f"-Wl,-z,max-page-size=16384 -Wl,-soname,libbok.so -Wl,--version-script={where}/cmd/libbok/exports.map'", f"{abi}: flags for the linker")
        t.check(args[args.index("-o") + 1].endswith(f"build/android/{abi}/libbok.so"), f"{abi}: result")
    out = f"{where}/build/android"
    t.equal(sorted(os.listdir(out)), sorted(["LICENCES.txt", *COMPILERS, "bok.h"]), "files in build/android, without old ones")
    t.equal([os.listdir(f"{out}/{a}") for a in COMPILERS], [["libbok.so"]] * 4, "no header from Go next to the libraries")
    t.equal(digest(f"{out}/bok.h"), digest(f"{os.path.dirname(t.libbok)}/bok.h"), "the header")
    with open(f"{ndk}/calls") as f:
        asked = f.read()
    for abi in ("arm64-v8a", "x86_64"):
        t.check(re.search(rf"llvm-readelf -lW \S*{abi}/libbok\.so", asked), f"{abi}: the alignment is checked with the NDK's program")
    with open(f"{out}/LICENCES.txt") as f:
        licences = f.read()
    with open(f"{where}/debian/copyright") as f:
        copyright_ = f.read()
    t.check(licences.startswith(copyright_), "LICENCES.txt begins with debian/copyright")
    rest = licences[len(copyright_):]
    t.check("Apache License" in rest and "Version 2.0, January 2004" in rest and "END OF TERMS AND CONDITIONS" in rest, "the full Apache licence follows")
    for name in ("Slack Technologies", "The Go Authors", "Zenkoff"):
        t.check(name in licences, f"licences name {name}")
    r, calls = record_builds(t, where, ndk, "ABIS=x86_64 arm64-v8a")
    t.equal((r.returncode, sorted(c[0]["GOARCH"] for c in calls)), (0, ["amd64", "arm64"]), "ABIS selects two")
    t.equal(sorted(os.listdir(out)), ["LICENCES.txt", "arm64-v8a", "bok.h", "x86_64"], "only these are there")
    r = make(t, where, "clean")
    t.check(r.returncode == 0 and not os.path.exists(out), "make clean removes them")


@test(secs=4, library=True)
def android_refused(t):
    """make android fails for a wrong alignment, a compiler that fails, and an unknown module"""
    where = copy(t, "source")
    ndk = fake_ndk(t, ["arm64-v8a"], "0x1000")
    r, _ = record_builds(t, where, ndk, "ABIS=arm64-v8a")
    t.check(r.returncode != 0, "an alignment of 0x1000 is an error")
    t.check(not os.path.exists(f"{where}/build/android/arm64-v8a/libbok.so"), "the library with the wrong alignment is deleted")
    # The real go command calls the compiler of the NDK, which fails here.
    good = fake_ndk(t, ["arm64-v8a"])
    r = make(t, where, "android", f"NDK={good}", "ABIS=arm64-v8a")
    t.check(r.returncode != 0 and not os.path.exists(f"{where}/build/android/arm64-v8a/libbok.so"), "a compiler that fails")
    with open(f"{good}/calls") as f:
        t.check(COMPILERS["arm64-v8a"][2] in f.read(), "Go called the compiler of the NDK")
    # A file that contains a module which debian/copyright does not name.
    path = f"{where}/debian/copyright"
    with open(path) as f:
        text = f.read()
    changed = text.replace("golang.org/x/crypto", "golang.org/x/nothing")
    t.need(changed != text, "precondition: debian/copyright names golang.org/x/crypto")
    with open(path, "w") as f:
        f.write(changed)
    r, _ = record_builds(t, where, good, "ABIS=arm64-v8a")
    t.check(r.returncode != 0, "a module without a licence is an error")


@test(secs=60, timeout=400, cost=5, namespace=False)
def no_compiler(t):
    """Program and package build without a C compiler, the library reports that it needs one"""
    where = copy(t, "source")
    os.makedirs(t.path("tools"))
    # Everything of this system except compilers.
    hidden = re.compile(r"(.*-)?(gcc|cc|clang|c\+\+|g\+\+|tcc|c89|c99|cpp)(-[\d.]+)?$")
    for folder in reversed(os.environ["PATH"].split(":") + ["/usr/sbin", "/sbin"]):
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            to = t.path(f"tools/{name}")
            if not hidden.match(name) and not os.path.lexists(to):
                os.symlink(f"{folder}/{name}", to)
    t.need(not shutil.which("cc", path=t.path("tools")) and not shutil.which("gcc", path=t.path("tools")), "no compiler in the path")
    r = make(t, where, "build", "BOK_VERSION=1.2.3", path=t.path("tools"))
    t.check(r.returncode == 0 and os.path.exists(f"{where}/build/bin/bok"), f"make build: {r.err[-800:]}")
    r = make(t, where, "libbok", path=t.path("tools"))
    t.check(r.returncode != 0 and not os.path.exists(f"{where}/build/libbok/libbok.so"), "make libbok fails without a compiler")
    if shutil.which("dpkg-buildpackage") and shutil.which("dh"):
        r = make(t, where, "deb", "BOK_VERSION=1.2.3", path=t.path("tools"))
        t.check(r.returncode == 0, f"make deb: {r.err[-1500:]}")
        made = [f for f in os.listdir(f"{where}/build") if f.endswith(".deb")]
        t.check(len(made) == 1, f"one package: {made}")
        listing = t.run("dpkg-deb", "-c", f"{where}/build/{made[0]}").out if made else "libbok"
        t.check("libbok" not in listing, "the package does not contain the library")
    else:
        t.note(package="not built, dpkg-dev or debhelper is missing")


@test(secs=3)
def targets(t):
    """make help names the targets, and a broken vendor/ or header is noticed"""
    where = copy(t, "source")
    out = make(t, where, "help").out
    for name in ("libbok", "android", "test-net", "build"):
        t.check(re.search(rf"make {name}\b|make +build", out), f"make help mentions {name}")
    # bok.h and the exported functions are compared by the C compiler.
    path = f"{where}/cmd/libbok/bok.h"
    with open(path) as f:
        text = f.read()
    with open(path, "w") as f:
        f.write(text.replace("int tun_fd, int log_fd", "long tun_fd, int log_fd"))
    r = make(t, where, "libbok")
    t.check(r.returncode != 0 and "bok_start" in r.err, f"a header that differs from the code stops the build: {r.err[-300:]!r}")
