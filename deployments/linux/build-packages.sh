#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: deployments/linux/build-packages.sh --version MAJOR.MINOR.PATCH [options]

Options:
  --arch amd64|arm64|all   Architecture(s) to package (default: all)
  --format deb|rpm|all     Package format(s) to build (default: all)
  --input-dir DIR          Directory containing wcf-client-linux-ARCH binaries
                           (default: bin)
  --output-dir DIR         Package output directory (default: bin/packages)

Set SOURCE_DATE_EPOCH to the source commit timestamp for reproducible metadata.
The script requires dpkg-deb for deb packages and rpmbuild for rpm packages.
EOF
}

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(CDPATH= cd -- "$script_dir/../.." && pwd)"
version=""
selected_arch="all"
selected_format="all"
input_dir="$repo_dir/bin"
output_dir="$repo_dir/bin/packages"

while (($#)); do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      version="$2"
      shift 2
      ;;
    --arch)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      selected_arch="$2"
      shift 2
      ;;
    --format)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      selected_format="$2"
      shift 2
      ;;
    --input-dir)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      input_dir="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      output_dir="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  printf 'Version must be numeric MAJOR.MINOR.PATCH, got %q\n' "$version" >&2
  exit 2
}
case "$selected_arch" in amd64|arm64|all) ;; *) printf 'Unsupported architecture: %s\n' "$selected_arch" >&2; exit 2 ;; esac
case "$selected_format" in deb|rpm|all) ;; *) printf 'Unsupported package format: %s\n' "$selected_format" >&2; exit 2 ;; esac

source_date_epoch="${SOURCE_DATE_EPOCH:-0}"
[[ "$source_date_epoch" =~ ^[0-9]+$ ]] || {
  printf 'SOURCE_DATE_EPOCH must be a non-negative integer\n' >&2
  exit 2
}

if [[ "$selected_arch" == all ]]; then
  arches=(amd64 arm64)
else
  arches=("$selected_arch")
fi
if [[ "$selected_format" == all ]]; then
  formats=(deb rpm)
else
  formats=("$selected_format")
fi

for format in "${formats[@]}"; do
  case "$format" in
    deb) command -v dpkg-deb >/dev/null || { printf 'dpkg-deb is required to build deb packages\n' >&2; exit 1; } ;;
    rpm) command -v rpmbuild >/dev/null || { printf 'rpmbuild is required to build rpm packages\n' >&2; exit 1; } ;;
  esac
done
command -v file >/dev/null || { printf 'file is required to validate static binaries\n' >&2; exit 1; }

mkdir -p -- "$output_dir"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/wcf-linux-packages.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT

touch_tree() {
  find "$1" -exec touch -h -d "@$source_date_epoch" {} +
}

validate_binary() {
  local binary="$1" arch="$2" description expected
  [[ -f "$binary" && -x "$binary" ]] || {
    printf 'Missing executable input: %s\n' "$binary" >&2
    exit 1
  }
  description="$(file -b -- "$binary")"
  case "$arch" in
    amd64) expected='x86-64' ;;
    arm64) expected='ARM aarch64' ;;
  esac
  [[ "$description" == ELF\ 64-bit* && "$description" == *"$expected"* && "$description" == *'statically linked'* ]] || {
    printf 'Input is not the expected static Linux %s ELF: %s (%s)\n' "$arch" "$binary" "$description" >&2
    exit 1
  }
}

build_deb() {
  local arch="$1" binary="$2" root="$work_dir/deb-$arch" output
  rm -rf -- "$root"
  install -D -m 0755 "$binary" "$root/usr/bin/wcf-client"
  install -D -m 0644 "$script_dir/wcf-client.service" "$root/usr/lib/systemd/user/wcf-client.service"
  install -D -m 0644 "$script_dir/wcf-client.desktop" "$root/usr/share/applications/wcf-client.desktop"
  install -D -m 0644 "$script_dir/README.Linux" "$root/usr/share/doc/wcf-client/README.Linux"
  for notice in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
    install -D -m 0644 "$repo_dir/$notice" "$root/usr/share/doc/wcf-client/$notice"
  done
  mkdir -p -- "$root/DEBIAN"
  sed -e "s/@VERSION@/$version/g" -e "s/@DEB_ARCH@/$arch/g" \
    "$script_dir/debian/control.in" >"$root/DEBIAN/control"
  chmod 0644 "$root/DEBIAN/control"
  install -m 0755 "$script_dir/debian/postinst" "$root/DEBIAN/postinst"
  touch_tree "$root"
  output="$output_dir/wcf-client-linux-$arch.deb"
  rm -f -- "$output"
  dpkg-deb --root-owner-group --uniform-compression -Zxz -z9 \
    --build "$root" "$output"
  printf 'Built %s\n' "$output"
}

build_rpm() {
  local arch="$1" binary="$2" rpm_arch topdir built output
  case "$arch" in
    amd64) rpm_arch=x86_64 ;;
    arm64) rpm_arch=aarch64 ;;
  esac
  topdir="$work_dir/rpm-$arch"
  mkdir -p -- "$topdir/BUILD" "$topdir/BUILDROOT" "$topdir/RPMS" "$topdir/SOURCES" "$topdir/SPECS" "$topdir/SRPMS"
  install -m 0755 "$binary" "$topdir/SOURCES/wcf-client"
  install -m 0644 "$script_dir/wcf-client.service" "$topdir/SOURCES/wcf-client.service"
  install -m 0644 "$script_dir/wcf-client.desktop" "$topdir/SOURCES/wcf-client.desktop"
  install -m 0644 "$script_dir/README.Linux" "$topdir/SOURCES/README.Linux"
  for notice in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
    install -m 0644 "$repo_dir/$notice" "$topdir/SOURCES/$notice"
  done
  install -m 0644 "$script_dir/wcf-client.spec" "$topdir/SPECS/wcf-client.spec"
  touch_tree "$topdir"
  SOURCE_DATE_EPOCH="$source_date_epoch" rpmbuild -bb "$topdir/SPECS/wcf-client.spec" \
    --target "$rpm_arch" \
    --define "_topdir $topdir" \
    --define "wcf_version $version" \
    --define "_buildhost reproducible.webcook.invalid" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    --define "_binary_payload w9.xzdio" \
    --define "__strip /bin/true"
  built="$(find "$topdir/RPMS/$rpm_arch" -maxdepth 1 -type f -name 'wcf-client-*.rpm' -print -quit)"
  [[ -n "$built" ]] || { printf 'rpmbuild did not produce an artifact for %s\n' "$arch" >&2; exit 1; }
  output="$output_dir/wcf-client-linux-$arch.rpm"
  install -m 0644 "$built" "$output"
  touch -h -d "@$source_date_epoch" "$output"
  printf 'Built %s\n' "$output"
}

for arch in "${arches[@]}"; do
  binary="$input_dir/wcf-client-linux-$arch"
  validate_binary "$binary" "$arch"
  for format in "${formats[@]}"; do
    case "$format" in
      deb) build_deb "$arch" "$binary" ;;
      rpm) build_rpm "$arch" "$binary" ;;
    esac
  done
done
