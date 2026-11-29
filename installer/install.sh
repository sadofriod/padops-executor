#!/bin/sh

stage=argument
work=
work_created=no
backup=
version_dir=
config_path=
config_backup=
auth_path=
auth_backup=
current_path=
current_backup=
config_installed=no
auth_installed=no
current_installed=no
new_version_installed=no

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

fail() {
    failure_stage=$1
    failure_message=$2
    if [ -n "$config_path" ]; then
        if [ "$config_installed" = yes ]; then rm -f "$config_path"; fi
        if [ -n "$config_backup" ] && [ -e "$config_backup" ]; then
            mv "$config_backup" "$config_path"
        fi
    fi
    if [ -n "$auth_path" ]; then
        if [ "$auth_installed" = yes ]; then rm -f "$auth_path"; fi
        if [ -n "$auth_backup" ] && [ -e "$auth_backup" ]; then
            mv "$auth_backup" "$auth_path"
        fi
    fi
    if [ -n "$current_path" ]; then
        if [ "$current_installed" = yes ]; then rm -f "$current_path"; fi
        if [ -n "$current_backup" ] && [ -e "$current_backup" ]; then
            mv "$current_backup" "$current_path"
        fi
    fi
    if [ "$new_version_installed" = yes ] && [ -n "$version_dir" ] && [ -d "$version_dir" ]; then
        rm -rf "$version_dir"
    fi
    if [ -n "$backup" ] && [ -d "$backup" ] && [ -n "$version_dir" ]; then
        mv "$backup" "$version_dir"
    fi
    if [ "$work_created" = yes ] && [ -n "$work" ] && [ -d "$work" ]; then
        rm -rf "$work"
    fi
    printf '{"ok":false,"stage":"%s","error":"%s"}\n' \
        "$(json_escape "$failure_stage")" "$(json_escape "$failure_message")"
    exit 1
}

usage() {
    cat <<'EOF'
Usage: cat execd | sh install.sh --device-id <id> --pubkey-b64 <base64> [--home <path>]

Install ipad-execd from standard input. The default destination is
$HOME/.ipad-execd. No system service or listener is installed.
EOF
}

if [ "$#" -eq 1 ] && [ "$1" = "--help" ]; then
    usage
    exit 0
fi

device_id=
pubkey_b64=
install_home=${HOME:-}
if [ -n "$install_home" ]; then
    install_home=$install_home/.ipad-execd
fi

while [ "$#" -gt 0 ]; do
    case $1 in
        --device-id)
            [ "$#" -ge 2 ] || fail arguments 'missing value for --device-id'
            device_id=$2
            shift 2
            ;;
        --pubkey-b64)
            [ "$#" -ge 2 ] || fail arguments 'missing value for --pubkey-b64'
            pubkey_b64=$2
            shift 2
            ;;
        --home)
            [ "$#" -ge 2 ] || fail arguments 'missing value for --home'
            install_home=$2
            shift 2
            ;;
        *)
            fail arguments "unknown argument: $1"
            ;;
    esac
done

[ -n "$device_id" ] || fail arguments 'missing --device-id'
[ -n "$pubkey_b64" ] || fail arguments 'missing --pubkey-b64'
[ -n "$install_home" ] || fail arguments 'HOME is not set; pass --home'

home_root=${HOME:-}
[ -n "$home_root" ] || fail arguments 'HOME must be set'
home_root=$(CDPATH= cd "$home_root" 2>/dev/null && pwd -P) || fail arguments 'HOME must be an existing directory'
case $install_home in
    /*) ;;
    *)
        install_home=$home_root/$install_home
        ;;
esac
case $install_home in
    *'/../'*|*/..|*/./*|*/.) fail arguments '--home must not contain dot path components' ;;
esac
case $install_home in
    "$HOME"/*) ;;
    "$home_root"/*) ;;
    *) fail arguments '--home must be inside HOME' ;;
esac
install_parent=${install_home%/*}
install_leaf=${install_home##*/}
[ -d "$install_parent" ] || fail arguments '--home parent must already exist'
install_parent=$(CDPATH= cd "$install_parent" 2>/dev/null && pwd -P) || fail arguments 'could not resolve --home parent'
case $install_parent in
    "$home_root"|"$home_root"/*) ;;
    *) fail arguments '--home resolves outside HOME' ;;
esac
install_home=$install_parent/$install_leaf

stage=stdin
if ! mkdir -p "$install_home"; then
    fail "$stage" 'could not create installation directory'
fi
install_home=$(CDPATH= cd "$install_home" 2>/dev/null && pwd -P) || fail "$stage" 'could not resolve installation directory'
case $install_home in
    "$home_root"/*) ;;
    *) fail "$stage" 'installation directory resolves outside HOME' ;;
esac
work=$install_home/.bootstrap.$$
if ! mkdir "$work"; then
    fail "$stage" 'could not create temporary directory'
fi
work_created=yes
binary=$work/ipad-execd
if ! cat >"$binary"; then
    fail "$stage" 'could not read binary from stdin'
fi

stage=architecture
machine=$(uname -m 2>/dev/null) || fail "$stage" 'uname -m failed'
case $machine in
    aarch64|arm64) expected=b7 ;;
    x86_64|amd64) expected=3e ;;
    *) fail "$stage" "unsupported machine: $machine" ;;
esac
elf_bytes=$(od -An -tx1 -N20 "$binary" 2>/dev/null) || fail "$stage" 'could not read ELF header'
set -- $elf_bytes
[ "$#" -eq 20 ] || fail "$stage" 'input is not a complete ELF header'
[ "$1" = 7f ] && [ "$2" = 45 ] && [ "$3" = 4c ] && [ "$4" = 46 ] ||
    fail "$stage" 'input is not an ELF binary'
[ "$5" = 02 ] && [ "$6" = 01 ] || fail "$stage" 'only little-endian 64-bit ELF binaries are supported'
shift 18
actual=$1
shift
actual_second=$1
[ "$actual_second" = 00 ] || fail "$stage" 'unsupported ELF machine byte order'
[ "$actual" = "$expected" ] || fail "$stage" "binary architecture does not match uname -m ($machine)"

stage=version
if ! chmod 700 "$binary"; then
    fail "$stage" 'could not make binary executable'
fi
version_output=$("$binary" --version 2>/dev/null) || fail "$stage" 'binary --version failed'
version=${version_output##* }
[ -n "$version" ] || fail "$stage" 'binary returned an empty version'
case $version in
    *[!A-Za-z0-9._+-]*) fail "$stage" 'binary returned an invalid version' ;;
esac

stage=init
if ! "$binary" init --device-id "$device_id" --pubkey "$pubkey_b64" --config "$work/config.toml" >/dev/null 2>&1; then
    fail "$stage" 'ipad-execd init failed'
fi
[ -f "$work/config.toml" ] || fail "$stage" 'init did not create config.toml'
[ -f "$work/authorized_clients.toml" ] || fail "$stage" 'init did not create authorized_clients.toml'

stage=install
bin_dir=$install_home/bin
version_dir=$bin_dir/$version
if ! mkdir -p "$bin_dir"; then
    fail "$stage" 'could not create bin directory'
fi
if [ -e "$version_dir" ]; then
backup=$work/previous-version
    if ! mv "$version_dir" "$backup"; then
        fail "$stage" 'could not preserve previous version'
    fi
fi
if ! mkdir "$version_dir"; then
    fail "$stage" 'could not create version directory'
fi
new_version_installed=yes
if ! mv "$binary" "$version_dir/ipad-execd"; then
    fail "$stage" 'could not install versioned binary'
fi

config_path=$install_home/config.toml
config_backup=$work/old-config.toml
if [ -e "$config_path" ] && ! mv "$config_path" "$config_backup"; then
    fail "$stage" 'could not preserve existing config.toml'
fi
if ! mv "$work/config.toml" "$config_path"; then
    fail "$stage" 'could not install config.toml'
fi
config_installed=yes
auth_path=$install_home/authorized_clients.toml
auth_backup=$work/old-authorized_clients.toml
if [ -e "$auth_path" ] && ! mv "$auth_path" "$auth_backup"; then
    fail "$stage" 'could not preserve existing authorized_clients.toml'
fi
if ! mv "$work/authorized_clients.toml" "$auth_path"; then
    fail "$stage" 'could not install authorized_clients.toml'
fi
auth_installed=yes

current_tmp=$bin_dir/.current.$$
current_path=$bin_dir/current
current_backup=$work/old-current
if ! ln -s "$version" "$current_tmp"; then
    fail "$stage" 'could not create bin/current pointer'
fi
if [ -e "$current_path" ] && ! mv "$current_path" "$current_backup"; then
    rm -f "$current_tmp"
    fail "$stage" 'could not preserve bin/current pointer'
fi
if ! mv "$current_tmp" "$current_path"; then
    rm -f "$current_tmp"
    fail "$stage" 'could not update bin/current'
fi
current_installed=yes

if [ -d "$backup" ]; then
    rm -rf "$backup"
fi
if [ -e "$current_backup" ]; then
    rm -f "$current_backup"
fi
config_backup=
auth_backup=
version_dir=
backup=
config_path=
auth_path=
current_path=
rm -rf "$work"
work=
work_created=no
printf '{"ok":true,"version":"%s","path":"%s","device_id":"%s"}\n' \
    "$(json_escape "$version")" "$(json_escape "$install_home/bin/current/ipad-execd")" \
    "$(json_escape "$device_id")"
exit 0
