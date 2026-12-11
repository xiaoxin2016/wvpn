#!/bin/bash
# Runs inside an AlmaLinux 8 container (glibc 2.28, the baseline of Kylin V10,
# UOS 20 and RHEL 8) and writes /out/guacd-linux-amd64.tar.gz: guacd with its
# RDP support and every shared library it needs beyond glibc, so it runs on
# any x86_64 Linux with glibc 2.28 or later with nothing else installed.
#
#  - FreeRDP is AlmaLinux 8's own source package — 2.11.7 with the
#    distribution's security patches applied exactly as it ships them — built
#    lean (no X11/Wayland client, no printer, drive, serial, smart-card or USB
#    redirection, none of which a gateway enables) and with its install
#    prefix at /proc/self/cwd: FreeRDP finds its channel plugins under a path
#    fixed when it is compiled, and this one resolves to the directory guacd is
#    started in, which the gateway makes the unpacked bundle.
#  - guacamole-server is the Apache source release, checked against its hash,
#    with the patches in patches/ (each says what it changes and why).
#  - OpenSSL, cairo and the image libraries are AlmaLinux 8's packages, which
#    the distribution keeps patching.
# BUILDINFO records every source and package that went in.
set -euo pipefail

GUAC_VERSION=1.6.0
GUAC_SHA256=8bc45675da96d7b6f39728160181e3d4ff3c08f460f6d26de5805b642bf13f2b
GUAC_URL=https://dlcdn.apache.org/guacamole/$GUAC_VERSION/source/guacamole-server-$GUAC_VERSION.tar.gz
FREERDP_SRPM=freerdp-2.11.7-16.el8_10
RUNTIME_PREFIX=/proc/self/cwd
FR=/build/freerdp-root            # FreeRDP installed here, as if at $RUNTIME_PREFIX
STAGE=/stage/guacd

# Prefer the https origin over the mirror list: some proxies refuse plain http.
sed -i -e 's|^mirrorlist=|#mirrorlist=|' -e 's|^# *baseurl=https://repo.almalinux.org|baseurl=https://repo.almalinux.org|' /etc/yum.repos.d/*.repo
dnf -y -q install dnf-plugins-core
dnf config-manager --set-enabled powertools
dnf -y -q install gcc gcc-c++ make cmake libtool findutils file tar gzip rpm-build patch \
	cairo-devel libjpeg-turbo-devel libpng-devel libuuid-devel libwebp-devel openssl-devel zlib-devel

# --- FreeRDP from the distribution's source package -------------------------
cd /build
dnf -q download --source "$FREERDP_SRPM"
rpm -i --nosignature "$FREERDP_SRPM.src.rpm" 2>/dev/null
rpmbuild -bp --nodeps ~/rpmbuild/SPECS/freerdp.spec > /build/freerdp-prep.log 2>&1
patches=$(grep -c "^Patch[0-9]*:" ~/rpmbuild/SPECS/freerdp.spec)
echo "FreeRDP: $FREERDP_SRPM, $patches distribution patches applied"
cd ~/rpmbuild/BUILD/FreeRDP-2.11.7
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX=$RUNTIME_PREFIX -DCMAKE_INSTALL_LIBDIR=lib64 \
	-DWITH_CLIENT=ON -DWITH_SERVER=OFF -DWITH_SAMPLE=OFF -DWITH_MANPAGES=OFF \
	-DWITH_CHANNELS=ON -DBUILTIN_CHANNELS=OFF \
	-DWITH_X11=OFF -DWITH_WAYLAND=OFF -DWITH_DIRECTFB=OFF \
	-DWITH_ALSA=OFF -DWITH_PULSE=OFF -DWITH_OSS=OFF -DWITH_CUPS=OFF -DWITH_PCSC=OFF \
	-DWITH_FFMPEG=OFF -DWITH_DSP_FFMPEG=OFF -DWITH_GSM=OFF -DWITH_LAME=OFF -DWITH_FAAC=OFF -DWITH_FAAD2=OFF \
	-DWITH_SOXR=OFF -DWITH_OPENH264=OFF -DWITH_OPENCL=OFF -DWITH_GSSAPI=OFF -DWITH_ICU=OFF -DWITH_LIBSYSTEMD=OFF \
	-DWITH_CAIRO=ON -DWITH_JPEG=ON -DWITH_OPENSSL=ON -DWITH_ZLIB=ON -DWITH_SSE2=ON \
	-DCHANNEL_DRIVE=OFF -DCHANNEL_PRINTER=OFF -DCHANNEL_SERIAL=OFF -DCHANNEL_PARALLEL=OFF \
	-DCHANNEL_SMARTCARD=OFF -DCHANNEL_URBDRC=OFF -DCHANNEL_RDP2TCP=OFF -DCHANNEL_TSMF=OFF \
	> /build/freerdp-cmake.log
cmake --build build -j"$(nproc)" > /build/freerdp-build.log
DESTDIR=$FR cmake --install build > /build/freerdp-install.log
FRP=$FR$RUNTIME_PREFIX            # where FreeRDP's files sit now

# --- guacamole-server ----------------------------------------------------------
cd /build
curl -fsSL -o guacamole-server.tar.gz "$GUAC_URL"
echo "$GUAC_SHA256  guacamole-server.tar.gz" | sha256sum -c -
tar -xzf guacamole-server.tar.gz
cd guacamole-server-$GUAC_VERSION
for p in /scripts/patches/*.patch; do
	echo "applying $(basename "$p")"
	patch -p1 --no-backup-if-mismatch < "$p"
done
# Compile against FreeRDP where it sits now; run against it in the bundle.
mkdir -p /build/pc
for f in "$FRP"/lib64/pkgconfig/*.pc; do
	sed "s|^prefix=.*|prefix=$FRP|" "$f" > "/build/pc/$(basename "$f")"
done
export PKG_CONFIG_PATH=/build/pc
export LDFLAGS="-L$FRP/lib64 -Wl,-rpath-link,$FRP/lib64"
./configure --prefix=/opt/guacd --disable-guacenc --disable-guaclog --disable-static \
	--with-freerdp-plugin-dir=/opt/guacd/lib64/freerdp2 \
	--without-pango --without-libssh2 --without-libtelnet --without-libvncserver \
	--without-libwebsockets --without-pulse --without-vorbis \
	--without-libavcodec --without-libavformat --without-libavutil --without-libswscale > /build/configure.log
grep -E "freerdp \.+ |RDP \.+ " /build/configure.log
grep -q "RDP \.* yes" /build/configure.log
make -j"$(nproc)" > /build/make.log
make install > /build/install.log

# --- the bundle ------------------------------------------------------------------
# guacd/sbin/guacd, guacd/lib/ (shared libraries), guacd/lib64/freerdp2/
# (channel plugins, found through /proc/self/cwd), licences, BUILDINFO, MANIFEST.
rm -rf "$STAGE"
mkdir -p "$STAGE/sbin" "$STAGE/lib" "$STAGE/lib64/freerdp2" "$STAGE/licenses"
cp -a /opt/guacd/sbin/guacd "$STAGE/sbin/"
cp -a /opt/guacd/lib/libguac.so* /opt/guacd/lib/libguac-client-rdp.so* "$STAGE/lib/"
cp -a "$FRP"/lib64/libfreerdp2.so* "$FRP"/lib64/libfreerdp-client2.so* "$FRP"/lib64/libwinpr2.so* "$STAGE/lib/"
cp -a "$FRP"/lib64/freerdp2/*.so /opt/guacd/lib64/freerdp2/*.so "$STAGE/lib64/freerdp2/"

# Every shared library those load, except glibc's own: the target has those,
# and a copy of the dynamic loader or libc would not mix with its kernel ABI.
is_glibc() {
	case "$1" in
	ld-linux*|libc.so*|libm.so*|libdl.so*|libpthread.so*|librt.so*|libresolv.so*|libutil.so*|libnsl.so*|libanl.so*|libBrokenLocale.so*|libmvec.so*|linux-vdso*) return 0 ;;
	esac
	return 1
}
LIBS="$STAGE/lib"
PLUGINS="$STAGE/lib64/freerdp2"
# Plugins link against each other, so the loader searches both directories —
# here and, through LD_LIBRARY_PATH, when the gateway runs guacd.
SEARCH="$LIBS:$PLUGINS"
changed=1
while [ $changed = 1 ]; do
	changed=0
	for obj in "$STAGE"/sbin/guacd "$STAGE"/lib/*.so* "$STAGE"/lib64/freerdp2/*.so; do
		[ -L "$obj" ] && continue
		while read -r name path; do
			[ -n "$path" ] || continue
			is_glibc "$name" && continue
			if [ ! -e "$LIBS/$name" ] && [ ! -e "$PLUGINS/$name" ]; then
				cp -L "$path" "$LIBS/$name"
				changed=1
			fi
		done < <(LD_LIBRARY_PATH="$SEARCH" ldd "$obj" | awk '/=> \//{print $1, $3}')
	done
done
if LD_LIBRARY_PATH="$SEARCH" ldd "$STAGE"/sbin/guacd "$STAGE"/lib/*.so* "$STAGE"/lib64/freerdp2/*.so | grep "not found"; then
	echo "unresolved libraries" >&2
	exit 1
fi
strip --strip-unneeded "$STAGE"/sbin/guacd "$STAGE"/lib/*.so* "$STAGE"/lib64/freerdp2/*.so 2>/dev/null || true

# Licences: Guacamole's, FreeRDP's, and those of every package a library came from.
cp LICENSE "$STAGE/licenses/guacamole-server-LICENSE"
cp NOTICE "$STAGE/licenses/guacamole-server-NOTICE"
cp ~/rpmbuild/BUILD/FreeRDP-2.11.7/LICENSE "$STAGE/licenses/freerdp-LICENSE"
pkgs=$(for f in "$LIBS"/*.so*; do
	n=$(basename "$f")
	rpm -qf --qf '%{NAME}\n' "/usr/lib64/$n" 2>/dev/null || true
done | grep -v "not owned" | sort -u)
for p in $pkgs; do
	for d in /usr/share/licenses/$p /usr/share/doc/$p; do
		[ -d "$d" ] || continue
		find "$d" -maxdepth 1 -type f \( -iname '*licen*' -o -iname '*copying*' -o -iname '*notice*' -o -iname 'copyright' \) \
			-exec sh -c 'mkdir -p "$0/$1" && cp "$2" "$0/$1/"' "$STAGE/licenses" "$p" {} \;
	done
done

{
	echo "guacamole-server $GUAC_VERSION; FreeRDP 2.11.7 from $FREERDP_SRPM ($patches patches); $(cat /etc/redhat-release), $(ldd --version | head -1)"
	echo
	echo "guacamole-server: $GUAC_URL (sha256 $GUAC_SHA256), with: $(cd /scripts/patches && ls *.patch | tr '\n' ' ')"
	echo "FreeRDP: AlmaLinux 8 source package $FREERDP_SRPM.src.rpm, its $patches patches applied, built without X11/Wayland, audio backends, printer, drive, serial, parallel, smart-card, USB, rdp2tcp and TSMF"
	echo
	echo "packages the other bundled libraries come from:"
	for p in $pkgs; do rpm -q "$p"; done
} > "$STAGE/BUILDINFO"

# The manifest lets the gateway check every file each time it starts guacd.
(cd "$STAGE" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum | sed 's|  \./|  |') > "$STAGE/MANIFEST"

# A reproducible archive: fixed order, owners and times.
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C /stage -cf - guacd | gzip -n -9 > /out/guacd-linux-amd64.tar.gz
ls -l /out/guacd-linux-amd64.tar.gz
cat "$STAGE/BUILDINFO"
ls "$STAGE/lib64/freerdp2"
