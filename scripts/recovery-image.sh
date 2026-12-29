# SPDX-License-Identifier: Apache-2.0
# Invoked by the recovery test inside its private, disposable directory.
set -euo pipefail
export LC_ALL=C
mkdir root
mkdir root/{bin,dev,proc,sys,modules,state,tmp}
cp "$1" root/consumer.test
cp baseline candidate root/
: > libraries
for tool in busybox ip nft unshare; do
    path=$(command -v "$tool")
    cp -L "$path" root/bin/
    # A static BusyBox has no interpreter and ldd exits nonzero for it.
    headers=$(readelf -lW "$path")
    if grep -qE '^[[:space:]]*INTERP[[:space:]]' <<<"$headers"; then
        deps=$(ldd "$path")
        if grep -q '=> not found' <<<"$deps"; then
            echo "Missing shared library for $tool" >&2
            exit 1
        fi
        awk '/\// {print $(NF-1)}' <<<"$deps" >> libraries
    fi
done
sort -u libraries | while read -r lib; do cp -L --parents "$lib" root; done
for module in virtio_pci virtio_blk ext4 nf_tables veth; do
    modprobe --show-depends "$module" >> dependencies
done
i=0
awk '$1 == "insmod" && !seen[$2]++ {print $2}' dependencies |
    while read -r file; do
        i=$(( i + 1 ))
        dest=$(printf 'root/modules/%03d.ko' "$i")
        case "$file" in
            *.ko.xz) xz -dc "$file" > "$dest" ;;
            *.ko) cp "$file" "$dest" ;;
            *) exit 1 ;;
        esac
    done
cat >root/init <<'INIT'
#!/bin/busybox sh
set -eu
test "$$" = 1
export PATH=/bin
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
busybox mount -t devtmpfs devtmpfs /dev
for f in /modules/*.ko; do
    test -f "$f" || continue
    busybox insmod "$f"
done
busybox mount -t ext4 /dev/vda /state
cd /state
export ACL_RECOVERY_ROLE=boot
unshare --net -- /consumer.test -test.run=^TestRecoveryConsumer$ -test.v 3</proc/self/ns/net
echo "FINISHED $ACL_RUN"
busybox sleep 60
INIT
chmod 755 root/init
(cd root && find . -print0 | cpio --null -o --format=newc --quiet | gzip -1) > initrd
