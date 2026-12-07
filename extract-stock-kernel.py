#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#
"""Extract the stock Pixel 11 (spacecraft family) kernel from a factory image.

Fills a TARGET_KERNEL_DIR (default: 6.12/ next to this script) with what
device/google/malibu/BoardConfig-common.mk expects:

    boot.img                         stock GKI boot image (BOARD_PREBUILT_BOOTIMAGE)
    dtbo.img                         stock DTBO
    spacecraft.dtb                   DTB(s) of the stock vendor_kernel_boot
    *.ko                             vendor_kernel_boot, vendor_dlkm and system_dlkm modules
    vendor_kernel_boot.modules.load  \
    vendor_dlkm.modules.{load,blocklist}  > module lists, bare module names
    system_dlkm.modules.{load,blocklist} /
    modules.load                     same as vendor_kernel_boot.modules.load
    init.insmod.*.cfg                from the stock vendor_dlkm

usage:
    extract-stock-kernel.py SOURCE [--out DIR] [--update-fingerprint]

SOURCE is the factory zip (kodiak-<build>-factory-<hash>.zip), the
image-kodiak-<build>.zip inside it, or a directory with the unpacked images.

Needs: lz4 (if the ramdisk is lz4 compressed), fsck.erofs from erofs-utils
>= 1.6 (erofs images) or debugfs from e2fsprogs (ext4 images), simg2img (sparse).
"""

import argparse
import gzip
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGES = ['boot.img', 'dtbo.img', 'vendor_kernel_boot.img', 'vendor_dlkm.img', 'system_dlkm.img']
RECOVERY_LIST = os.path.join(HERE, '..', 'spacecraft', 'recovery', 'modules.load.vendor_kernel_boot')
PRODUCT_MK = os.path.join(HERE, '..', 'spacecraft', 'lineage_kodiak.mk')


def die(msg):
    sys.exit(f'error: {msg}')


# ---------------------------------------------------------------- inputs ---

def fetch_images(source, work):
    """Return a dir holding IMAGES, extracting them from zip(s) if needed."""
    if os.path.isdir(source):
        missing = [i for i in IMAGES if not os.path.exists(os.path.join(source, i))]
        if missing:
            die(f'{source}: missing {", ".join(missing)}')
        return source

    outer = zipfile.ZipFile(source)
    names = outer.namelist()
    if any(os.path.basename(n) == 'boot.img' for n in names):
        image_zip = outer
    else:
        inner = [n for n in names if re.search(r'(^|/)image-[^/]+\.zip$', n)]
        if len(inner) != 1:
            die(f'{source}: no image-*.zip inside')
        # The inner zip is stored (not deflated), so it can be read in place.
        image_zip = zipfile.ZipFile(outer.open(inner[0]))
    for img in IMAGES:
        member = next((n for n in image_zip.namelist() if os.path.basename(n) == img), None)
        if member is None:
            die(f'{img} not found in {source}')
        print(f'  extracting {img}')
        with image_zip.open(member) as src, open(os.path.join(work, img), 'wb') as dst:
            shutil.copyfileobj(src, dst, 1 << 22)
    return work


# ------------------------------------------------------- vendor boot v4 ---

def parse_vendor_boot(path):
    data = open(path, 'rb').read()
    if data[:8] != b'VNDRBOOT':
        die(f'{path}: not a vendor boot image')
    (version, page_size, _kaddr, _raddr, ramdisk_size) = struct.unpack_from('<5I', data, 8)
    if version < 3:
        die(f'{path}: unsupported vendor boot header v{version}')
    off = 28 + 2048 + 4 + 16
    header_size, dtb_size = struct.unpack_from('<2I', data, off)
    off += 8 + 8  # dtb_size, dtb_addr
    table_size = entry_num = entry_size = 0
    if version >= 4:
        table_size, entry_num, entry_size, _bootconfig = struct.unpack_from('<4I', data, off)

    def align(x):
        return (x + page_size - 1) // page_size * page_size

    ramdisk_off = align(header_size)
    dtb_off = ramdisk_off + align(ramdisk_size)
    table_off = dtb_off + align(dtb_size)
    dtb = data[dtb_off:dtb_off + dtb_size]
    ramdisks = []
    if version >= 4 and entry_num:
        for i in range(entry_num):
            e = table_off + i * entry_size
            size, roff, rtype = struct.unpack_from('<3I', data, e)
            name = data[e + 12:e + 44].split(b'\0')[0].decode()
            ramdisks.append((name, data[ramdisk_off + roff:ramdisk_off + roff + size]))
    else:
        ramdisks.append(('', data[ramdisk_off:ramdisk_off + ramdisk_size]))
    return dtb, ramdisks


def decompress(blob):
    if blob[:4] == b'\x02\x21\x4c\x18' or blob[:4] == b'\x04\x22\x4d\x18':
        if not shutil.which('lz4'):
            die('lz4 is needed to unpack the vendor_kernel_boot ramdisk')
        return subprocess.run(['lz4', '-dc'], input=blob, stdout=subprocess.PIPE, check=True).stdout
    if blob[:2] == b'\x1f\x8b':
        return gzip.decompress(blob)
    return blob


def cpio_files(blob):
    """Yield (path, data) of the regular files of a newc cpio archive."""
    off = 0
    while off + 110 <= len(blob):
        if blob[off:off + 6] not in (b'070701', b'070702'):
            die('bad cpio archive')
        fields = [int(blob[off + 6 + 8 * i:off + 14 + 8 * i], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_off = off + 110
        name = blob[name_off:name_off + namesize - 1].decode()
        data_off = (name_off + namesize + 3) & ~3
        if name == 'TRAILER!!!':
            break
        if mode & 0o170000 == 0o100000:
            yield name, blob[data_off:data_off + filesize]
        off = (data_off + filesize + 3) & ~3


# ------------------------------------------------------ filesystem images ---

def unpack_fs(img, dest, work):
    with open(img, 'rb') as f:
        head = f.read(2048)
    if head[:4] == b'\x3a\xff\x26\xed':
        raw = os.path.join(work, os.path.basename(img) + '.raw')
        subprocess.run(['simg2img', img, raw], check=True)
        return unpack_fs(raw, dest, work)
    os.makedirs(dest, exist_ok=True)
    if head[1024:1028] == b'\xe2\xe1\xf5\xe0':
        subprocess.run(['fsck.erofs', f'--extract={dest}', img], check=True,
                       stdout=subprocess.DEVNULL)
    elif head[1080:1082] == b'\x53\xef':
        debugfs = shutil.which('debugfs') or '/sbin/debugfs'
        subprocess.run([debugfs, '-R', f'rdump / {dest}', img], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        die(f'{img}: unknown filesystem')


# --------------------------------------------------------------- modules ---

def modinfo_depends(path):
    data = open(path, 'rb').read()
    if data[:4] != b'\x7fELF' or data[4] != 2:
        return []
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<3H', data, 0x3a)

    def sh(i):
        return struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize)

    strtab = sh(shstrndx)
    for i in range(shnum):
        s = sh(i)
        name = data[strtab[4] + s[0]:].split(b'\0', 1)[0]
        if name == b'.modinfo':
            for kv in data[s[4]:s[4] + s[5]].split(b'\0'):
                if kv.startswith(b'depends='):
                    return [d.decode() for d in kv[8:].split(b',') if d]
    return []


def mod_name(ko):
    return os.path.basename(ko)[:-3].replace('-', '_')


def write_list(path, names):
    with open(path, 'w') as f:
        f.write(''.join(n + '\n' for n in names))


def copy_ko(src, out, origin, seen):
    name = os.path.basename(src)
    dst = os.path.join(out, name)
    if name in seen:
        if open(src, 'rb').read() != open(dst, 'rb').read():
            print(f'  warning: {name} differs between {seen[name]} and {origin}, keeping {seen[name]}')
        return
    shutil.copyfile(src, dst)
    seen[name] = origin


def collect_dlkm(root, partition, out, seen):
    mods = os.path.join(root, 'lib', 'modules')
    count = 0
    for dirpath, dirnames, files in os.walk(mods):
        # 16K page size modules live in a separate directory
        dirnames[:] = [d for d in dirnames if not d.startswith('16k')]
        for f in files:
            if f.endswith('.ko'):
                copy_ko(os.path.join(dirpath, f), out, partition, seen)
                count += 1
    load = [os.path.basename(x.strip()) for x in open(os.path.join(mods, 'modules.load')) if x.strip()]
    write_list(os.path.join(out, f'{partition}.modules.load'), load)
    bl = os.path.join(mods, 'modules.blocklist')
    if os.path.exists(bl):
        shutil.copyfile(bl, os.path.join(out, f'{partition}.modules.blocklist'))
    else:
        write_list(os.path.join(out, f'{partition}.modules.blocklist'), [])
    print(f'  {partition}: {count} modules, {len(load)} in modules.load')
    return load


# ------------------------------------------------------------------ main ---

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('source')
    ap.add_argument('--out', default=os.path.join(HERE, '6.12'))
    ap.add_argument('--update-fingerprint', action='store_true',
                    help=f'write the stock build id/number to {os.path.relpath(PRODUCT_MK, HERE)}')
    args = ap.parse_args()

    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='stock-kernel-') as work:
        print(f'Reading {args.source}')
        imgs = fetch_images(os.path.abspath(args.source), work)

        for f in os.listdir(out):
            if f.endswith(('.ko', '.dtb')):
                os.remove(os.path.join(out, f))
        shutil.copyfile(os.path.join(imgs, 'boot.img'), os.path.join(out, 'boot.img'))
        shutil.copyfile(os.path.join(imgs, 'dtbo.img'), os.path.join(out, 'dtbo.img'))

        seen = {}
        dtb, ramdisks = parse_vendor_boot(os.path.join(imgs, 'vendor_kernel_boot.img'))
        with open(os.path.join(out, 'spacecraft.dtb'), 'wb') as f:
            f.write(dtb)
        vkb_load = None
        for rname, blob in ramdisks:
            for path, data in cpio_files(decompress(blob)):
                if not path.startswith('lib/modules/') or path.count('/') != 2:
                    continue
                name = os.path.basename(path)
                if name.endswith('.ko'):
                    with open(os.path.join(out, name), 'wb') as f:
                        f.write(data)
                    seen[name] = 'vendor_kernel_boot'
                elif name == 'modules.load':
                    vkb_load = [os.path.basename(x) for x in data.decode().split() if x]
        if not vkb_load:
            die('no lib/modules/modules.load in the vendor_kernel_boot ramdisk')
        write_list(os.path.join(out, 'vendor_kernel_boot.modules.load'), vkb_load)
        write_list(os.path.join(out, 'modules.load'), vkb_load)
        print(f'  vendor_kernel_boot: {len(seen)} modules, {len(vkb_load)} in modules.load, '
              f'{len(dtb)} bytes of DTB')

        fp = None
        for part in ('vendor_dlkm', 'system_dlkm'):
            root = os.path.join(work, part)
            unpack_fs(os.path.join(imgs, f'{part}.img'), root, work)
            collect_dlkm(root, part, out, seen)
            if part == 'vendor_dlkm':
                for f in os.listdir(os.path.join(root, 'etc')):
                    if re.fullmatch(r'init\.insmod\..*\.cfg', f):
                        shutil.copyfile(os.path.join(root, 'etc', f), os.path.join(out, f))
                prop = os.path.join(root, 'etc', 'build.prop')
                if os.path.exists(prop):
                    m = re.search(r'^ro\.vendor_dlkm\.build\.fingerprint=(.*)$', open(prop).read(), re.M)
                    fp = m and m.group(1).strip()

    # ---- checks ----
    present = {mod_name(f) for f in os.listdir(out) if f.endswith('.ko')}
    errors = 0
    for lst in ('vendor_kernel_boot.modules.load', 'vendor_dlkm.modules.load', 'system_dlkm.modules.load'):
        for m in open(os.path.join(out, lst)).read().split():
            if mod_name(m) not in present:
                print(f'  ERROR: {m} ({lst}) not extracted')
                errors += 1

    if os.path.exists(RECOVERY_LIST):
        vkb = {mod_name(m) for m in vkb_load}
        rec = [m for m in open(RECOVERY_LIST).read().split() if m]
        rec_names = {mod_name(m) for m in rec}
        for m in rec:
            ko = os.path.join(out, os.path.basename(m))
            if not os.path.exists(ko):
                print(f'  ERROR: recovery module {m} not found')
                errors += 1
                continue
            for dep in modinfo_depends(ko):
                dep = dep.replace('-', '_')
                if dep not in vkb and dep not in rec_names:
                    print(f'  ERROR: recovery module {m} needs {dep}.ko, add it to '
                          f'{os.path.relpath(RECOVERY_LIST, HERE)} (and to the blocklist)')
                    errors += 1

    if fp:
        print(f'Stock fingerprint: {fp}')
        m = re.match(r'[^:]+:[^/]+/([^/]+)/([^:]+):', fp)
        if m and args.update_fingerprint:
            build_id, build_number = m.groups()
            mk = open(PRODUCT_MK).read()
            mk = re.sub(r'^STOCK_BUILD_ID := .*$', f'STOCK_BUILD_ID := {build_id}', mk, flags=re.M)
            mk = re.sub(r'^STOCK_BUILD_NUMBER := .*$', f'STOCK_BUILD_NUMBER := {build_number}', mk, flags=re.M)
            open(PRODUCT_MK, 'w').write(mk)
            print(f'Updated {os.path.relpath(PRODUCT_MK, HERE)}')

    print(f'Done: {out}' + (f' ({errors} error(s))' if errors else ''))
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
