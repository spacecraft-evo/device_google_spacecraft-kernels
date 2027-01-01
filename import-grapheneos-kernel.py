#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#
"""Import the GrapheneOS 6.18 prebuilts for the Pixel 11 family.

usage:
    import-grapheneos-kernel.py SOURCE

SOURCE is a checkout of
https://github.com/GrapheneOS/device_google_spacecraft-kernels_6.18
Fills 6.18/ (cubs, grizzly, kodiak) and 6.18-yogi/ next to this script.
"""

import os
import re
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = {'spacecraft': '6.18', 'yogi': '6.18-yogi'}
LISTS = ['vendor_kernel_boot.modules.load', 'vendor_dlkm.modules.load', 'system_dlkm.modules.load']
FILES = LISTS + ['modules.load', 'vendor_dlkm.modules.blocklist', 'system_dlkm.modules.blocklist', 'dtbo.img']
PAGE_SIZE = 4096
HEADER_SIZE = 1584
SIGNATURE = b'~Module signature appended~\n'


def make_boot_image(kernel):
    header = struct.pack('<8s9I1536sI', b'ANDROID!', len(kernel), 0, 0, HEADER_SIZE,
                         0, 0, 0, 0, 4, b'', 0)
    image = header.ljust(PAGE_SIZE, b'\0') + kernel
    return image + b'\0' * (-len(image) % PAGE_SIZE)


def import_target(src, out):
    names = sorted(os.listdir(src))
    modules = [n for n in names if n.endswith('.ko')]
    dtbs = [n for n in names if n.endswith('.dtb')]
    cfgs = [n for n in names if re.fullmatch(r'init\.insmod\..*\.cfg', n)]
    if not dtbs or not cfgs:
        sys.exit(f'error: {src}: no dtb or init.insmod.*.cfg')
    for lst in LISTS:
        with open(os.path.join(src, lst)) as f:
            missing = {os.path.basename(m) for m in f.read().split()} - set(modules)
        if missing:
            sys.exit(f'error: {src}: {lst}: missing {", ".join(sorted(missing))}')

    releases = set()
    for m in modules:
        with open(os.path.join(src, m), 'rb') as f:
            data = f.read()
        if not data.endswith(SIGNATURE):
            sys.exit(f'error: {src}: {m} is not signed')
        releases.add(re.search(rb'\0vermagic=(\S+)', data).group(1).decode())
    if len(releases) != 1:
        sys.exit(f'error: {src}: mixed kernel releases {releases}')

    if os.path.isdir(out):
        for n in os.listdir(out):
            if n.endswith(('.ko', '.dtb', '.cfg')):
                os.remove(os.path.join(out, n))
    os.makedirs(out, exist_ok=True)
    for n in modules + dtbs + cfgs + FILES:
        shutil.copyfile(os.path.join(src, n), os.path.join(out, n))
    with open(os.path.join(src, 'Image.lz4'), 'rb') as f:
        boot = make_boot_image(f.read())
    with open(os.path.join(out, 'boot.img'), 'wb') as f:
        f.write(boot)
    print(f'{os.path.relpath(out, HERE)}: {releases.pop()}, {len(modules)} modules')


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for target, out in TARGETS.items():
        import_target(os.path.join(sys.argv[1], 'grapheneos', target), os.path.join(HERE, out))


if __name__ == '__main__':
    main()
