#!/usr/bin/env python3
#
# Create the four packages of a release out of what was built with:
#   make chromium firefox mv3-chromium mv3-firefox
#
# Usage:
#   tools/make-release-packages.py [output directory]
#   tools/make-release-packages.py --check-tag tag
#
# The latter makes sure that a tag stands for the version in dist/version.

import json
import os
import re
import sys
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
BUILD = os.path.join(ROOT, 'dist', 'build')

PACKAGES = [
    # Built extension, package, manifest version
    ('uBlock0.chromium', 'uBlock0-rust-brave.zip', 2),
    ('uBOLite.chromium', 'uBOLite-rust-brave.zip', 3),
    ('uBlock0.firefox', 'uBlock0-rust-firefox.xpi', 2),
    ('uBOLite.firefox', 'uBOLite-rust-firefox.xpi', 3),
]

# Far fewer rules than usual means that filter lists could not be fetched
MIN_DNR_RULES = 10000


def fail(message):
    raise SystemExit(f'*** release: {message}')


def read_json(*path):
    with open(os.path.join(*path), encoding='utf-8') as f:
        return json.load(f)


# 1.78.3.5 => rust-1.78.3b5, 1.78.3 => rust-1.78.3
def tag_from_version(version):
    match = re.fullmatch(r'(\d+\.\d+\.\d+)(?:\.(\d+))?', version)
    if match is None:
        fail(f'unexpected version in dist/version: {version}')
    return f'rust-{match[1]}' + (f'b{match[2]}' if match[2] else '')


def check(src, manifest_version):
    if not os.path.isfile(os.path.join(src, 'manifest.json')):
        fail(f'{src} was not built')
    manifest = read_json(src, 'manifest.json')
    if manifest['manifest_version'] != manifest_version:
        fail(f'{src} is not Manifest V{manifest_version}')
    if not os.path.isfile(os.path.join(src, 'js', 'wasm', 'ubo_bg.wasm')):
        fail(f'{src} is without the filtering engine')
    if manifest_version == 2:
        return manifest['version']
    count = 0
    for ruleset in manifest['declarative_net_request']['rule_resources']:
        rules = read_json(src, ruleset['path'].lstrip('/'))
        if ruleset['enabled']:
            count += len(rules)
    if count < MIN_DNR_RULES:
        fail(f'{src} has only {count} rules enabled by default')
    return manifest['version']


def package(src, des):
    with zipfile.ZipFile(des, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for folder, folders, files in os.walk(src):
            folders.sort()
            relative = os.path.relpath(folder, src)
            if relative == '.' and '_metadata' in folders:
                folders.remove('_metadata')  # Created by browsers
            if relative == 'rulesets' and 'debug' in folders:
                folders.remove('debug')
            for name in sorted(files):
                path = os.path.normpath(os.path.join(relative, name))
                if path != 'log.txt':
                    z.write(os.path.join(folder, name), path)


def check_tag(tag):
    with open(os.path.join(ROOT, 'dist', 'version'), encoding='utf-8') as f:
        expected = tag_from_version(f.read().strip())
    if tag != expected:
        fail(f'the tag is {tag}, but dist/version stands for {expected}')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--check-tag':
        return check_tag(sys.argv[2])
    if len(sys.argv) > 2 or sys.argv[1:2] == ['--check-tag']:
        fail('unexpected arguments')
    out = sys.argv[1] if len(sys.argv) > 1 else BUILD
    os.makedirs(out, exist_ok=True)
    versions = [check(os.path.join(BUILD, a), c) for a, _, c in PACKAGES]
    for (src, des, _), version in zip(PACKAGES, versions):
        path = os.path.join(out, des)
        package(os.path.join(BUILD, src), path)
        print(f'*** release: {des}, version {version}, {os.path.getsize(path)} bytes')


main()
