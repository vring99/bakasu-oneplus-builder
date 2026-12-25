"""Restore one pinned official GKI module environment for the independent directory model."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.request


# Hash downloaded archives and prepared ABI inputs without loading archives into RAM.
def digest(path):
    """Return a complete file's streaming SHA-256."""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


# Resolve the public Android CI URL without logging its temporary signed address.
def download(destination, artifact, build_id):
    """Accept only the archive digest already fixed in environments.json."""
    target = destination / artifact['name']
    if target.is_file() and digest(target) == artifact['sha256']:
        return target
    viewer = (f"https://ci.android.com/builds/submitted/{build_id}/kernel_aarch64/latest/"
              + artifact['name'] + '?fresh=' + str(time.time_ns()))
    with urllib.request.urlopen(viewer, timeout=60) as response:
        metadata = re.search(r'var JSVariables = (\{.*?\});', response.read().decode())
    if metadata is None:
        raise RuntimeError('Official artifact metadata unavailable: ' + artifact['name'])
    address = json.loads(metadata.group(1))['artifactUrl']
    partial = target.with_name(target.name + '.part')
    with urllib.request.urlopen(address, timeout=120) as response, partial.open('wb') as output:
        shutil.copyfileobj(response, output, 1024 * 1024)
    if digest(partial) != artifact['sha256']:
        raise RuntimeError('Official archive digest mismatch: ' + artifact['name'])
    partial.replace(target)
    print('verified=' + artifact['name'], flush=True)
    return target


# Extract only a locked official archive into the fresh environment directory.
def extract(archive, destination, strip=0):
    """Keep the official prepared source/output layout used by existing NA builds."""
    destination.mkdir(parents=True, exist_ok=True)
    command = ['tar', '-xzf', str(archive), '-C', str(destination)]
    if strip:
        command.append('--strip-components=' + str(strip))
    subprocess.run(command, check=True, timeout=180)


# Restore the exact generation instead of relabeling another KMI's module.
def main():
    """Check four ABI input hashes before permitting standard external-module kbuild."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kmi', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    environments = json.loads((source / 'environments.json').read_text(encoding='utf-8'))
    lock = environments['environments'][args.kmi]
    work = args.output.resolve()
    if work.exists() and any(work.iterdir()):
        raise ValueError('Use a new empty kernel environment directory')
    downloads = work / 'downloads'
    downloads.mkdir(parents=True)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    files = {row['name']: download(downloads, row, lock['build_id']) for row in lock['official_artifacts']}
    extract(files['kernel_aarch64_filegroup_decl.tar.gz'], work / 'official')
    prebuilt = work / 'official/bazel-out/k8-fastbuild/bin/common'
    extract(prebuilt / 'kernel_aarch64/kernel_aarch64_module_env.tar.gz', work)
    extract(files['kernel-headers.tar.gz'], work / 'common', strip=1)
    extract(prebuilt / 'kernel_aarch64_modules_prepare/modules_prepare_outdir.tar.gz', work / 'out')
    for original, target in (
        (prebuilt / 'kernel_aarch64/Module.symvers', work / 'out/Module.symvers'),
        (prebuilt / 'kernel_aarch64_config/out_dir/.config', work / 'out/.config'),
    ):
        shutil.copyfile(original, target)
    verified = {}
    for name, row in lock['abi_inputs'].items():
        actual = digest(work / row['path'])
        if actual != row['sha256']:
            raise RuntimeError('Prepared GKI input mismatch: ' + name)
        verified[name] = actual
    report = {'kmi': args.kmi, 'build_id': lock['build_id'], 'compiler_image': environments['compiler_image'],
              'abi_inputs': verified, 'seccomp_used': False}
    (args.artifacts / 'environment-verification.json').write_text(
        json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('NA_DIRECTORY_ENVIRONMENT_VERIFIED=' + args.kmi, flush=True)


if __name__ == '__main__':
    main()
