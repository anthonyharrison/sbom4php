# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json
from unittest import mock

from sbom4php.scanner import PHPScanner


def scan(tmp_path, packages):
    lock_file = tmp_path / "composer.lock"
    lock_file.write_text(json.dumps({"packages": packages, "packages-dev": []}))
    scanner = PHPScanner(False, application="demo", release="1.0")
    with mock.patch.object(scanner, "package_metadata") as metadata:
        metadata.get_checksum.return_value = (None, None)
        scanner.set_dependency_file(str(lock_file))
        scanner.process_dependency()
    return scanner.get_packages()


def test_package_without_license(tmp_path):
    packages = scan(
        tmp_path,
        [{"name": "acme/private-lib", "version": "1.0.0", "type": "library"}],
    )

    package = packages[("acme/private-lib", "1.0.0")]
    assert package["licensedeclared"] == "NOASSERTION"
    assert package["licenseconcluded"] == "NOASSERTION"


def test_package_with_empty_authors(tmp_path):
    packages = scan(
        tmp_path,
        [{"name": "acme/lib", "version": "2.0.0", "license": ["MIT"], "authors": []}],
    )

    package = packages[("acme/lib", "2.0.0")]
    assert package["supplier_type"] == "UNKNOWN"
    assert package["licensedeclared"] == "MIT"
