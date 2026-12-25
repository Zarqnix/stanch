#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""make-sbom.py <version> <archive>... : prints an SPDX 2.3 document for a release."""
import datetime, hashlib, json, os, sys

version, archives = sys.argv[1], sorted(sys.argv[2:])
when = datetime.datetime.fromtimestamp(int(os.environ.get("SOURCE_DATE_EPOCH", "0")), datetime.timezone.utc)
packages = [{
    "SPDXID": "SPDXRef-stanch", "name": "stanch", "versionInfo": version,
    "supplier": "Organization: Zarqnix Private Limited",
    "downloadLocation": f"git+https://github.com/Zarqnix/stanch@v{version}",
    "filesAnalyzed": False, "licenseConcluded": "Apache-2.0", "licenseDeclared": "Apache-2.0",
    "copyrightText": "NOASSERTION",
}, {
    # Not included in the archives: the Linux binaries load the system's copy.
    "SPDXID": "SPDXRef-openssl", "name": "openssl", "versionInfo": ">=3.0",
    "supplier": "Organization: OpenSSL Project", "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
    "licenseConcluded": "Apache-2.0", "licenseDeclared": "Apache-2.0", "copyrightText": "NOASSERTION",
    "comment": "libcrypto, linked dynamically on Linux and provided by the operating system. "
               "The macOS binaries use Apple's Security framework instead.",
}]
relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-stanch"},
                 {"spdxElementId": "SPDXRef-stanch", "relationshipType": "DYNAMIC_LINK", "relatedSpdxElement": "SPDXRef-openssl"}]
for i, path in enumerate(archives):
    ident = f"SPDXRef-archive-{i}"
    packages.append({
        "SPDXID": ident, "name": os.path.basename(path), "versionInfo": version,
        "supplier": "Organization: Zarqnix Private Limited", "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "licenseConcluded": "Apache-2.0", "licenseDeclared": "Apache-2.0", "copyrightText": "NOASSERTION",
        "checksums": [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(open(path, "rb").read()).hexdigest()}],
    })
    relationships.append({"spdxElementId": ident, "relationshipType": "PACKAGE_OF", "relatedSpdxElement": "SPDXRef-stanch"})
json.dump({
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": f"stanch-{version}",
    "documentNamespace": f"https://github.com/Zarqnix/stanch/releases/v{version}/sbom",
    "creationInfo": {"created": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "creators": ["Tool: stanch-make-sbom"]},
    "packages": packages, "relationships": relationships,
}, sys.stdout, indent=1, sort_keys=True)
print()
